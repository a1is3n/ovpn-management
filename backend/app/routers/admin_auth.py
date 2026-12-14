import hashlib
import secrets
import string
import datetime
from datetime import timedelta
from typing import List, Optional
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, Header, status
from fastapi.security import OAuth2PasswordRequestForm
from jose import JWTError, jwt
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.orm import Session
import pyotp

from backend.app.database import get_db
from backend.app.auth import (
    verify_password, get_password_hash, create_access_token, create_admin_access_token,
    get_current_admin, get_current_master_admin,
    create_reset_token, consume_reset_token, new_password_problem,
)
from backend.app.services import mail_service, device_lifecycle
from backend.app.services.log_service import log_event, get_client_ip
from backend.app.services.rate_limit import (
    admin_login_tracker, forgot_password_tracker,
    admin_password_account_tracker, admin_totp_account_tracker,
)
from backend.app.models import AdminUser, TrustedDevice, RecoveryCode, AdminResetToken
from backend.app.schemas import Token, AdminUserOut, validate_optional_email, validate_username
from backend.app.config import settings

router = APIRouter(prefix="/api/admin", tags=["admin_auth"])

TRUST_TOKEN_DAYS = 30

# Computed once at import — verified against when the username is unknown so the
# login path always runs exactly one bcrypt comparison. Without this, a missing
# admin returns in ~0ms while a real one costs a full bcrypt (~100ms), and that
# timing gap leaks which admin usernames exist.
_DUMMY_HASH: str = get_password_hash("dummy_constant_time_placeholder")


def _hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def _verify_trust_token(raw: str, db: Session) -> Optional[AdminUser]:
    """Return the AdminUser if trust token is valid and not expired."""
    h = _hash_token(raw)
    now = datetime.datetime.utcnow()
    record = db.query(TrustedDevice).filter(
        TrustedDevice.token_hash == h,
        TrustedDevice.expires_at > now,
    ).first()
    if not record:
        return None
    return db.query(AdminUser).filter(
        AdminUser.id == record.admin_id,
        AdminUser.is_active == True,
    ).first()


def _create_trust_token(admin_id: int, db: Session) -> str:
    """Generate a 30-day trust token, store hash in DB, return raw token."""
    raw = secrets.token_urlsafe(32)
    db.add(TrustedDevice(
        admin_id=admin_id,
        token_hash=_hash_token(raw),
        expires_at=datetime.datetime.utcnow() + timedelta(days=TRUST_TOKEN_DAYS),
    ))
    db.commit()
    return raw


def _revoke_trusted_devices(admin_id: int, db: Session) -> None:
    db.query(TrustedDevice).filter(TrustedDevice.admin_id == admin_id).delete(synchronize_session=False)


def _create_partial_token(admin: AdminUser) -> str:
    """5-minute token scoped to TOTP verification only. Carries `aid` + `tv`
    so a password change or reset voids it like any other session."""
    return create_access_token(
        data={"sub": admin.username, "scope": "totp_pending",
              "aid": admin.id, "tv": admin.token_version},
        expires_delta=timedelta(minutes=5),
    )


def _accept_totp(admin: AdminUser, code: str) -> bool:
    """Check a TOTP code (±1 step, as before) and make it single-use: only a
    time step later than the last accepted one passes. The caller commits."""
    if not code or not admin.totp_secret:
        return False
    totp = pyotp.TOTP(admin.totp_secret)
    now = totp.timecode(datetime.datetime.now())
    for counter in (now, now - 1, now + 1):
        if pyotp.utils.strings_equal(str(code), totp.generate_otp(counter)):
            if admin.totp_last_counter is not None and counter <= admin.totp_last_counter:
                return False
            admin.totp_last_counter = counter
            return True
    return False


def _generate_recovery_codes(admin_id: int, db: Session) -> List[str]:
    """Generate 8 recovery codes, store hashed in DB, return plaintext list."""
    db.query(RecoveryCode).filter(RecoveryCode.admin_id == admin_id).delete()
    chars = string.ascii_uppercase + string.digits
    codes = []
    for _ in range(8):
        raw = ''.join(secrets.choice(chars) for _ in range(4)) + '-' + ''.join(secrets.choice(chars) for _ in range(4))
        db.add(RecoveryCode(
            admin_id=admin_id,
            code_hash=_hash_token(raw),
        ))
        codes.append(raw)
    db.commit()
    return codes


def _use_recovery_code(raw: str, admin_id: int, db: Session) -> bool:
    """Validate and mark a recovery code as used. Returns True if valid."""
    h = _hash_token(raw.upper().replace(" ", ""))
    record = db.query(RecoveryCode).filter(
        RecoveryCode.admin_id == admin_id,
        RecoveryCode.code_hash == h,
        RecoveryCode.used_at == None,
    ).first()
    if not record:
        return False
    record.used_at = datetime.datetime.utcnow()
    db.commit()
    return True


def _verify_partial_token(token: str) -> Optional[dict]:
    """Returns the claims if the partial token is valid, else None."""
    try:
        payload = jwt.decode(token, settings.JWT_SECRET, algorithms=[settings.JWT_ALGORITHM])
        if payload.get("scope") != "totp_pending" or not payload.get("sub"):
            return None
        return payload
    except JWTError:
        return None


# ── Login ─────────────────────────────────────────────────────────────────────

@router.post("/login")
async def login_for_access_token(
    request: Request,
    form_data: OAuth2PasswordRequestForm = Depends(),
    x_trust_token: Optional[str] = Header(None),
    db: Session = Depends(get_db),
):
    ip = get_client_ip(request)

    if admin_login_tracker.is_blocked(ip):
        secs = admin_login_tracker.remaining_seconds(ip)
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                            detail=f"Çok fazla başarısız giriş. {secs} saniye sonra tekrar deneyin.")

    admin = db.query(AdminUser).filter(AdminUser.username == form_data.username).first()

    # Per-account limit, keyed by the submitted name whether or not it exists
    # (an existing account must not answer differently from a made-up one).
    # Checked BEFORE the password so a locked account gives no further guesses.
    account_key = form_data.username[:64]
    trusted = _verify_trust_token(x_trust_token, db) if x_trust_token else None
    on_trusted_device = bool(trusted and admin and trusted.id == admin.id)
    if not on_trusted_device and admin_password_account_tracker.is_blocked(account_key):
        secs = admin_password_account_tracker.remaining_seconds(account_key)
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                            detail=f"Bu hesap için çok fazla başarısız giriş. {secs} saniye sonra tekrar deneyin.")

    # Always run one bcrypt verify (against a dummy hash when the user is unknown)
    # so response time doesn't reveal whether the username exists.
    stored_hash = admin.password_hash if admin else _DUMMY_HASH
    if not verify_password(form_data.password, stored_hash) or not admin:
        admin_login_tracker.record_failure(ip)
        locked = (not on_trusted_device
                  and admin_password_account_tracker.record_failure(account_key))
        log_event("ADMIN_LOGIN_FAIL", "WARNING", actor=account_key, ip_address=ip,
                  details="Geçersiz kullanıcı adı veya şifre"
                          + (" — hesap için giriş 5 dakika durduruldu" if locked else ""))
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Incorrect username or password",
                            headers={"WWW-Authenticate": "Bearer"})

    if not admin.is_active:
        log_event("ADMIN_LOGIN_FAIL", "WARNING", actor=form_data.username, ip_address=ip,
                  details="Hesap pasif")
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail="Inactive administrator user account")

    # TOTP check
    if admin.totp_enabled:
        # Check trusted device first
        if on_trusted_device:
            admin_login_tracker.reset(ip)
            admin_password_account_tracker.reset(account_key)
            log_event("ADMIN_LOGIN", "INFO", actor=admin.username, ip_address=ip,
                      details="Güvenilir cihaz ile giriş (2FA atlandı)")
            return {"access_token": create_admin_access_token(admin),
                    "token_type": "bearer"}

        # TOTP required — issue partial token (reset after TOTP step, not here)
        partial = _create_partial_token(admin)
        return {"requires_totp": True, "partial_token": partial}

    admin_login_tracker.reset(ip)
    admin_password_account_tracker.reset(account_key)
    log_event("ADMIN_LOGIN", "INFO", actor=admin.username, ip_address=ip)
    return {"access_token": create_admin_access_token(admin), "token_type": "bearer"}


# ── TOTP login verification ───────────────────────────────────────────────────

class TotpVerifyLoginRequest(BaseModel):
    partial_token: str = Field(max_length=2048)
    totp_code: Optional[str] = Field(None, max_length=16)
    recovery_code: Optional[str] = Field(None, max_length=64)
    remember_device: bool = False


def _note_totp_failure(username: str, ip: str, reason: str) -> None:
    """Count a wrong second factor against the account and log it. Reaching
    this step takes the correct password, so the lock line is worth an alert."""
    locked = admin_totp_account_tracker.record_failure(username)
    log_event("ADMIN_LOGIN_FAIL", "WARNING", actor=username, ip_address=ip,
              details=reason + (" — parola doğru, 2FA denemeleri tükendi: hesap için "
                                "giriş 15 dakika durduruldu" if locked else ""))


@router.post("/totp/verify-login")
async def verify_totp_login(
    request: Request,
    payload: TotpVerifyLoginRequest,
    db: Session = Depends(get_db),
):
    ip = get_client_ip(request)

    if admin_login_tracker.is_blocked(ip):
        raise HTTPException(status_code=429, detail="Çok fazla başarısız giriş denemesi. Lütfen 5 dakika bekleyin.")

    if not payload.totp_code and not payload.recovery_code:
        raise HTTPException(status_code=400, detail="totp_code veya recovery_code gerekli")

    claims = _verify_partial_token(payload.partial_token)
    if not claims:
        raise HTTPException(status_code=401, detail="Geçersiz veya süresi dolmuş oturum")

    admin = db.query(AdminUser).filter(
        AdminUser.username == claims["sub"],
        AdminUser.is_active == True,
    ).first()
    # Issued before a password change/reset or for an account since replaced.
    if admin and (claims.get("aid") != admin.id or claims.get("tv") != admin.token_version):
        raise HTTPException(status_code=401, detail="Geçersiz veya süresi dolmuş oturum")
    if not admin or not admin.totp_enabled or not admin.totp_secret:
        raise HTTPException(status_code=401, detail="2FA etkin değil")

    if admin_totp_account_tracker.is_blocked(admin.username):
        secs = admin_totp_account_tracker.remaining_seconds(admin.username)
        raise HTTPException(status_code=429,
                            detail=f"Bu hesap için çok fazla yanlış doğrulama kodu. {secs} saniye sonra tekrar deneyin.")

    if payload.recovery_code:
        # Normalize and validate recovery code
        normalized = payload.recovery_code.strip().upper().replace(" ", "")
        if not _use_recovery_code(normalized, admin.id, db):
            admin_login_tracker.record_failure(ip)
            _note_totp_failure(admin.username, ip, "Geçersiz yedek kod")
            raise HTTPException(status_code=401, detail="Geçersiz veya kullanılmış yedek kod")
        log_event("ADMIN_LOGIN", "WARNING", actor=admin.username, ip_address=ip,
                  details="Yedek kod ile giriş yapıldı — 2FA yeniden kurulması önerilir")
    else:
        if not _accept_totp(admin, payload.totp_code):
            admin_login_tracker.record_failure(ip)
            _note_totp_failure(admin.username, ip, "Yanlış veya daha önce kullanılmış 2FA kodu")
            raise HTTPException(status_code=401, detail="Geçersiz doğrulama kodu")
        db.commit()
        log_event("ADMIN_LOGIN", "INFO", actor=admin.username, ip_address=ip,
                  details="2FA ile giriş başarılı")

    admin_login_tracker.reset(ip)
    admin_password_account_tracker.reset(admin.username)
    admin_totp_account_tracker.reset(admin.username)
    access_token = create_admin_access_token(admin)
    result: dict = {"access_token": access_token, "token_type": "bearer"}
    if payload.remember_device:
        result["device_trust_token"] = _create_trust_token(admin.id, db)

    return result


# ── TOTP setup / management ───────────────────────────────────────────────────

@router.get("/totp/setup")
async def totp_setup(admin: AdminUser = Depends(get_current_admin)):
    """Generate a new TOTP secret and return the otpauth URI for QR rendering."""
    secret = pyotp.random_base32()
    totp = pyotp.TOTP(secret)
    uri = totp.provisioning_uri(name=admin.username, issuer_name=settings.BRAND_NAME)
    return {"secret": secret, "otpauth_uri": uri}


class TotpEnableRequest(BaseModel):
    secret: str
    totp_code: str


@router.post("/totp/enable")
async def totp_enable(
    payload: TotpEnableRequest,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_admin),
):
    # Re-enrolling requires disabling first (which demands the current TOTP code).
    # Otherwise a hijacked session could silently rebind 2FA to the attacker's
    # authenticator and regenerate the recovery codes without proving anything.
    if admin.totp_enabled:
        raise HTTPException(
            status_code=400,
            detail="2FA zaten etkin — yeni bir cihaza taşımak için önce mevcut kodunuzla devre dışı bırakın",
        )

    # A malformed (non-base32) secret makes pyotp raise — return 400, not 500.
    try:
        valid = pyotp.TOTP(payload.secret).verify(payload.totp_code, valid_window=1)
    except Exception:
        raise HTTPException(status_code=400, detail="Geçersiz TOTP secret formatı — /totp/setup ile yeniden başlayın")
    if not valid:
        raise HTTPException(status_code=400, detail="Geçersiz doğrulama kodu — uygulamayı tekrar tarayın")

    admin.totp_secret = payload.secret
    admin.totp_enabled = True
    admin.totp_last_counter = None  # new secret, new sequence
    db.commit()
    recovery_codes = _generate_recovery_codes(admin.id, db)
    log_event("ADMIN_ACTION", "WARNING", actor=admin.username,
              details="İki faktörlü kimlik doğrulama (2FA) etkinleştirildi")
    return {"status": "success", "message": "2FA başarıyla etkinleştirildi", "recovery_codes": recovery_codes}


class TotpDisableRequest(BaseModel):
    totp_code: str = Field(max_length=16)


@router.post("/totp/disable")
async def totp_disable(
    payload: TotpDisableRequest,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_admin),
):
    if not admin.totp_enabled or not admin.totp_secret:
        raise HTTPException(status_code=400, detail="2FA zaten devre dışı")

    # Same per-account counter as the login step: a stolen session could
    # otherwise guess the six digits here without limit and strip 2FA.
    if admin_totp_account_tracker.is_blocked(admin.username):
        secs = admin_totp_account_tracker.remaining_seconds(admin.username)
        raise HTTPException(status_code=429,
                            detail=f"Çok fazla yanlış doğrulama kodu. {secs} saniye sonra tekrar deneyin.")

    if not _accept_totp(admin, payload.totp_code):
        locked = admin_totp_account_tracker.record_failure(admin.username)
        log_event("ADMIN_ACTION", "WARNING", actor=admin.username,
                  details="2FA devre dışı bırakma denemesi: yanlış kod"
                          + (" — denemeler 15 dakika durduruldu" if locked else ""))
        raise HTTPException(status_code=400, detail="Geçersiz doğrulama kodu")
    admin_totp_account_tracker.reset(admin.username)

    admin.totp_secret = None
    admin.totp_enabled = False
    admin.totp_last_counter = None
    db.query(TrustedDevice).filter(TrustedDevice.admin_id == admin.id).delete()
    db.query(RecoveryCode).filter(RecoveryCode.admin_id == admin.id).delete()
    db.commit()
    log_event("ADMIN_ACTION", "WARNING", actor=admin.username,
              details="İki faktörlü kimlik doğrulama (2FA) devre dışı bırakıldı")
    return {"status": "success", "message": "2FA devre dışı bırakıldı"}


@router.delete("/users/{admin_id}/totp")
async def reset_admin_totp(
    admin_id: int,
    db: Session = Depends(get_db),
    current: AdminUser = Depends(get_current_master_admin),
):
    """Master admin resets another admin's 2FA (e.g. lost phone)."""
    if admin_id == current.id:
        raise HTTPException(status_code=400, detail="Kendi 2FA'nızı bu yolla sıfırlayamazsınız")

    target = db.query(AdminUser).filter(AdminUser.id == admin_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="Admin bulunamadı")
    if not target.totp_enabled:
        raise HTTPException(status_code=400, detail="Bu adminde 2FA zaten aktif değil")

    target.totp_secret = None
    target.totp_enabled = False
    target.totp_last_counter = None
    # A reset means the second factor is gone or lost; sessions opened with it
    # must not outlive it.
    target.token_version = (target.token_version or 0) + 1
    db.query(TrustedDevice).filter(TrustedDevice.admin_id == admin_id).delete()
    db.query(RecoveryCode).filter(RecoveryCode.admin_id == admin_id).delete()
    db.commit()
    log_event("ADMIN_ACTION", "WARNING", actor=current.username,
              details=f"{target.username} kullanıcısının 2FA'sı master admin tarafından sıfırlandı")
    return {"status": "success", "message": f"{target.username} kullanıcısının 2FA'sı sıfırlandı"}


# ── Standard endpoints ────────────────────────────────────────────────────────

@router.get("/me", response_model=AdminUserOut)
async def read_admin_me(admin: AdminUser = Depends(get_current_admin)):
    return admin


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str


class ChangeUsernameRequest(BaseModel):
    new_username: str
    current_password: str

    @field_validator("new_username")
    @classmethod
    def _username_valid(cls, v: str) -> str:
        return validate_username(v)


@router.post("/change-password")
async def change_password(
    payload: ChangePasswordRequest,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_admin)
):
    if not verify_password(payload.current_password, admin.password_hash):
        raise HTTPException(status_code=400, detail="Mevcut şifre hatalı")
    problem = new_password_problem(payload.new_password)
    if problem:
        raise HTTPException(status_code=400, detail=f"Yeni şifre geçersiz: {problem}")

    admin.password_hash = get_password_hash(payload.new_password)
    admin.token_version = (admin.token_version or 0) + 1  # invalidate existing JWTs
    _revoke_trusted_devices(admin.id, db)
    db.commit()
    log_event("ADMIN_ACTION", "WARNING", actor=admin.username, details="Admin şifresi değiştirildi")
    return {"status": "success", "message": "Şifre başarıyla değiştirildi"}


@router.post("/change-username")
async def change_username(
    payload: ChangeUsernameRequest,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_admin)
):
    if not verify_password(payload.current_password, admin.password_hash):
        raise HTTPException(status_code=400, detail="Mevcut şifre hatalı")
    new = payload.new_username.strip()
    if len(new) < 3:
        raise HTTPException(status_code=400, detail="Kullanıcı adı en az 3 karakter olmalı")
    if db.query(AdminUser).filter(AdminUser.username == new, AdminUser.id != admin.id).first():
        raise HTTPException(status_code=400, detail="Bu kullanıcı adı zaten kullanılıyor")

    admin.username = new
    admin.token_version = (admin.token_version or 0) + 1  # invalidate existing JWTs
    _revoke_trusted_devices(admin.id, db)
    db.commit()
    log_event("ADMIN_ACTION", "WARNING", actor=new, details="Admin kullanıcı adı değiştirildi — önceki oturumlar geçersiz")
    return {"status": "success", "message": "Kullanıcı adı değiştirildi. Lütfen tekrar giriş yapın."}


# ── Admin user management (master only) ──────────────────────────────────────

class CreateAdminRequest(BaseModel):
    username: str
    password: str
    role: str = "admin"
    email: Optional[str] = None

    @field_validator("username")
    @classmethod
    def _username_valid(cls, v: str) -> str:
        return validate_username(v)

    @field_validator("email")
    @classmethod
    def _email_valid(cls, v):
        return validate_optional_email(v)


@router.get("/users", response_model=List[AdminUserOut])
async def list_admins(
    db: Session = Depends(get_db),
    _: AdminUser = Depends(get_current_master_admin)
):
    return db.query(AdminUser).order_by(AdminUser.id).all()


@router.post("/users", response_model=AdminUserOut, status_code=201)
async def create_admin(
    payload: CreateAdminRequest,
    db: Session = Depends(get_db),
    current: AdminUser = Depends(get_current_master_admin)
):
    if db.query(AdminUser).filter(AdminUser.username == payload.username).first():
        raise HTTPException(status_code=400, detail="Bu kullanıcı adı zaten kullanılıyor")
    problem = new_password_problem(payload.password)
    if problem:
        raise HTTPException(status_code=400, detail=problem)
    if payload.role not in ("master", "admin"):
        raise HTTPException(status_code=400, detail="Geçersiz rol")

    new_admin = AdminUser(
        username=payload.username,
        password_hash=get_password_hash(payload.password),
        role=payload.role,
        email=payload.email,
        is_active=True,
        # SQLite hands a deleted admin's id to the next one created, so a
        # same-named replacement matched the old holder's token on name, id
        # AND version 0. A random starting version cannot be guessed or reused.
        token_version=secrets.randbelow(2**31),
    )
    db.add(new_admin)
    db.commit()
    db.refresh(new_admin)
    log_event("ADMIN_ACTION", "WARNING", actor=current.username,
              details=f"Yeni admin oluşturuldu: {payload.username} (rol: {payload.role})")
    return new_admin


@router.delete("/users/{admin_id}")
async def delete_admin(
    admin_id: int,
    db: Session = Depends(get_db),
    current: AdminUser = Depends(get_current_master_admin)
):
    if admin_id == current.id:
        raise HTTPException(status_code=400, detail="Kendinizi silemezsiniz")

    target = db.query(AdminUser).filter(AdminUser.id == admin_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="Admin bulunamadı")

    first_admin = db.query(AdminUser).order_by(AdminUser.id).first()
    if target.id == first_admin.id:
        raise HTTPException(status_code=400, detail="İlk admin hesabı silinemez")

    if target.role == "master":
        master_count = db.query(AdminUser).filter(AdminUser.role == "master").count()
        if master_count <= 1:
            raise HTTPException(status_code=400, detail="Son master admin silinemez")

    username_deleted = target.username
    db.delete(target)
    db.commit()
    log_event("ADMIN_ACTION", "WARNING", actor=current.username,
              details=f"Admin silindi: {username_deleted}")
    return {"status": "success", "message": f"Admin '{username_deleted}' silindi"}


class ChangeEmailRequest(BaseModel):
    email: Optional[str] = None
    current_password: str

    @field_validator("email")
    @classmethod
    def _email_valid(cls, v):
        return validate_optional_email(v)


class ForgotPasswordRequest(BaseModel):
    # Reachable without logging in, and the value is written to the audit log.
    username: str = Field(max_length=64)


class ResetPasswordRequest(BaseModel):
    token: str = Field(max_length=512)
    new_password: str = Field(max_length=128)


@router.put("/me/email")
async def change_email(
    payload: ChangeEmailRequest,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_admin)
):
    # The email is the password-reset target, so changing it is a credential-grade
    # action — require the current password (blocks a hijacked session from
    # silently redirecting future reset links).
    if not verify_password(payload.current_password, admin.password_hash):
        raise HTTPException(status_code=400, detail="Mevcut şifre hatalı")
    admin.email = payload.email  # validated: None (clear) or a valid address
    db.commit()
    log_event("ADMIN_ACTION", "WARNING", actor=admin.username, details="Admin e-posta adresi değiştirildi")
    return {"status": "success"}


@router.post("/forgot-password")
async def forgot_password(
    request: Request,
    payload: ForgotPasswordRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db)
):
    ip = get_client_ip(request)
    if forgot_password_tracker.is_blocked(ip):
        return {"status": "success", "message": "E-posta adresi kayıtlıysa sıfırlama bağlantısı gönderildi."}
    forgot_password_tracker.record_failure(ip)
    log_event("ADMIN_ACTION", "INFO", ip_address=ip,
              details=f"Şifre sıfırlama isteği: {payload.username}")

    admin = db.query(AdminUser).filter(AdminUser.username == payload.username).first()
    if admin and admin.email and mail_service.is_smtp_configured(db):
        base = mail_service.public_base_url(db)
        # Without an absolute base the email would carry a relative, unclickable
        # link — and minting a reset token nobody can use is pointless. Skip and
        # log instead of sending a broken mail. (Response stays generic for
        # enumeration safety.)
        if not base:
            log_event("ADMIN_ACTION", "WARNING", ip_address=ip,
                      details="Şifre sıfırlama e-postası gönderilemedi: portal_url ayarı eksik (mutlak URL yok)")
        else:
            token = create_reset_token(admin.username, db)
            reset_url = f"{base}/admin/reset-password?token={token}"
            # After the response: inline SMTP made known usernames answer
            # measurably slower than unknown ones.
            background_tasks.add_task(mail_service.send_in_background,
                                      mail_service.send_admin_reset_email, admin.email, reset_url)
    return {"status": "success", "message": "E-posta adresi kayıtlıysa sıfırlama bağlantısı gönderildi."}


@router.post("/reset-password")
async def reset_password(
    payload: ResetPasswordRequest,
    db: Session = Depends(get_db)
):
    problem = new_password_problem(payload.new_password)
    if problem:
        raise HTTPException(status_code=400, detail=problem)
    admin = consume_reset_token(payload.token, db)
    if not admin:
        raise HTTPException(status_code=400, detail="Geçersiz, kullanılmış veya süresi dolmuş bağlantı")
    if not admin.is_active:
        raise HTTPException(status_code=403, detail="Hesap devre dışı — şifre sıfırlanamaz")

    admin.password_hash = get_password_hash(payload.new_password)
    admin.token_version = (admin.token_version or 0) + 1  # invalidate existing JWTs
    _revoke_trusted_devices(admin.id, db)
    db.query(AdminResetToken).filter(
        AdminResetToken.admin_id == admin.id,
        AdminResetToken.used_at == None,
    ).update({"used_at": datetime.datetime.utcnow()}, synchronize_session=False)
    db.commit()
    return {"status": "success", "message": "Şifre başarıyla sıfırlandı. Giriş yapabilirsiniz."}


class ChangeRoleRequest(BaseModel):
    role: str


@router.put("/users/{admin_id}/role", response_model=AdminUserOut)
async def change_admin_role(
    admin_id: int,
    payload: ChangeRoleRequest,
    db: Session = Depends(get_db),
    current: AdminUser = Depends(get_current_master_admin)
):
    if payload.role not in ("master", "admin"):
        raise HTTPException(status_code=400, detail="Geçersiz rol")

    target = db.query(AdminUser).filter(AdminUser.id == admin_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="Admin bulunamadı")

    first_admin = db.query(AdminUser).order_by(AdminUser.id).first()
    if target.id == first_admin.id:
        raise HTTPException(status_code=400, detail="İlk admin hesabının rolü değiştirilemez")

    if target.role == "master" and payload.role == "admin":
        master_count = db.query(AdminUser).filter(AdminUser.role == "master").count()
        if master_count <= 1:
            raise HTTPException(status_code=400, detail="Son master admin rolü düşürülemez")

    old_role = target.role
    target.role = payload.role
    db.commit()
    db.refresh(target)
    log_event("ADMIN_ACTION", "WARNING", actor=current.username,
              details=f"{target.username} kullanıcısının rolü değiştirildi: {old_role} → {payload.role}")
    return target


# ── Host health / reconcile ───────────────────────────────────────────────────

@router.get("/firewall-status")
async def get_firewall_status(admin: AdminUser = Depends(get_current_admin)):
    """Current host enforcement health — drives the admin UI degraded banner."""
    return device_lifecycle.host_status()


@router.post("/reconcile")
async def reconcile_firewall(
    db: Session = Depends(get_db),
    current: AdminUser = Depends(get_current_master_admin),
):
    """Repair host drift: rebuild firewall, push routes, CCD and management state."""
    report = device_lifecycle.reconcile(db)
    log_event("ADMIN_ACTION", "WARNING" if report["degraded"] else "INFO",
              actor=current.username,
              details=(f"Firewall reconcile — firewall_ok={report['firewall_ok']}, "
                       f"push_routes_ok={report['push_routes_ok']}, ccd_ok={report['ccd_ok']}, "
                       f"management_ok={report['management_ok']}, "
                       f"cihaz={report['device_count']}"))
    if not report["firewall_ok"] or not report["push_routes_ok"] or not report["ccd_ok"] or report["degraded"]:
        reason = report["reason"] or "host state senkronizasyonu tamamlanamadı"
        raise HTTPException(status_code=502, detail=f"Onarım tamamlanamadı: {reason}")
    return {"status": "success", "message": "Host durumu yeniden senkronize edildi", "report": report}
