"""VPN User Portal — user-facing device inventory and downloads.

Users login with email + passcode, then can:
- Add devices only if an admin enables the per-user portal permission
- Download .ovpn config
- Delete devices only if an admin enables the per-user portal permission
- Request a new passcode
"""
import secrets
from datetime import timedelta
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import Response
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt
from pydantic import BaseModel, Field
from slowapi import Limiter
from sqlalchemy.orm import Session

from backend.app.database import get_db
from backend.app.auth import create_access_token, verify_password, get_password_hash
from backend.app.config import settings
from backend.app.models import VpnUser, VpnDevice
from backend.app.schemas import LowerEmail, Token, VpnDeviceCreate, VpnDeviceOut
from backend.app.services import openvpn_manager, device_lifecycle, client_config
from backend.app.services.device_limits import effective_device_limit
from backend.app.services.log_service import log_event, get_client_ip
from backend.app.services.rate_limit import portal_login_tracker

# CF-aware key func so slowapi sees the real client IP behind Cloudflare Tunnel
limiter = Limiter(key_func=get_client_ip)
router = APIRouter(prefix="/api/portal", tags=["user_portal"])

# Computed once at import time — used in constant-time login path to prevent
# user enumeration. Computing bcrypt on every request would create a timing
# difference (invalid email: 2×bcrypt; valid email: 1×bcrypt).
_DUMMY_HASH: str = get_password_hash("dummy_constant_time_placeholder")

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/portal/login", auto_error=False)


# ─── Auth ─────────────────────────────────────────────────────────────────────

class PortalLoginPayload(BaseModel):
    email: LowerEmail
    passcode: str = Field(max_length=128)


class ResendPasscodePayload(BaseModel):
    email: LowerEmail


def get_current_portal_user(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)) -> VpnUser:
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")
    try:
        payload = jwt.decode(token, settings.JWT_SECRET, algorithms=[settings.JWT_ALGORITHM])
        email: str = payload.get("sub")
        scope: str = payload.get("scope", "")
        if not email or scope != "portal":
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
    except JWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")

    user = db.query(VpnUser).filter(VpnUser.email == email, VpnUser.is_active == True).first()
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found or inactive")
    # token_version mismatch → token was issued before a passcode change/reset.
    if payload.get("tv") != user.token_version:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
    return user


@router.post("/login", response_model=Token)
async def portal_login(request: Request, payload: PortalLoginPayload, db: Session = Depends(get_db)):
    client_ip = get_client_ip(request)

    if portal_login_tracker.is_blocked(client_ip):
        raise HTTPException(status_code=429, detail="Çok fazla başarısız giriş denemesi. Lütfen 5 dakika bekleyin.")

    # Constant-time lookup to prevent user enumeration
    user = db.query(VpnUser).filter(VpnUser.email == payload.email).first()
    stored_hash = user.passcode_hash if user else _DUMMY_HASH
    valid = verify_password(payload.passcode, stored_hash)

    if not valid or not user or not user.is_active:
        portal_login_tracker.record_failure(client_ip)
        log_event("PORTAL_LOGIN_FAIL", "WARNING", actor=payload.email, ip_address=client_ip,
                  details="Geçersiz e-posta veya geçiş kodu")
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="E-posta veya geçiş kodu hatalı")

    portal_login_tracker.reset(client_ip)
    log_event("PORTAL_LOGIN", "INFO", actor=user.email, ip_address=client_ip,
              details="Portal girişi başarılı")
    access_token = create_access_token(data={"sub": user.email, "scope": "portal", "tv": user.token_version})
    return {"access_token": access_token, "token_type": "bearer"}


_RESET_PURPOSE = "portal_passcode_reset"
_RESET_TTL_MINUTES = 30


@router.post("/resend-passcode")
@limiter.limit("3/15minutes")
async def resend_passcode(request: Request, payload: ResendPasscodePayload,
                          background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    """Self-service: email a link that lets the user rotate their passcode.
    Always returns 200 (no enumeration).

    Deliberately does NOT change the passcode. It used to rotate it on the spot,
    and since the passcode is also the VPN password, anyone who knew an
    employee's address could drop them off the VPN (the next renegotiation
    re-auths with the cached old code). Rotation now requires proving mailbox
    access via /confirm-passcode-reset.
    """
    user = db.query(VpnUser).filter(VpnUser.email == payload.email).first()
    if user and user.is_active:
        from backend.app.services import mail_service
        base = mail_service.public_base_url(db)
        if not base:
            log_event("PORTAL_ACTION", "WARNING", actor=user.email, ip_address=get_client_ip(request),
                      details="Geçiş kodu yenileme bağlantısı gönderilemedi: portal_url ayarı eksik (mutlak URL yok)")
        else:
            # Bound to the current token_version: rotating bumps it, so the link
            # is single-use and dies with any other passcode change.
            token = create_access_token(
                {"sub": user.email, "purpose": _RESET_PURPOSE, "tv": user.token_version},
                expires_delta=timedelta(minutes=_RESET_TTL_MINUTES),
            )
            # After the response: inline SMTP made registered addresses
            # answer measurably slower than unknown ones.
            background_tasks.add_task(mail_service.send_in_background,
                                      mail_service.send_portal_reset_link_email,
                                      user.email, f"{base}/portal/reset-passcode?token={token}")
    return {"status": "ok", "message": "E-posta adresiniz kayıtlıysa yenileme bağlantısı gönderildi"}


class ConfirmPasscodeResetPayload(BaseModel):
    token: str = Field(max_length=2048)


@router.post("/confirm-passcode-reset")
@limiter.limit("10/15minutes")
async def confirm_passcode_reset(request: Request, payload: ConfirmPasscodeResetPayload,
                                 db: Session = Depends(get_db)):
    """Rotate the passcode after the emailed link is confirmed; returns it once.

    A POST behind a button (not the GET of the link itself), so mail scanners
    that pre-fetch links can't burn the token or rotate anything.
    """
    invalid = HTTPException(status_code=400, detail="Bağlantı geçersiz veya süresi dolmuş — yeni bir bağlantı isteyin")
    try:
        claims = jwt.decode(payload.token, settings.JWT_SECRET, algorithms=[settings.JWT_ALGORITHM])
    except JWTError:
        raise invalid
    if claims.get("purpose") != _RESET_PURPOSE or not claims.get("sub"):
        raise invalid
    user = db.query(VpnUser).filter(VpnUser.email == claims["sub"], VpnUser.is_active == True).first()
    if not user or claims.get("tv") != user.token_version:
        raise invalid

    raw_passcode = secrets.token_urlsafe(12)
    user.passcode_hash = get_password_hash(raw_passcode)
    user.token_version = (user.token_version or 0) + 1  # single-use link + drops old portal JWTs
    db.commit()
    # Also mail the new code: the account-creation flow does, so users expect a
    # record in their inbox. Best-effort — the page already showed it once, and
    # a mail failure must not make the rotation look failed.
    from backend.app.services import mail_service
    emailed = False
    try:
        emailed = await run_in_threadpool(
            mail_service.send_portal_credentials_email, db, user.email, user.email, raw_passcode)
    except Exception as e:
        print(f"[Portal] Yeni geçiş kodu e-postası gönderilemedi: {e}")

    log_event("PORTAL_ACTION", "INFO", actor=user.email, ip_address=get_client_ip(request),
              details=f"Geçiş kodu e-posta bağlantısıyla yenilendi (e-posta: {'gönderildi' if emailed else 'gönderilemedi'})")
    return {"status": "ok", "email": user.email, "passcode": raw_passcode, "emailed": emailed}


# ─── User info ────────────────────────────────────────────────────────────────

@router.get("/me")
async def get_portal_user(user: VpnUser = Depends(get_current_portal_user)):
    return {
        "id": user.id,
        "email": user.email,
        "full_name": user.full_name,
        "is_active": user.is_active,
        "group_id": user.group_id,
        "groups": [{"id": g.id, "name": g.name} for g in user.groups],
        "portal_can_create_devices": user.portal_can_create_devices,
        "portal_can_delete_devices": user.portal_can_delete_devices,
        "devices": [
            {
                "id": d.id,
                "name": d.name,
                "device_username": d.device_username,
                "assigned_ip": d.assigned_ip,
                "is_active": d.is_active,
                "last_seen_at": d.last_seen_at.isoformat() + "Z" if d.last_seen_at else None,
            }
            for d in user.devices
        ],
    }


# ─── Devices ──────────────────────────────────────────────────────────────────

@router.post("/devices", response_model=VpnDeviceOut, status_code=201)
@limiter.limit("10/hour")
async def portal_add_device(
    request: Request,
    device_in: VpnDeviceCreate,
    db: Session = Depends(get_db),
    user: VpnUser = Depends(get_current_portal_user)
):
    if not user.portal_can_create_devices:
        raise HTTPException(status_code=403, detail="Portal cihaz ekleme izniniz yok")

    # check-then-insert is race-free under the single-worker/async invariant —
    # see the same check in routers/users.py.
    device_count = db.query(VpnDevice).filter(VpnDevice.user_id == user.id).count()
    limit = effective_device_limit(user)
    if device_count >= limit:
        raise HTTPException(status_code=400, detail=f"Cihaz limiti dolu ({limit}) — limiti kullanıcı bazında yükseltebilirsiniz")

    if db.query(VpnDevice).filter(VpnDevice.user_id == user.id, VpnDevice.name == device_in.name).first():
        raise HTTPException(status_code=400, detail="Device name already in use")

    # Lifecycle service: allocate IP/username, persist, apply firewall, write CCD —
    # rolls the device back (502) if the firewall apply or CCD write fails.
    device = device_lifecycle.create_device(db, user, device_in.name)

    log_event("DEVICE_CREATE", "INFO", actor=user.email, device_name=device_in.name,
              details=f"Portal üzerinden cihaz eklendi. IP: {device.assigned_ip}, Username: {device.device_username}")
    return device


@router.delete("/devices/{device_id}")
@limiter.limit("20/hour")
async def portal_delete_device(
    request: Request,
    device_id: int,
    db: Session = Depends(get_db),
    user: VpnUser = Depends(get_current_portal_user)
):
    if not user.portal_can_delete_devices:
        raise HTTPException(status_code=403, detail="Portal cihaz silme izniniz yok")

    device = db.query(VpnDevice).filter(VpnDevice.id == device_id, VpnDevice.user_id == user.id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")

    device_name = device.name
    device_lifecycle.delete_device(db, device)
    log_event("DEVICE_DELETE", "WARNING", actor=user.email, device_name=device_name,
              details="Portal üzerinden cihaz silindi")
    return {"status": "success", "message": f"Device '{device_name}' deleted"}


@router.get("/devices/{device_id}/package")
async def portal_get_device_package(
    device_id: int,
    db: Session = Depends(get_db),
    user: VpnUser = Depends(get_current_portal_user),
):
    """Return a ZIP install bundle: .ovpn profile + per-platform install guides."""
    device = db.query(VpnDevice).filter(VpnDevice.id == device_id, VpnDevice.user_id == user.id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    try:
        zip_bytes = client_config.generate_install_package(device, user, db)
    except client_config.ServerConfigError as e:
        raise HTTPException(status_code=409, detail=str(e))
    zip_filename = f"{client_config.safe_download_stem(device.device_username)}_vpn_kurulum.zip"
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{zip_filename}"'},
    )


class EmbeddedConfigPayload(BaseModel):
    passcode: str


@router.post("/devices/{device_id}/config-embedded")
@limiter.limit("10/15minutes")
async def portal_get_device_config_embedded(
    device_id: int,
    payload: EmbeddedConfigPayload,
    request: Request,
    db: Session = Depends(get_db),
    user: VpnUser = Depends(get_current_portal_user),
):
    """Return the .ovpn with the passcode embedded (keyboard-less clients).

    The passcode is re-entered here on purpose: it is stored only as a bcrypt
    hash, so this is the one moment the panel can see it. Rate-limited so a
    stolen portal session can't use the endpoint as a passcode oracle.
    """
    device = db.query(VpnDevice).filter(VpnDevice.id == device_id, VpnDevice.user_id == user.id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    if not verify_password(payload.passcode, user.passcode_hash or ""):
        log_event("PORTAL_ACTION", "WARNING", actor=user.email, device_name=device.name,
                  ip_address=get_client_ip(request),
                  details="Gömülü profil isteği reddedildi: geçiş kodu hatalı")
        raise HTTPException(status_code=401, detail="Geçiş kodu hatalı")

    try:
        ovpn_content = client_config.embed_credentials(
            client_config.generate_ovpn_config(device, user, db),
            device.device_username,
            payload.passcode,
        )
    except client_config.ServerConfigError as e:
        raise HTTPException(status_code=409, detail=str(e))

    log_event("PORTAL_ACTION", "INFO", actor=user.email, device_name=device.name,
              ip_address=get_client_ip(request),
              details="Parolası gömülü .ovpn profili indirildi")
    return {
        "filename": f"{client_config.safe_download_stem(device.device_username)}-gomulu.ovpn",
        "content": ovpn_content,
        "device_username": device.device_username,
    }


@router.get("/devices/{device_id}/config")
async def portal_get_device_config(
    device_id: int,
    db: Session = Depends(get_db),
    user: VpnUser = Depends(get_current_portal_user)
):
    """Return .ovpn config content for download."""
    device = db.query(VpnDevice).filter(VpnDevice.id == device_id, VpnDevice.user_id == user.id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")

    try:
        ovpn_content = client_config.generate_ovpn_config(device, user, db)
    except client_config.ServerConfigError as e:
        raise HTTPException(status_code=409, detail=str(e))
    return {
        "filename": f"{client_config.safe_download_stem(device.device_username)}.ovpn",
        "content": ovpn_content,
        "device_username": device.device_username,
        "note": "Bağlanırken kullanıcı adı olarak device_username, şifre olarak geçiş kodunuzu kullanın.",
    }
