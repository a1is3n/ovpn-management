from datetime import datetime, timedelta
from typing import Optional
import hashlib
import secrets
from jose import JWTError
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer
from jose import jwt
import bcrypt
from sqlalchemy.orm import Session
from backend.app.config import settings
from backend.app.database import get_db
from backend.app.models import AdminUser, AdminResetToken

# Setup oauth2 scheme
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="api/admin/login")

_TOTP_BOOTSTRAP_PATHS = {
    "/api/admin/me",
    "/api/admin/totp/setup",
    "/api/admin/totp/enable",
}

def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return bcrypt.checkpw(
            plain_password.encode('utf-8'), 
            hashed_password.encode('utf-8')
        )
    except Exception:
        return False

# bcrypt only reads the first 72 bytes, and bcrypt 5 raises instead of
# truncating — an unchecked long password surfaced as a bare HTTP 500.
# Bytes, not characters: Turkish letters take two each in UTF-8.
MAX_PASSWORD_BYTES = 72


def new_password_problem(password: str) -> Optional[str]:
    """Why a new admin password can't be used, or None if it can."""
    if len(password) < 8:
        return "Şifre en az 8 karakter olmalı"
    if len(password.encode("utf-8")) > MAX_PASSWORD_BYTES:
        return f"Şifre en fazla {MAX_PASSWORD_BYTES} bayt olabilir (Türkçe harfler 2 bayt sayılır)"
    return None


def get_password_hash(password: str) -> str:
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, settings.JWT_SECRET, algorithm=settings.JWT_ALGORITHM)
    return encoded_jwt


def _token_hash(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def create_admin_access_token(admin: AdminUser) -> str:
    """Full admin access token carrying the admin's current token_version, so a
    later password change/reset (which bumps token_version) invalidates it."""
    # `aid` pins the token to the account, not just the name: after a rename or
    # delete+recreate, a new admin with the old username and token_version 0
    # would otherwise accept the previous holder's still-valid tokens.
    return create_access_token({"sub": admin.username, "aid": admin.id, "tv": admin.token_version})

async def get_current_admin(
    request: Request,
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db)
) -> AdminUser:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, settings.JWT_SECRET, algorithms=[settings.JWT_ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise credentials_exception
        # Full admin tokens carry no scope or one-purpose claims. Reject scoped
        # tickets (totp_pending, sse, export, portal) and password-reset tokens.
        if payload.get("scope") is not None or payload.get("purpose") is not None:
            raise credentials_exception
    except JWTError:
        raise credentials_exception

    admin = db.query(AdminUser).filter(AdminUser.username == username).first()
    if admin is None or not admin.is_active:
        raise credentials_exception
    # token_version mismatch → token was issued before a password change/reset.
    if payload.get("tv") != admin.token_version:
        raise credentials_exception
    # Tokens minted before `aid` existed lack it; they expire within
    # ACCESS_TOKEN_EXPIRE_MINUTES, after which every token carries it.
    if "aid" in payload and payload["aid"] != admin.id:
        raise credentials_exception
    if not admin.totp_enabled and request.url.path not in _TOTP_BOOTSTRAP_PATHS:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="2FA kurulumu zorunlu. Devam etmeden önce iki faktörlü doğrulamayı etkinleştirin.",
        )

    return admin


def create_reset_token(username: str, db: Session | None = None) -> str:
    """Create a short-lived JWT for admin password reset (30 min).

    With a DB the token is bound to the account (`aid`) and its current
    `token_version` (`tv`): a rename or password change voids the link, and it
    can never land on another account that later takes the same username."""
    expires_delta = timedelta(minutes=30)
    expires_at = datetime.utcnow() + expires_delta
    data = {"sub": username, "purpose": "admin_reset", "jti": secrets.token_urlsafe(24)}
    admin = None
    if db is not None:
        admin = db.query(AdminUser).filter(AdminUser.username == username).first()
        if admin:
            data["aid"] = admin.id
            data["tv"] = admin.token_version
    token = create_access_token(data=data, expires_delta=expires_delta)
    if admin is not None:
        db.add(AdminResetToken(
            admin_id=admin.id,
            token_hash=_token_hash(token),
            expires_at=expires_at,
        ))
        db.commit()
    return token


def consume_reset_token(token: str, db: Session) -> Optional[AdminUser]:
    """Validate a reset token and mark it used in the caller's transaction.

    Returns the admin the token was ISSUED for — found through the stored
    record's admin_id, never by the username claim — or None."""
    try:
        payload = jwt.decode(token, settings.JWT_SECRET, algorithms=[settings.JWT_ALGORITHM])
    except JWTError:
        return None
    if payload.get("purpose") != "admin_reset" or not payload.get("sub") or not payload.get("jti"):
        return None
    record = db.query(AdminResetToken).filter(
        AdminResetToken.token_hash == _token_hash(token),
        AdminResetToken.used_at == None,
        AdminResetToken.expires_at > datetime.utcnow(),
    ).first()
    if not record:
        return None
    admin = db.query(AdminUser).filter(AdminUser.id == record.admin_id).first()
    if (admin is None
            or payload.get("aid") != admin.id
            or payload.get("tv") != admin.token_version
            or payload.get("sub") != admin.username):
        return None
    record.used_at = datetime.utcnow()
    return admin


async def get_current_master_admin(
    admin: AdminUser = Depends(get_current_admin)
) -> AdminUser:
    if admin.role != "master":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Bu işlem için Master Admin yetkisi gereklidir"
        )
    return admin
