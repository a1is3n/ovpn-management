import datetime
from typing import Iterable, Optional
from fastapi import Request
from sqlalchemy.orm import Session
from backend.app.database import SessionLocal
from backend.app.models import SystemLog, VpnUser


def get_client_ip(request: Request) -> str:
    """Extract real client IP, handling Cloudflare Tunnel headers.

    SECURITY: these headers are client-controlled and trusted ONLY because the
    app binds 127.0.0.1:8001 and is reachable solely through cloudflared (which
    sets CF-Connecting-IP). This value drives login rate-limiting and audit logs,
    so a spoofable path would let an attacker reset the per-IP failure counter
    and forge audit IPs. If you ever expose the port directly or add another
    proxy, strip/validate these headers (only trust the immediate proxy).
    """
    cf_ip = request.headers.get("CF-Connecting-IP")
    if cf_ip:
        return cf_ip
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def log_event(
    event_type: str,
    severity: str = "INFO",
    actor: str = None,
    device_name: str = None,
    ip_address: str = None,
    details: str = None,
) -> None:
    """Write a log entry using an isolated DB session. Never raises."""
    try:
        db = SessionLocal()
        try:
            entry = SystemLog(
                timestamp=datetime.datetime.utcnow(),
                event_type=event_type,
                severity=severity,
                actor=actor,
                device_name=device_name,
                ip_address=ip_address,
                details=details,
            )
            db.add(entry)
            db.commit()
        finally:
            db.close()
    except Exception as e:
        print(f"[log_service] Failed to write log ({event_type}): {e}")


def resolve_user_names(db: Session, emails: Iterable[Optional[str]]) -> dict[str, str]:
    """Map VPN user email → full_name for the given actor emails.

    SystemLog and VpnDailyUsage denormalize only the email, so a person's name is
    resolved at read time. Emails with no matching user (deleted) or no full_name
    are absent from the map — callers fall back to the email. Admin actors are
    usernames, not emails, so they never match and stay as-is.
    """
    wanted = {e for e in emails if e}
    if not wanted:
        return {}
    rows = (
        db.query(VpnUser.email, VpnUser.full_name)
        .filter(VpnUser.email.in_(wanted))
        .all()
    )
    return {email: full_name for email, full_name in rows if full_name}
