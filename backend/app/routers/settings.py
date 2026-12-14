from typing import Optional
from urllib.parse import urlparse
from fastapi.concurrency import run_in_threadpool
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session
from pydantic import BaseModel, EmailStr
from backend.app.database import get_db
from backend.app.auth import get_current_admin, get_current_master_admin
from backend.app.models import AdminUser, SystemSetting
from backend.app.services import mail_service, openvpn_manager, client_config
from backend.app.services.device_lifecycle import commit_with_firewall
from backend.app.services.log_service import log_event, get_client_ip
from backend.app.services.openvpn_manager import (
    normalize_vpn_routes, write_push_routes_file, signal_sighup, get_static_routes,
    get_dns_servers
)

router = APIRouter(prefix="/api/settings", tags=["settings"])

def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _normalize_portal_url(value: str) -> str:
    url = str(value or "").strip()
    if not url:
        return ""
    if _has_control_chars(url):
        raise HTTPException(status_code=400, detail="Portal URL kontrol karakteri içeremez")
    if any(ch.isspace() or ch in {'"', "'", "<", ">"} for ch in url):
        raise HTTPException(status_code=400, detail="Portal URL geçersiz karakter içeremez")
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise HTTPException(status_code=400, detail="Portal URL http/https tam URL olmalı")
    return url


def _normalize_smtp_port(value: str) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    try:
        port = int(raw)
    except ValueError:
        raise HTTPException(status_code=400, detail="SMTP port sayısal olmalı")
    if port < 1 or port > 65535:
        raise HTTPException(status_code=400, detail="SMTP port 1-65535 arasında olmalı")
    return str(port)


def _normalize_client_settings(updates: dict) -> None:
    for key, normalizer in (("openvpn_ca_cert", client_config.normalize_ca_cert),
                            ("openvpn_tls_auth_key", client_config.normalize_tls_auth_key)):
        if key in updates and updates[key] is not None:
            try:
                updates[key] = normalizer(str(updates[key]))
            except ValueError as e:
                raise HTTPException(status_code=400, detail=str(e))
    if "smtp_port" in updates and updates["smtp_port"] is not None:
        updates["smtp_port"] = _normalize_smtp_port(updates["smtp_port"])
    if "portal_url" in updates and updates["portal_url"] is not None:
        updates["portal_url"] = _normalize_portal_url(str(updates["portal_url"]))
    if "openvpn_endpoint" in updates and updates["openvpn_endpoint"] is not None:
        endpoint = str(updates["openvpn_endpoint"]).strip()
        if endpoint:
            try:
                endpoint = client_config.normalize_openvpn_endpoint(endpoint)
            except ValueError as e:
                raise HTTPException(status_code=400, detail=str(e))
        updates["openvpn_endpoint"] = endpoint
    if "openvpn_port" in updates and updates["openvpn_port"] is not None:
        try:
            updates["openvpn_port"] = client_config.normalize_openvpn_port(updates["openvpn_port"])
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
    if "openvpn_proto" in updates and updates["openvpn_proto"] is not None:
        try:
            updates["openvpn_proto"] = client_config.normalize_openvpn_proto(str(updates["openvpn_proto"]))
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
    if "vpn_dns_servers" in updates and updates["vpn_dns_servers"] is not None:
        try:
            updates["vpn_dns_servers"] = ", ".join(
                openvpn_manager.normalize_dns_servers(str(updates["vpn_dns_servers"]))
            )
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
    if "vpn_routes" in updates and updates["vpn_routes"] is not None:
        try:
            updates["vpn_routes"] = normalize_vpn_routes(str(updates["vpn_routes"]))
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))


def _apply_push_routes_or_502(db: Session, write_file: bool = True) -> None:
    """Write the global route + DNS pushes and reload OpenVPN, surfacing host
    failures honestly."""
    if write_file and not write_push_routes_file(get_static_routes(db), get_dns_servers(db)):
        raise HTTPException(
            status_code=502,
            detail="Global route/DNS dosyası yazılamadı — ayar DB'ye kaydedildi ancak host uygulanamadı; Firewall'ı Onar ile yeniden deneyin",
        )
    if not signal_sighup():
        raise HTTPException(
            status_code=502,
            detail="OpenVPN global route/DNS reload (SIGHUP) başarısız — ayar DB'ye kaydedildi ancak bağlı client'lar henüz yeni ayarları alamadı",
        )


class SettingsUpdate(BaseModel):
    smtp_host: Optional[str] = None
    smtp_port: Optional[str] = None
    smtp_username: Optional[str] = None
    smtp_password: Optional[str] = None
    smtp_sender: Optional[str] = None
    portal_url: Optional[str] = None
    vpn_dns_servers: Optional[str] = None
    # OpenVPN-specific settings (CA cert and TLS-auth key can be pasted here)
    openvpn_ca_cert: Optional[str] = None
    openvpn_tls_auth_key: Optional[str] = None
    openvpn_endpoint: Optional[str] = None
    openvpn_port: Optional[str] = None
    openvpn_proto: Optional[str] = None
    vpn_routes: Optional[str] = None


class SmtpTestRequest(BaseModel):
    smtp_host: str
    smtp_port: str
    smtp_username: str
    smtp_password: Optional[str] = None
    smtp_sender: str
    test_recipient: EmailStr  # validated → blocks header injection / malformed addrs


@router.get("")
async def get_settings(db: Session = Depends(get_db), admin: AdminUser = Depends(get_current_admin)):
    rows = db.query(SystemSetting).all()
    config = {s.key: s.value for s in rows}
    has_password = bool(config.get("smtp_password"))
    has_ca_cert = bool(config.get("openvpn_ca_cert"))
    has_tls_auth = bool(config.get("openvpn_tls_auth_key"))
    return {
        "smtp_host": config.get("smtp_host", ""),
        "smtp_port": config.get("smtp_port", "587"),
        "smtp_username": config.get("smtp_username", ""),
        "smtp_sender": config.get("smtp_sender", ""),
        "portal_url": config.get("portal_url", ""),
        "has_password": has_password,
        "vpn_dns_servers": config.get("vpn_dns_servers", ""),
        "openvpn_endpoint": config.get("openvpn_endpoint", ""),
        "openvpn_port": config.get("openvpn_port", "1194"),
        "openvpn_proto": config.get("openvpn_proto", "udp"),
        # True only when a real endpoint resolves (not the VPN_SERVER_IP placeholder)
        # — lets the UI flag that downloads would produce non-connecting profiles.
        "endpoint_configured": client_config.endpoint_configured(db),
        "has_ca_cert": has_ca_cert,
        "has_tls_auth_key": has_tls_auth,
        "vpn_routes": config.get("vpn_routes", ""),
    }


# Settings whose value must never reach a log line, and settings whose value is
# too long to be useful there. Both are reported as "changed" with no content.
_SECRET_SETTINGS = {"smtp_password"}
_BULKY_SETTINGS = {"openvpn_ca_cert", "openvpn_tls_auth_key"}

_SETTING_LABELS = {
    "smtp_host": "SMTP sunucu", "smtp_port": "SMTP port",
    "smtp_username": "SMTP kullanıcı", "smtp_password": "SMTP şifre",
    "smtp_sender": "SMTP gönderen", "portal_url": "Portal URL",
    "vpn_dns_servers": "DNS sunucuları", "vpn_routes": "Global route'lar",
    "openvpn_ca_cert": "CA sertifikası", "openvpn_tls_auth_key": "TLS-auth anahtarı",
    "openvpn_endpoint": "OpenVPN adresi", "openvpn_port": "OpenVPN portu",
    "openvpn_proto": "OpenVPN protokolü",
}


def _describe_change(key: str, before: str, after: str) -> str:
    label = _SETTING_LABELS.get(key, key)
    if key in _SECRET_SETTINGS:
        return f"{label}: değiştirildi"
    if key in _BULKY_SETTINGS:
        return f"{label}: değiştirildi ({len(after)} karakter)"
    return f"{label}: '{before}' → '{after}'"


def _setting_value(db: Session, key: str) -> str:
    row = db.query(SystemSetting).filter(SystemSetting.key == key).first()
    return row.value if row and row.value else ""


@router.put("")
async def update_settings(
    payload: SettingsUpdate,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_master_admin)
):
    updates = payload.model_dump(exclude_unset=True)
    _normalize_client_settings(updates)
    # Compare against the stored values: the frontend resubmits every field on
    # save, and an unchanged vpn_routes must NOT trigger SIGHUP (it disconnects
    # every connected client). Same guard skips a pointless firewall rebuild
    # when the DNS list is untouched.
    dns_changed = (
        "vpn_dns_servers" in updates
        and updates["vpn_dns_servers"] is not None
        and str(updates["vpn_dns_servers"]) != _setting_value(db, "vpn_dns_servers")
    )
    routes_changed = (
        "vpn_routes" in updates
        and updates["vpn_routes"] is not None
        and str(updates["vpn_routes"]) != _setting_value(db, "vpn_routes")
    )

    # Snapshot before writing: the audit line is the only record of what a
    # setting used to be. Without it, "when did DNS move to .15" had no answer
    # and the answer mattered — the old servers stopped being reachable.
    changes = []
    for key, value in updates.items():
        if value is None:
            continue
        if key == "smtp_password" and value == "":
            continue
        before = _setting_value(db, key)
        if str(value) != before:
            changes.append(_describe_change(key, before, str(value)))
        setting = db.query(SystemSetting).filter(SystemSetting.key == key).first()
        if setting:
            setting.value = str(value)
        else:
            db.add(SystemSetting(key=key, value=str(value)))
    db.flush()

    # DNS servers are embedded in chain_global AND pushed via push-routes.conf.
    # The file is written first: once the firewall allows only the new
    # servers, a failed write would leave clients asking servers nft now
    # rejects — name resolution down for every VPN user. Written first, a
    # failure changes nothing, and a failed firewall apply restores the file.
    if dns_changed:
        if not write_push_routes_file(get_static_routes(db), get_dns_servers(db)):
            db.rollback()
            raise HTTPException(
                status_code=502,
                detail="Global route/DNS dosyası yazılamadı — DNS değişikliği uygulanmadı",
            )
        try:
            commit_with_firewall(db)
        except Exception:
            # commit_with_firewall rolled the DB back; put the file back too.
            write_push_routes_file(get_static_routes(db), get_dns_servers(db))
            raise
    else:
        db.commit()

    # Signal OpenVPN to reload when routes or DNS change (routes-only changes
    # write the file here too). All clients reconnect and pick up the new
    # global settings; DNS is pushed, not baked into profiles, so a change
    # reaches already-installed profiles too.
    if routes_changed or dns_changed:
        # Off the event loop: signal_sighup waits up to 12 s for OpenVPN to
        # come back, and inline that froze the whole panel meanwhile.
        await run_in_threadpool(_apply_push_routes_or_502, db, not dns_changed)

    # Logged after the host work: a 502 above means the host never took the
    # change, and an audit line claiming it did would be worse than none.
    if changes:
        log_event("ADMIN_ACTION", actor=admin.username,
                  ip_address=get_client_ip(request),
                  details="Ayarlar güncellendi — " + "; ".join(changes))

    return {"status": "success", "message": "Sistem ayarları başarıyla güncellendi"}


@router.post("/test")
async def test_smtp(
    payload: SmtpTestRequest,
    db: Session = Depends(get_db),
    # Master-only like PUT /settings: the fallback below sends mail with the
    # STORED smtp_password, so a non-master admin could otherwise use the
    # corporate SMTP account to mail arbitrary recipients.
    admin: AdminUser = Depends(get_current_master_admin)
):
    config = payload.model_dump()
    if not config.get("smtp_password"):
        existing = db.query(SystemSetting).filter(SystemSetting.key == "smtp_password").first()
        if existing:
            config["smtp_password"] = existing.value
        else:
            raise HTTPException(status_code=400, detail="SMTP şifresi girilmelidir")
    try:
        await run_in_threadpool(mail_service.send_test_email, config, payload.test_recipient)
        return {"status": "success", "message": f"Test e-postası gönderildi: {payload.test_recipient}"}
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"SMTP Bağlantı Hatası: {str(e)}")
