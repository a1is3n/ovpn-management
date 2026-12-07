import secrets
from typing import Optional
from fastapi.concurrency import run_in_threadpool
from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import Response
from pydantic import BaseModel, field_validator
from sqlalchemy.orm import Session, joinedload
from sqlalchemy import or_
from backend.app.database import get_db
from backend.app.auth import get_current_admin, get_password_hash
from backend.app.config import settings
from backend.app.models import AdminUser, VpnUser, VpnDevice, Group, SystemLog, VpnDailyUsage
from backend.app.schemas import VpnUserCreate, VpnUserUpdate, VpnUserOut, VpnDeviceCreate, VpnDeviceOut, PaginatedUsersOut, validate_device_name
from backend.app.services import openvpn_manager, mail_service, device_lifecycle, client_config
from backend.app.services.device_limits import effective_device_limit
from backend.app.services.log_service import log_event
from backend.app.services.search import like_term

router = APIRouter(prefix="/api/users", tags=["users"])


class DeviceRenameRequest(BaseModel):
    name: str

    @field_validator("name")
    @classmethod
    def _name_valid(cls, v: str) -> str:
        return validate_device_name(v)


def _get_user_or_404(user_id: int, db: Session) -> VpnUser:
    user = db.query(VpnUser).filter(VpnUser.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return user


def _resolve_groups(db: Session, group_ids: list[int]) -> list[Group]:
    ids = []
    seen = set()
    for gid in group_ids:
        if gid and gid not in seen:
            seen.add(gid)
            ids.append(gid)
    if not ids:
        return []
    groups = db.query(Group).filter(Group.id.in_(ids)).all()
    found = {g.id for g in groups}
    missing = [gid for gid in ids if gid not in found]
    if missing:
        raise HTTPException(status_code=404, detail=f"Group not found: {missing[0]}")
    return sorted(groups, key=lambda g: ids.index(g.id))


def _requested_group_ids(group_id: int | None, group_ids: list[int] | None) -> list[int]:
    if group_ids is not None and len(group_ids) > 0:
        return group_ids
    return [group_id] if group_id else []


def _group_names(groups) -> str:
    return ", ".join(sorted(g.name for g in groups)) or "yok"


def _audit_snapshot(user: VpnUser) -> dict:
    """The access-relevant fields of a user, as they should read in an audit
    line. Name and note edits are left out — they grant nothing."""
    return {
        "durum": "aktif" if user.is_active else "pasif",
        "erişim profilleri": _group_names(user.groups),
        "özel route": user.custom_routes or "yok",
        "cihaz limiti": str(user.max_devices) if user.max_devices is not None else "varsayılan",
        "portalda cihaz ekleme": "açık" if user.portal_can_create_devices else "kapalı",
        "portalda cihaz silme": "açık" if user.portal_can_delete_devices else "kapalı",
    }


@router.get("", response_model=PaginatedUsersOut)
async def list_users(
    limit: int = Query(25, ge=1, le=100),
    offset: int = Query(0, ge=0),
    search: Optional[str] = Query(None),
    group_id: Optional[int] = Query(None),
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_admin),
):
    query = db.query(VpnUser)
    if search:
        term = like_term(search)
        query = query.filter(or_(
            VpnUser.email.ilike(term, escape="\\"),
            VpnUser.full_name.ilike(term, escape="\\"),
            VpnUser.notes.ilike(term, escape="\\"),
        ))
    if group_id is not None:
        query = query.filter(or_(VpnUser.group_id == group_id, VpnUser.groups.any(Group.id == group_id)))
    total = query.count()
    page_size = limit
    page = (offset // page_size) + 1
    total_pages = (total + page_size - 1) // page_size if total else 1
    users = query.options(joinedload(VpnUser.group), joinedload(VpnUser.groups), joinedload(VpnUser.devices)).order_by(VpnUser.id.desc()).offset(offset).limit(limit).all()
    return {"items": users, "total": total, "page": page, "page_size": page_size, "total_pages": total_pages}


@router.post("", response_model=VpnUserOut, status_code=status.HTTP_201_CREATED)
async def create_user(
    user_in: VpnUserCreate,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_admin)
):
    if db.query(VpnUser).filter(VpnUser.email == user_in.email).first():
        raise HTTPException(status_code=400, detail="Email already registered")
    groups = _resolve_groups(db, _requested_group_ids(user_in.group_id, user_in.group_ids))

    raw_passcode = secrets.token_urlsafe(12)
    custom_routes = ""
    if user_in.custom_routes:
        try:
            custom_routes = openvpn_manager.normalize_vpn_routes(user_in.custom_routes)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))

    user = VpnUser(
        email=user_in.email,
        full_name=user_in.full_name or None,
        notes=user_in.notes,
        max_devices=user_in.max_devices,
        passcode_hash=get_password_hash(raw_passcode),
        is_active=True,
        group_id=groups[0].id if groups else None,
        portal_can_create_devices=user_in.portal_can_create_devices,
        portal_can_delete_devices=user_in.portal_can_delete_devices,
        custom_routes=custom_routes,
    )
    user.groups = groups
    db.add(user)
    db.commit()
    db.refresh(user)

    log_event("ADMIN_ACTION", "INFO", actor=admin.username,
              details=f"Kullanıcı oluşturuldu: {user.email} (erişim profilleri: {_group_names(groups)})")

    sent = False
    try:
        sent = await run_in_threadpool(
            mail_service.send_portal_credentials_email, db, user.email, user.email, raw_passcode)
    except Exception as e:
        print(f"[Users] Email send failed for {user.email}: {e}")

    result = VpnUserOut.model_validate(user)
    # Hand the passcode back exactly once so the admin can see/copy it on screen.
    # It's never recoverable after this response (only the bcrypt hash is stored).
    result.one_time_passcode = raw_passcode
    result.credentials_emailed = sent
    return result


@router.get("/{user_id}", response_model=VpnUserOut)
async def get_user(user_id: int, db: Session = Depends(get_db), admin: AdminUser = Depends(get_current_admin)):
    return _get_user_or_404(user_id, db)


@router.put("/{user_id}", response_model=VpnUserOut)
async def update_user(
    user_id: int,
    user_in: VpnUserUpdate,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_admin)
):
    user = _get_user_or_404(user_id, db)
    was_active = user.is_active
    old_group_id = user.group_id
    old_group_ids = {g.id for g in user.groups}
    before = _audit_snapshot(user)

    old_email = user.email
    email_changed = user_in.email is not None and user_in.email != user.email
    if email_changed:
        if db.query(VpnUser).filter(VpnUser.email == user_in.email, VpnUser.id != user.id).first():
            raise HTTPException(status_code=400, detail="Bu e-posta başka bir kullanıcıda kayıtlı")
        user.email = user_in.email
        user.token_version = (user.token_version or 0) + 1  # invalidate existing portal JWTs
        # SystemLog/VpnDailyUsage denormalize the email at write time, so carry the
        # history over — otherwise the user's connection logs and daily usage become
        # unreachable under the new address (stats filter + name resolution both
        # look up by current email). Same transaction: rolls back with the rename.
        db.query(SystemLog).filter(SystemLog.actor == old_email).update(
            {"actor": user.email}, synchronize_session=False)
        db.query(VpnDailyUsage).filter(VpnDailyUsage.user_id == user.id).update(
            {"user_email": user.email}, synchronize_session=False)

    # fields_set, like notes: the validator turns "" into None, so a None-check
    # made clearing a name impossible (200 OK, old name kept).
    if "full_name" in user_in.model_fields_set:
        user.full_name = user_in.full_name

    # fields_set (not None-check) so an explicit empty value clears the note.
    if "notes" in user_in.model_fields_set:
        user.notes = user_in.notes

    # fields_set: an explicit null clears the override (back to the global default).
    if "max_devices" in user_in.model_fields_set:
        user.max_devices = user_in.max_devices

    if user_in.is_active is not None:
        user.is_active = user_in.is_active

    # Legacy single `group_id` (0 = clear) and multi `group_ids` are two spellings
    # of the same assignment — normalize to one list and apply through one path.
    # `group_ids`, when present, is authoritative (an empty list clears membership).
    if user_in.group_ids is not None or user_in.group_id is not None:
        if user_in.group_ids is not None:
            requested = user_in.group_ids
        else:
            requested = [user_in.group_id] if user_in.group_id else []
        groups = _resolve_groups(db, requested)
        user.groups = groups
        user.group_id = groups[0].id if groups else None

    if user_in.portal_can_create_devices is not None:
        user.portal_can_create_devices = user_in.portal_can_create_devices

    if user_in.portal_can_delete_devices is not None:
        user.portal_can_delete_devices = user_in.portal_can_delete_devices

    old_custom_routes = user.custom_routes or ""
    if user_in.custom_routes is not None:
        try:
            normalized = openvpn_manager.normalize_vpn_routes(user_in.custom_routes)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
        user.custom_routes = normalized

    # One place sequences DB commit → atomic firewall rebuild → per-device host
    # effects (kick/CCD) based on the active/group transition.
    new_custom_routes = user.custom_routes or ""
    custom_routes_changed = user_in.custom_routes is not None and old_custom_routes != new_custom_routes
    device_lifecycle.apply_user_transition(
        db,
        user,
        was_active=was_active,
        old_group_id=old_group_id,
        old_group_ids=old_group_ids,
        refresh_device_ccd=custom_routes_changed,
    )

    # After the host work, like settings: a 502 above means nothing changed.
    after = _audit_snapshot(user)
    changes = [f"{label}: {before[label]} → {after[label]}" for label in before if before[label] != after[label]]
    if changes:
        log_event("ADMIN_ACTION", "WARNING", actor=admin.username,
                  details=f"Kullanıcı güncellendi: {user.email} — " + "; ".join(changes))

    if email_changed:
        log_event("ADMIN_ACTION", "WARNING", actor=admin.username,
                  details=f"Kullanıcı e-postası değiştirildi: {old_email} → {user.email} (geçmiş log/kullanım kayıtları yeni adrese taşındı)")

    return user


@router.delete("/{user_id}")
async def delete_user(
    user_id: int,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_admin)
):
    user = _get_user_or_404(user_id, db)
    email = user.email
    device_count = len(user.devices)
    device_lifecycle.delete_user(db, user)
    log_event("ADMIN_ACTION", "WARNING", actor=admin.username,
              details=f"Kullanıcı silindi: {email} ({device_count} cihazıyla birlikte)")
    return {"status": "success", "message": f"User {email} and all devices deleted"}


@router.post("/{user_id}/regenerate-passcode")
async def regenerate_passcode(
    user_id: int,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_admin)
):
    """Generate a new passcode and return it ONCE so the admin can copy/relay it.

    Passcodes are stored hash-only, so the current code can never be shown —
    viewing means regenerating. No SMTP required (unlike /send-email). The old
    passcode and existing portal sessions are invalidated immediately.
    """
    user = _get_user_or_404(user_id, db)
    raw_passcode = secrets.token_urlsafe(12)
    user.passcode_hash = get_password_hash(raw_passcode)
    user.token_version = (user.token_version or 0) + 1  # invalidate old portal JWTs
    db.commit()
    # actor = the admin who performed it; the target user goes in details —
    # otherwise the audit trail can't answer "which admin did this".
    log_event("ADMIN_ACTION", "WARNING", actor=admin.username,
              details=f"{user.email} kullanıcısının geçiş kodu yeniden üretildi (kod admin'e bir kez gösterildi)")
    return {"status": "success", "email": user.email, "passcode": raw_passcode}


@router.post("/{user_id}/send-email")
async def resend_credentials(
    user_id: int,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_admin)
):
    user = _get_user_or_404(user_id, db)
    if not mail_service.is_smtp_configured(db):
        raise HTTPException(status_code=400, detail="SMTP not configured")
    raw_passcode = secrets.token_urlsafe(12)
    new_hash = get_password_hash(raw_passcode)
    success = await run_in_threadpool(
        mail_service.send_portal_credentials_email, db, user.email, user.email, raw_passcode)
    if not success:
        raise HTTPException(status_code=500, detail="Email send failed")
    user.passcode_hash = new_hash
    user.token_version = (user.token_version or 0) + 1  # invalidate old portal JWTs
    db.commit()
    log_event("ADMIN_ACTION", "WARNING", actor=admin.username,
              details=f"{user.email} kullanıcısının geçiş kodu yenilenip e-posta ile gönderildi")
    return {"status": "success", "message": f"Credentials sent to {user.email}"}


@router.post("/{user_id}/devices", response_model=VpnDeviceOut, status_code=201)
async def admin_add_device(
    user_id: int,
    device_in: VpnDeviceCreate,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_admin)
):
    user = _get_user_or_404(user_id, db)

    # check-then-insert is race-free here: async handler + sync DB/nft calls with
    # no await between the count and the insert, and uvicorn runs a single worker
    # (Dockerfile CMD). Adding workers would reopen a small over-limit window.
    device_count = db.query(VpnDevice).filter(VpnDevice.user_id == user.id).count()
    limit = effective_device_limit(user)
    if device_count >= limit:
        raise HTTPException(status_code=400, detail=f"Cihaz limiti dolu ({limit}) — limiti kullanıcı bazında yükseltebilirsiniz")

    if db.query(VpnDevice).filter(VpnDevice.user_id == user.id, VpnDevice.name == device_in.name).first():
        raise HTTPException(status_code=400, detail="Device name already in use by this user")

    # Lifecycle service: allocate IP/username, persist, apply firewall, write CCD —
    # rolls the device back (502) if the firewall apply or CCD write fails.
    device = device_lifecycle.create_device(db, user, device_in.name)

    log_event("DEVICE_CREATE", "INFO", actor=user.email, device_name=device_in.name,
              details=f"Admin panelinden cihaz eklendi ({admin.username}). IP: {device.assigned_ip}, Username: {device.device_username}")
    return device


@router.delete("/{user_id}/devices/{device_id}")
async def admin_delete_device(
    user_id: int,
    device_id: int,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_admin)
):
    device = db.query(VpnDevice).filter(VpnDevice.id == device_id, VpnDevice.user_id == user_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")

    user = device.user
    actor = user.email if user else None
    device_name = device.name

    device_lifecycle.delete_device(db, device)

    log_event("DEVICE_DELETE", "WARNING", actor=actor, device_name=device_name,
              details=f"Admin panelinden cihaz silindi ({admin.username})")
    return {"status": "success", "message": f"Device '{device_name}' deleted"}


@router.patch("/{user_id}/devices/{device_id}/rename", response_model=VpnDeviceOut)
async def rename_device(
    user_id: int,
    device_id: int,
    payload: DeviceRenameRequest,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_admin)
):
    device = db.query(VpnDevice).filter(VpnDevice.id == device_id, VpnDevice.user_id == user_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    new_name = payload.name  # already validated by the model
    if db.query(VpnDevice).filter(VpnDevice.user_id == user_id, VpnDevice.name == new_name, VpnDevice.id != device_id).first():
        raise HTTPException(status_code=400, detail="Bu isim bu kullanıcıda zaten kullanımda")
    device.name = new_name
    db.commit()
    db.refresh(device)
    return device


@router.patch("/{user_id}/devices/{device_id}/toggle", response_model=VpnDeviceOut)
async def toggle_device(
    user_id: int,
    device_id: int,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_admin)
):
    device = db.query(VpnDevice).filter(VpnDevice.id == device_id, VpnDevice.user_id == user_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")

    user = device.user
    new_active = not device.is_active

    # Lifecycle service: flip is_active → atomic firewall rebuild → CCD / session.
    device_lifecycle.set_device_active(db, device, new_active)

    if new_active:
        log_event("ADMIN_ACTION", "INFO", actor=user.email if user else None,
                  device_name=device.name, details=f"Cihaz aktif edildi ({admin.username})")
    else:
        log_event("VPN_DISCONNECT", "WARNING", actor=user.email if user else None,
                  device_name=device.name, details=f"Admin panelinden cihaz devre dışı bırakıldı ({admin.username})")

    return device


@router.get("/{user_id}/devices/{device_id}/config")
async def get_device_ovpn_config(
    user_id: int,
    device_id: int,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_admin)
):
    """Return the .ovpn config file content for a device."""
    device = db.query(VpnDevice).filter(VpnDevice.id == device_id, VpnDevice.user_id == user_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    user = device.user
    try:
        ovpn_content = client_config.generate_ovpn_config(device, user, db)
    except client_config.ServerConfigError as e:
        raise HTTPException(status_code=409, detail=str(e))
    return {"filename": f"{client_config.safe_download_stem(device.device_username)}.ovpn", "content": ovpn_content}


@router.get("/{user_id}/devices/{device_id}/package")
async def get_device_install_package(
    user_id: int,
    device_id: int,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_admin),
):
    """Return a ZIP install bundle: .ovpn profile + per-platform install guides."""
    device = db.query(VpnDevice).filter(VpnDevice.id == device_id, VpnDevice.user_id == user_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    try:
        zip_bytes = client_config.generate_install_package(device, device.user, db)
    except client_config.ServerConfigError as e:
        raise HTTPException(status_code=409, detail=str(e))
    zip_filename = f"{client_config.safe_download_stem(device.device_username)}_vpn_kurulum.zip"
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{zip_filename}"'},
    )


@router.get("/{user_id}/stats")
async def get_user_stats(
    user_id: int,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_admin),
):
    user = _get_user_or_404(user_id, db)

    logs = (
        db.query(SystemLog)
        .filter(
            SystemLog.actor == user.email,
            SystemLog.event_type.in_(["VPN_CONNECT", "VPN_DISCONNECT"]),
        )
        .order_by(SystemLog.timestamp.desc())
        .limit(200)
        .all()
    )

    devices_traffic = []
    for device in user.devices:
        # lifetime_* is the durable source of truth — the poller folds each
        # session into it incrementally (see stats_poller), so no snapshot
        # addition is needed and nothing is lost when snapshots are pruned.
        devices_traffic.append({
            "device_id": device.id,
            "device_name": device.name,
            "device_username": device.device_username,
            "assigned_ip": device.assigned_ip,
            "is_active": device.is_active,
            "total_rx": device.lifetime_rx_bytes or 0,
            "total_tx": device.lifetime_tx_bytes or 0,
            "last_seen_at": device.last_seen_at.isoformat() + "Z" if device.last_seen_at else None,
        })

    daily_usage = (
        db.query(VpnDailyUsage)
        .filter(VpnDailyUsage.user_id == user.id)
        .order_by(VpnDailyUsage.usage_date.desc(), VpnDailyUsage.last_seen_at.desc(), VpnDailyUsage.id.desc())
        .limit(365)
        .all()
    )

    return {
        "user_id": user.id,
        "email": user.email,
        "full_name": user.full_name,
        "connection_logs": [
            {
                "id": log.id,
                "timestamp": log.timestamp.isoformat() + "Z",
                "event_type": log.event_type,
                "device_name": log.device_name,
                "details": log.details,
            }
            for log in logs
        ],
        "devices_traffic": devices_traffic,
        "daily_usage": [
            {
                "date": usage.usage_date.isoformat(),
                "connection_count": usage.connection_count or 0,
                "device_id": usage.device_id,
                "device_name": usage.device_name_snapshot,
                "device_username": usage.device_username,
                "rx_bytes": usage.rx_bytes or 0,
                "tx_bytes": usage.tx_bytes or 0,
                "total_bytes": (usage.rx_bytes or 0) + (usage.tx_bytes or 0),
                "last_seen_at": usage.last_seen_at.isoformat() + "Z" if usage.last_seen_at else None,
            }
            for usage in daily_usage
        ],
    }
