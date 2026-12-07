"""Device lifecycle orchestration — the single place that sequences
DB ↔ nftables ↔ CCD ↔ OpenVPN-session changes so they can't drift.

Pattern:
  1. mutate DB → flush → atomic firewall rebuild → commit (or rollback + 502)
  2. host-side session/CCD side effects run *after* a successful commit and are
     best-effort: by then nftables has already enforced access, so a failed kill
     or CCD write only delays a cosmetic reconnect, never re-grants access.

Because the firewall is rebuilt atomically from DB state, a failed apply leaves
the previous good ruleset intact and rolling back the DB keeps both consistent.
"""
from fastapi import HTTPException
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError

from backend.app.models import VpnUser, VpnDevice
from backend.app.services import ip_pool, openvpn_manager, nft_manager, stats_poller


def _raise_ccd_error(detail: str, db: Session | None = None) -> None:
    if db is not None:
        db.rollback()
    openvpn_manager.set_ccd_degraded(detail)
    raise HTTPException(status_code=502, detail=detail)


def _require_device_ccd(db: Session, device: VpnDevice, detail: str) -> None:
    if not openvpn_manager.sync_device_ccd(device, db):
        _raise_ccd_error(detail, db)


def _require_devices_ccd(db: Session, devices: list[VpnDevice], detail: str) -> None:
    ok = True
    for device in devices:
        if device.is_active:
            ok &= openvpn_manager.sync_device_ccd(device, db)
    if not ok:
        _raise_ccd_error(detail, db)


def host_status() -> dict:
    firewall = nft_manager.firewall_status()
    ccd = openvpn_manager.ccd_status()
    push_routes = openvpn_manager.push_routes_status()
    management = openvpn_manager.management_status()
    reasons = [s["reason"] for s in (firewall, ccd, push_routes, management) if s["degraded"] and s["reason"]]
    return {
        "degraded": firewall["degraded"] or ccd["degraded"] or push_routes["degraded"] or management["degraded"],
        "reason": "; ".join(reasons),
        "firewall": firewall,
        "ccd": ccd,
        "push_routes": push_routes,
        "management": management,
    }


def commit_with_firewall(db: Session) -> None:
    """Atomically rebuild the firewall, then commit DB — or rollback + raise 502.

    The shared transaction primitive for every nft-dependent mutation. On
    firewall failure the previous good ruleset stays active (atomic apply), so
    rolling the DB back leaves both in the old, consistent state.
    """
    if not nft_manager.rebuild_firewall(db):
        db.rollback()
        raise HTTPException(
            status_code=502,
            detail="Güvenlik duvarı güncellenemedi — değişiklik uygulanmadı (sunucu loglarını kontrol edin)",
        )
    try:
        db.commit()
    except Exception:
        # The kernel already has the NEW ruleset but the DB just rolled back
        # (e.g. "database is locked" past busy_timeout). Re-derive nft from the
        # rolled-back state so an activation/profile grant can't stay live in
        # the firewall with no DB record of it until the next rebuild.
        db.rollback()
        nft_manager.rebuild_firewall(db)
        raise


def _teardown_session(device_username: str, freed_ip: str | None = None) -> None:
    """Best-effort: clear poller state, kill live session, remove CCD file.
    Safe to call after the firewall already cut access (commit done).

    `freed_ip` is passed when the device row is gone: if the kill fails, its
    session may still be up, so the IP is held back from reallocation."""
    stats_poller.clear_peer_state(device_username)
    killed = openvpn_manager.disconnect_client(device_username)
    if freed_ip and not killed:
        ip_pool.quarantine_ip(freed_ip)
    openvpn_manager.remove_ccd_file(device_username)


# ─── Device-level ────────────────────────────────────────────────────────────

def create_device(db: Session, user: VpnUser, name: str) -> VpnDevice:
    """Allocate IP + username, persist, apply firewall, write CCD.

    If the firewall apply or CCD write fails, the device is rolled back so the
    panel never shows a device the host can't actually serve.
    """
    def _gen_username() -> str:
        # Re-queried each retry so a concurrent same-name collision regenerates a
        # fresh entropy-suffixed username instead of failing with a 500.
        existing = {row[0] for row in db.query(VpnDevice.device_username).all()}
        return openvpn_manager.generate_device_username(user.email, name, existing)

    try:
        device = ip_pool.create_device_with_ip(db, user_id=user.id, name=name, device_username=_gen_username)
    except ip_pool.PoolExhaustedError:
        # Used to escape as a bare ValueError → 500, leaving the admin to guess
        # why. The pool filling up is foreseeable, so say so and say what fixes
        # it; note that deactivating devices does NOT free addresses.
        db.rollback()
        usage = ip_pool.pool_usage(db)
        raise HTTPException(
            status_code=409,
            detail=(f"VPN IP havuzu doldu — {usage['subnet']} içindeki {usage['total']} adresin "
                    f"tamamı atanmış. Kullanılmayan cihazları SİLEREK yer açın (pasife almak "
                    f"IP'yi serbest bırakmaz) veya OPENVPN_SUBNET'i genişletin."),
        )
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="Cihaz oluşturulamadı (eşzamanlı çakışma) — tekrar deneyin")

    # ip_pool already committed the row (IP-race safety) — tie firewall + CCD to
    # it, and undo the row if either host-side step fails.
    #
    # CCD first, firewall second: the firewall hasn't seen this device yet, so a
    # CCD failure needs nothing more than dropping the row. The other order
    # required a SECOND rebuild to retract the IP, and if that one also failed
    # the deleted device kept firewall access until the next mutation.
    username = device.device_username  # read before any delete expires the row
    if not openvpn_manager.sync_device_ccd(device, db):
        db.delete(device)
        db.commit()
        raise HTTPException(status_code=502, detail="CCD dosyası yazılamadı — cihaz oluşturulmadı")

    if not nft_manager.rebuild_firewall(db):
        db.delete(device)
        db.commit()
        openvpn_manager.remove_ccd_file(username)  # cosmetic; auth checks the DB
        raise HTTPException(status_code=502, detail="Güvenlik duvarı güncellenemedi — cihaz oluşturulmadı")

    return device


def set_device_active(db: Session, device: VpnDevice, active: bool) -> None:
    """Enable/disable a device: firewall membership + CCD + live session."""
    device.is_active = active
    db.flush()
    if active:
        # Activation needs a CCD before the DB/firewall can truthfully report the
        # device as usable. If this fails, rollback before touching nftables.
        _require_device_ccd(db, device, "CCD dosyası yazılamadı — cihaz aktif edilmedi")

    commit_with_firewall(db)  # nft set now reflects new membership
    if not active:
        _teardown_session(device.device_username)


def delete_device(db: Session, device: VpnDevice) -> None:
    """Delete a device row, rebuild firewall, then tear down its session/CCD."""
    username, ip = device.device_username, device.assigned_ip
    db.delete(device)
    db.flush()
    commit_with_firewall(db)
    _teardown_session(username, freed_ip=ip)


# ─── User-level (multi-device) ────────────────────────────────────────────────

def apply_user_transition(
    db: Session,
    user: VpnUser,
    *,
    was_active: bool,
    old_group_id: int | None,
    old_group_ids: set[int] | None = None,
    refresh_device_ccd: bool = False,
) -> None:
    """Commit a user edit and reconcile all its devices' host state.

    Caller has already mutated user fields (is_active / group_id / name / email)
    but NOT committed. We rebuild the firewall only when membership actually
    changed, then apply the right host-side effect per transition.
    """
    new_group_ids = {g.id for g in user.groups}
    if user.group_id:
        new_group_ids.add(user.group_id)
    old_effective_ids = set(old_group_ids or set())
    if old_group_id:
        old_effective_ids.add(old_group_id)
    firewall_relevant = (was_active != user.is_active) or (old_effective_ids != new_group_ids)
    ccd_relevant = user.is_active and (refresh_device_ccd or (not was_active and user.is_active))
    if firewall_relevant:
        db.flush()
        if ccd_relevant:
            # Re-activation and per-user route changes must restore CCDs before
            # DB/firewall success is reported; otherwise the user looks updated
            # but reconnects with stale or missing route state.
            _require_devices_ccd(db, list(user.devices), "CCD dosyaları yazılamadı — kullanıcı değişikliği uygulanmadı")
        commit_with_firewall(db)
    else:
        if ccd_relevant:
            db.flush()
            _require_devices_ccd(db, list(user.devices), "CCD dosyaları yazılamadı — kullanıcı değişikliği uygulanmadı")
        db.commit()
    db.refresh(user)

    if was_active and not user.is_active:            # deactivated → cut everything
        for d in user.devices:
            _teardown_session(d.device_username)
    elif refresh_device_ccd and user.is_active:
        for d in user.devices:
            if d.is_active:
                openvpn_manager.disconnect_client(d.device_username)
    # Routes are static (from Settings → vpn_routes); group/profile changes
    # only affect nftables — no CCD refresh or reconnect needed.


def delete_user(db: Session, user: VpnUser) -> None:
    """Delete a user (cascade removes devices), rebuild firewall, tear down sessions."""
    devices = [(d.device_username, d.assigned_ip) for d in user.devices]
    db.delete(user)
    db.flush()
    commit_with_firewall(db)
    for un, ip in devices:
        _teardown_session(un, freed_ip=ip)


# ─── Reconcile (drift repair) ─────────────────────────────────────────────────

def reconcile(db: Session) -> dict:
    """Re-derive host state from the DB: rebuild the firewall atomically and
    resync every device's CCD. Used by the 'Repair firewall' admin action to
    clear a degraded state or fix any DB↔host drift.

    Returns a small report dict (firewall ok, ccd ok, device count)."""
    fw_ok = nft_manager.rebuild_firewall(db)
    push_routes_ok = openvpn_manager.sync_push_routes_file(db)
    ccd_ok = openvpn_manager.sync_devices(db)
    management_ok = openvpn_manager.probe_management()
    device_count = db.query(VpnDevice).count()
    status = host_status()
    degraded = status["degraded"] or not push_routes_ok or not ccd_ok or not management_ok
    reason = status["reason"]
    if not reason:
        if not push_routes_ok:
            reason = "Global route dosyası senkronize edilemedi"
        elif not ccd_ok:
            reason = "CCD dosyaları senkronize edilemedi"
        elif not management_ok:
            reason = "OpenVPN management interface cevap vermiyor"
    return {
        "firewall_ok": fw_ok,
        "push_routes_ok": push_routes_ok,
        "ccd_ok": ccd_ok,
        "management_ok": management_ok,
        "device_count": device_count,
        "degraded": degraded,
        "reason": reason,
        "firewall": status["firewall"],
        "ccd": status["ccd"],
        "push_routes": status["push_routes"],
        "management": status["management"],
    }
