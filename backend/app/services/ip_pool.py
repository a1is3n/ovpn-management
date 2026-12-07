"""IP address allocation for OpenVPN clients.

Allocates static IPs from OPENVPN_SUBNET, starting from the second usable
host (first host is the server gateway). Handles concurrent allocation races
by retrying on IntegrityError (unique constraint on assigned_ip).
"""
import ipaddress
import threading
import time
from typing import Callable, Union
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError
from backend.app.config import settings
from backend.app.models import VpnDevice


def get_all_usable_ips() -> list[str]:
    """Return all client-assignable IPs in OPENVPN_SUBNET.

    First usable host (gateway, e.g. 10.8.0.1) is reserved for the server.
    """
    # No except/fallback: a bad OPENVPN_SUBNET must fail loudly, never silently
    # hand out 10.8.0.x — that's the WireGuard panel's subnet and would collide.
    # Startup validates OPENVPN_SUBNET, so this only raises on real misconfig.
    network = ipaddress.ip_network(settings.OPENVPN_SUBNET, strict=False)
    hosts = [str(host) for host in network.hosts()]
    if len(hosts) > 1:
        return hosts[1:]  # Skip gateway
    return []


# IPs of deleted devices whose live session could not be killed. That session
# keeps sending from the IP until it re-authenticates (renegotiation, ≤1h) and
# fails; handing the IP to a new device meanwhile would let the old session run
# under the NEW owner's access profiles. In-memory on purpose — a panel restart
# doesn't restart OpenVPN, but the window is short and this is best-effort.
QUARANTINE_SECONDS = 3600
_quarantine: dict[str, float] = {}
_quarantine_lock = threading.Lock()


def quarantine_ip(ip: str) -> None:
    with _quarantine_lock:
        _quarantine[ip] = time.monotonic() + QUARANTINE_SECONDS


def _quarantined() -> set[str]:
    now = time.monotonic()
    with _quarantine_lock:
        for ip in [ip for ip, until in _quarantine.items() if until <= now]:
            del _quarantine[ip]
        return set(_quarantine)


class PoolExhaustedError(ValueError):
    """Every assignable IP in OPENVPN_SUBNET is taken.

    Subclasses ValueError so existing callers keep working, but it lets the
    device-creation path answer with a 409 and an actionable message instead of
    a bare 500 — the pool filling up is an operational event, not a bug.
    """


def allocate_next_ip(db: Session) -> str:
    """Return the lowest available IP not currently assigned to any device.

    Quarantined IPs are skipped while any other address is free."""
    assigned_ips = {ip for ip, in db.query(VpnDevice.assigned_ip).all()}
    free = [ip for ip in get_all_usable_ips() if ip not in assigned_ips]
    if not free:
        raise PoolExhaustedError("No available IP addresses left in the configured VPN subnet pool!")
    held = _quarantined()
    return next((ip for ip in free if ip not in held), free[0])


def create_device_with_ip(
    db: Session,
    *,
    user_id: int,
    name: str,
    device_username: Union[str, Callable[[], str]],
    is_active: bool = True,
    max_retries: int = 5,
) -> VpnDevice:
    """Allocate an IP and persist a VpnDevice atomically.

    Retries on IntegrityError (IP **or** device_username collision from
    concurrent requests) instead of surfacing an unhandled 500. `device_username`
    may be a callable: it is re-evaluated on each attempt so a username collision
    regenerates a fresh (entropy-suffixed) name once the competing row commits.
    The UNIQUE constraints on assigned_ip + device_username guarantee integrity.
    """
    for attempt in range(max_retries):
        uname = device_username() if callable(device_username) else device_username
        assigned_ip = allocate_next_ip(db)
        device = VpnDevice(
            name=name,
            user_id=user_id,
            device_username=uname,
            assigned_ip=assigned_ip,
            is_active=is_active,
        )
        db.add(device)
        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            if attempt == max_retries - 1:
                raise
            continue
        db.refresh(device)
        return device


def pool_usage(db: Session) -> dict:
    """Current occupancy of OPENVPN_SUBNET.

    Note what counts as "used": every device row holds its IP, **active or
    not**. Deactivating a device does not return its address — only deleting it
    does. That surprises people who expect to reclaim space by switching old
    profiles off, so the dashboard reports the number that actually governs
    allocation.
    """
    usable = get_all_usable_ips()
    assigned = {ip for ip, in db.query(VpnDevice.assigned_ip).all() if ip}
    total = len(usable)
    used = sum(1 for ip in usable if ip in assigned)
    percent = round(used * 100 / total, 1) if total else 0.0
    return {
        "subnet": settings.OPENVPN_SUBNET,
        "total": total,
        "used": used,
        "free": total - used,
        "percent": percent,
        "threshold_percent": settings.IP_POOL_ALERT_PERCENT,
        "warn": percent >= settings.IP_POOL_ALERT_PERCENT,
    }
