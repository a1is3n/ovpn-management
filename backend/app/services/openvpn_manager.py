"""OpenVPN management service.

Handles all OpenVPN-specific operations:
- CCD (client-config-dir) file management for static IP assignment
- OpenVPN Management Interface communication (status, kill)
- device_username generation
(.ovpn / ZIP client artifact generation lives in client_config.py)
- SIMULATION mode for local development (no OpenVPN required)
"""
import re
import os
import socket
import secrets
import datetime
import ipaddress
import threading
import time
from sqlalchemy.orm import Session, joinedload, selectinload

from backend.app.config import settings
from backend.app.models import VpnDevice, VpnUser, SystemSetting

# Audit log — populated in both SIMULATION and PRODUCTION modes
OVPN_COMMAND_LOG: list = []
_MANAGEMENT_USERNAME_RE = re.compile(r"^[a-z0-9_]{1,128}$")


# CCD health state — set when file sync/removal fails, cleared by a full
# successful sync_devices() run (startup/reconcile).
_ccd_degraded: bool = False
_ccd_degraded_reason: str = ""
_push_routes_degraded: bool = False
_push_routes_degraded_reason: str = ""
_management_degraded: bool = False
_management_degraded_reason: str = ""


class ManagementUnavailableError(RuntimeError):
    """Raised when OpenVPN management status cannot be read."""


# ─── Helpers ──────────────────────────────────────────────────────────────────

def _log(entry: str) -> None:
    OVPN_COMMAND_LOG.append(entry)
    if len(OVPN_COMMAND_LOG) > 200:
        OVPN_COMMAND_LOG.pop(0)


def set_ccd_degraded(reason: str) -> None:
    global _ccd_degraded, _ccd_degraded_reason
    _ccd_degraded = True
    _ccd_degraded_reason = reason
    print(f"[OpenVPN CCD] DEGRADED: {reason}")


def clear_ccd_degraded() -> None:
    global _ccd_degraded, _ccd_degraded_reason
    if _ccd_degraded:
        print("[OpenVPN CCD] degraded state cleared — CCD healthy")
    _ccd_degraded = False
    _ccd_degraded_reason = ""


def ccd_status() -> dict:
    return {"degraded": _ccd_degraded, "reason": _ccd_degraded_reason}


def is_ccd_degraded() -> bool:
    return _ccd_degraded


def set_push_routes_degraded(reason: str) -> None:
    global _push_routes_degraded, _push_routes_degraded_reason
    _push_routes_degraded = True
    _push_routes_degraded_reason = reason
    print(f"[OpenVPN Routes] DEGRADED: {reason}")


def clear_push_routes_degraded() -> None:
    global _push_routes_degraded, _push_routes_degraded_reason
    if _push_routes_degraded:
        print("[OpenVPN Routes] degraded state cleared - push-routes healthy")
    _push_routes_degraded = False
    _push_routes_degraded_reason = ""


def push_routes_status() -> dict:
    return {"degraded": _push_routes_degraded, "reason": _push_routes_degraded_reason}


def is_push_routes_degraded() -> bool:
    return _push_routes_degraded


def set_management_degraded(reason: str) -> None:
    global _management_degraded, _management_degraded_reason
    _management_degraded = True
    _management_degraded_reason = reason
    print(f"[OpenVPN Management] DEGRADED: {reason}")


def clear_management_degraded() -> None:
    global _management_degraded, _management_degraded_reason
    if _management_degraded:
        print("[OpenVPN Management] degraded state cleared - management healthy")
    _management_degraded = False
    _management_degraded_reason = ""


def management_status() -> dict:
    return {"degraded": _management_degraded, "reason": _management_degraded_reason}


def is_management_degraded() -> bool:
    return _management_degraded


def probe_management(timeout: float = 2.0) -> bool:
    """Actively check the OpenVPN management interface health."""
    if settings.ENV_MODE == "SIMULATION":
        clear_management_degraded()
        return True
    return _management_command("state", timeout=timeout) is not None


def generate_device_username(email: str, device_name: str, existing: set[str] | None = None) -> str:
    """Generate a unique, filesystem-safe OpenVPN username.

    alice@company.com + "My Laptop" → "alice_my_laptop"
    Guarantees uniqueness by appending a short random suffix when colliding.
    """
    local = email.split("@")[0]
    combined = f"{local}_{device_name}"
    # Replace anything outside a-z0-9_ with _
    safe = re.sub(r"[^a-z0-9_]", "_", combined.lower())
    # Collapse consecutive underscores and strip leading/trailing
    safe = re.sub(r"_+", "_", safe).strip("_")
    if not safe:
        safe = "device"

    if existing is None or safe not in existing:
        return safe

    # Collision → append 4-char hex suffix
    while True:
        candidate = f"{safe}_{secrets.token_hex(2)}"
        if candidate not in existing:
            return candidate


def get_gateway_ip() -> str:
    """Return the VPN server gateway IP (first usable host in OPENVPN_SUBNET)."""
    import ipaddress
    try:
        net = ipaddress.ip_network(settings.OPENVPN_SUBNET, strict=False)
        return str(net.network_address + 1)
    except Exception:
        return "10.9.0.1"


def _get_subnet_mask() -> str:
    """Return the subnet mask for OPENVPN_SUBNET (e.g. 255.255.255.0 for /24).

    With topology subnet in server.conf, ifconfig-push takes (ip, netmask),
    NOT (ip, gateway). Using the gateway here causes netsh to fail on Windows.
    """
    import ipaddress
    try:
        net = ipaddress.ip_network(settings.OPENVPN_SUBNET, strict=False)
        return str(net.netmask)
    except Exception:
        return "255.255.255.0"


def _cidr_to_route(cidr: str) -> str | None:
    """Convert a CIDR to OpenVPN 'route' format: '192.168.10.0/24' → '192.168.10.0 255.255.255.0'.

    OpenVPN's `route`/`push "route"` directives take (network, netmask),
    not CIDR. IPv4 only (nft rules are IPv4 too). Returns None on invalid input.
    """
    import ipaddress
    try:
        net = ipaddress.ip_network(cidr, strict=False)
        if net.version != 4:
            return None
        return f"{net.network_address} {net.netmask}"
    except Exception:
        return None


def normalize_vpn_routes(raw: str) -> str:
    """Validate and normalize a comma/newline-separated CIDR list for storage.

    Returns a comma-separated string of canonical CIDRs (host bits zeroed).
    Raises ValueError on invalid input.
    """
    routes = []
    for part in re.split(r"[,\n]+", raw or ""):
        cidr = part.strip()
        if not cidr:
            continue
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            raise ValueError(f"Geçersiz CIDR: {cidr}")
        if net.version != 4:
            raise ValueError(f"Sadece IPv4 destekleniyor: {cidr}")
        routes.append(str(net))
    return ", ".join(routes)


def get_static_routes(db: Session) -> list[str]:
    """Return the global static split-tunnel routes from Settings (as 'NET MASK' strings).

    Reads the 'vpn_routes' key from system_settings (comma-separated CIDRs)
    and converts each to OpenVPN push-route format. All devices receive the
    same routes — access control is enforced entirely by nftables.
    """
    setting = db.query(SystemSetting).filter(SystemSetting.key == "vpn_routes").first()
    raw = setting.value if setting else ""
    routes: list[str] = []
    seen: set[str] = set()
    for part in re.split(r"[,\n]+", raw or ""):
        cidr = part.strip()
        if not cidr:
            continue
        route = _cidr_to_route(cidr)
        if route and route not in seen:
            seen.add(route)
            routes.append(route)
    return routes


# ─── CCD Management ───────────────────────────────────────────────────────────

def _ccd_path(device_username: str) -> str:
    return os.path.join(settings.OPENVPN_CCD_DIR, device_username)


def write_ccd_file(device_username: str, assigned_ip: str, routes: list[str] | None = None) -> bool:
    """Write (or overwrite) a CCD file assigning a static IP + split-tunnel routes.

    Returns True on success (or in SIMULATION), False if the write failed — so
    callers can surface the error instead of silently leaving a device without a
    working CCD file.

    Format for topology subnet: ifconfig-push <client_ip> <netmask>
    (NOT gateway — that's net30. Using gateway with subnet topology breaks
    Windows clients: netsh receives 10.9.0.1 as mask and fails with error 1.)

    `routes` are 'NET MASK' strings pushed to the client at connect time via
    `push "route ..."`. These never touch the client's .ovpn file — they are
    sent over the wire in PUSH_REPLY, so access changes need no client update.
    """
    mask = _get_subnet_mask()
    lines = [f"ifconfig-push {assigned_ip} {mask}"]
    for route in (routes or []):
        lines.append(f'push "route {route}"')
    content = "\n".join(lines) + "\n"
    if settings.ENV_MODE == "SIMULATION":
        _log(f"[SIM] CCD write: {_ccd_path(device_username)} → {len(routes or [])} route(s)")
        return True
    try:
        os.makedirs(settings.OPENVPN_CCD_DIR, exist_ok=True)
        # Write to a temp file then atomically rename into place. A crash or full
        # disk mid-write would otherwise leave a truncated CCD, and OpenVPN reads
        # this file on every (re)connect — a half-written ifconfig-push line drops
        # the client. os.replace is atomic on the same filesystem.
        path = _ccd_path(device_username)
        tmp = f"{path}.tmp"
        with open(tmp, "w") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        _log(f"[OK]  CCD write: {device_username} → {assigned_ip} ({len(routes or [])} route)")
        return True
    except Exception as e:
        reason = f"CCD write failed for {device_username}: {e}"
        _log(f"[ERR] {reason}")
        set_ccd_degraded(reason)
        print(f"[openvpn_manager] CCD write error: {e}")
        return False


def _get_user_custom_routes(device: VpnDevice) -> list[str]:
    """Parse the device owner's custom_routes field into 'NET MASK' strings."""
    user = device.user
    if not user or not user.custom_routes:
        return []
    routes: list[str] = []
    seen: set[str] = set()
    for part in re.split(r"[,\n]+", user.custom_routes):
        cidr = part.strip()
        if not cidr:
            continue
        route = _cidr_to_route(cidr)
        if route and route not in seen:
            seen.add(route)
            routes.append(route)
    return routes


def sync_device_ccd(device: VpnDevice, db: Session) -> bool:  # noqa: ARG001
    """Write a device's CCD with per-user custom routes only.

    Global routes are pushed via push-routes.conf (included by server.conf),
    so CCD only contains ifconfig-push + any user-specific routes set by admin.
    Returns True on success, False on error.
    """
    routes = _get_user_custom_routes(device)
    return write_ccd_file(device.device_username, device.assigned_ip, routes)


def write_push_routes_file(routes: list[str], dns_servers: list[str]) -> bool:
    """Write the global push-routes.conf included by server.conf.

    Applies to ALL connecting clients. Called when the admin changes vpn_routes
    or vpn_dns_servers in Settings. After writing, call signal_sighup() to
    reload OpenVPN. Returns True on success (or in SIMULATION).

    DNS belongs here rather than in the generated .ovpn: a profile carries
    whatever DNS was configured the day it was downloaded, so changing the
    setting left every already-installed profile pointing at the old servers
    (and the firewall rebuild promptly stopped allowing those). Pushed options
    reach every client on its next connect, with nothing to redistribute.
    """
    lines = [f'push "route {r}"' for r in routes]
    lines += [f'push "dhcp-option DNS {d}"' for d in dns_servers]
    content = "\n".join(lines) + "\n" if lines else ""
    if settings.ENV_MODE == "SIMULATION":
        _log(f"[SIM] push-routes write: {len(routes)} route(s), {len(dns_servers)} DNS")
        clear_push_routes_degraded()
        return True
    try:
        path = settings.OPENVPN_PUSH_ROUTES_FILE
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = f"{path}.tmp"
        with open(tmp, "w") as f:
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        _log(f"[OK]  push-routes write: {len(routes)} route(s), {len(dns_servers)} DNS")
        clear_push_routes_degraded()
        return True
    except Exception as e:
        reason = f"push-routes.conf yazılamadı: {e}"
        _log(f"[ERR] push-routes write failed: {e}")
        set_push_routes_degraded(reason)
        print(f"[openvpn_manager] push-routes write error: {e}")
        return False


# How long to wait for OpenVPN to answer again after a SIGHUP. The daemon does
# not reload in place: it re-reads its config after having dropped privileges,
# cannot open the root-owned key files, exits, and systemd (Restart=on-failure,
# RestartSec=5s) starts it again as root. The gap is about five seconds, so a
# healthy reload must be allowed roughly twice that before being called failed.
_SIGHUP_RECOVERY_TIMEOUT = 12.0
_SIGHUP_RECOVERY_POLL = 1.0
# The process that received the signal can still answer `pid` for a moment
# before it exits, so an answer right after the signal proves nothing. Past
# this point (longer than systemd's RestartSec=5s) a dead daemon would have
# been replaced by a new pid, and the same pid still answering means it really
# did reload in place.
_SIGHUP_SETTLE_SECONDS = 6.0

_PID_RE = re.compile(r"pid=(\d+)")


def _management_pid() -> tuple[bool, int | None]:
    """(answered, pid) from the management interface's `pid` command."""
    response = _management_command("pid", timeout=1.0)
    if response is None:
        return False, None
    m = _PID_RE.search(response)
    return True, int(m.group(1)) if m else None


def _wait_for_management(timeout: float, old_pid: int | None = None) -> bool:
    """Poll until the reloaded OpenVPN answers: a new pid, an answer after a
    silence (the old process went away), or the same pid past the settle time."""
    start = time.monotonic()
    deadline = start + timeout
    saw_down = False
    while time.monotonic() < deadline:
        answered, pid = _management_pid()
        if not answered:
            saw_down = True
        elif saw_down or (pid is not None and old_pid is not None and pid != old_pid):
            return True
        elif time.monotonic() - start >= _SIGHUP_SETTLE_SECONDS:
            return True
        time.sleep(_SIGHUP_RECOVERY_POLL)
    return False


def signal_sighup() -> bool:
    """Signal OpenVPN to reload its configuration via the management interface.

    Causes all clients to disconnect and reconnect, picking up new push routes
    and DNS from push-routes.conf.

    Delivering the signal is not the same as surviving it (see
    _SIGHUP_RECOVERY_TIMEOUT), so this waits for OpenVPN to answer again before
    reporting success. It used to return True on delivery alone, which would
    have reported a clean reload even with the VPN left down.
    """
    if settings.ENV_MODE == "SIMULATION":
        _log("[SIM] signal SIGHUP — no-op in simulation")
        return True
    _, old_pid = _management_pid()
    response = _management_command("signal SIGHUP", timeout=3.0)
    if response is None:
        # Couldn't even reach the management interface — a genuine failure.
        _log("[ERR] signal SIGHUP failed: management unavailable")
        return False
    # SIGHUP makes OpenVPN restart, which tears down the management connection.
    # The socket therefore often closes BEFORE a "SUCCESS:" line is read, leaving
    # an empty/truncated reply for a signal that was actually delivered. Treat that
    # as success — only an explicit ERROR: line means the signal was rejected, so a
    # legitimate route reload no longer raises a spurious "management degraded".
    errored = any(line.strip().startswith("ERROR:") for line in response.splitlines())
    success = not errored
    if not success:
        reason = f"OpenVPN SIGHUP komutu reddedildi: {response.strip()[:120]}"
        set_management_degraded(reason)
    _log(f"[{'OK' if success else 'ERR'}]  signal SIGHUP: {response.strip()[:80] or '(boş yanıt — reload sırasında soket kapandı)'}")
    if not success:
        return False

    if not _wait_for_management(_SIGHUP_RECOVERY_TIMEOUT, old_pid):
        reason = (f"OpenVPN SIGHUP sonrası {_SIGHUP_RECOVERY_TIMEOUT:.0f} saniye içinde "
                  "geri gelmedi — VPN kapalı olabilir")
        _log(f"[ERR] signal SIGHUP: {reason}")
        set_management_degraded(reason)
        return False
    clear_management_degraded()
    _log("[OK]  signal SIGHUP: OpenVPN geri geldi")
    return True


def sync_push_routes_file(db: Session) -> bool:
    """Write push-routes.conf from the current route + DNS settings in DB.

    Called at startup to ensure the file is in sync with DB.
    """
    return write_push_routes_file(get_static_routes(db), get_dns_servers(db))


def remove_ccd_file(device_username: str) -> bool:
    """Remove the CCD file for a device (on deletion or deactivation).
    Returns True on success (or if the file was already absent / in SIMULATION)."""
    if settings.ENV_MODE == "SIMULATION":
        _log(f"[SIM] CCD remove: {device_username}")
        return True
    try:
        path = _ccd_path(device_username)
        if os.path.exists(path):
            os.remove(path)
        _log(f"[OK]  CCD remove: {device_username}")
        return True
    except Exception as e:
        reason = f"CCD remove failed for {device_username}: {e}"
        _log(f"[ERR] {reason}")
        set_ccd_degraded(reason)
        return False


def sync_devices(db: Session) -> bool:
    """Startup sync: write CCD files for active devices, remove for inactive.
    CCD files contain static IP assignment plus per-user custom routes."""
    devices = db.query(VpnDevice).all()
    ok = True
    for device in devices:
        if device.is_active:
            ok &= sync_device_ccd(device, db)
        else:
            ok &= remove_ccd_file(device.device_username)
    if ok:
        clear_ccd_degraded()
    else:
        set_ccd_degraded("CCD sync failed for one or more devices")
    _log(f"[OK]  CCD sync: {len(devices)} devices processed")
    return ok


# ─── Management Interface ─────────────────────────────────────────────────────

# The OpenVPN management interface accepts ONE client at a time. The poller, the
# /active endpoint and every open SSE stream all live in this process, so a
# process-wide lock serializes their access — otherwise overlapping connects
# drop each other's socket and surface as a spurious "management degraded".
_management_lock = threading.Lock()


def _response_complete(response: bytes) -> bool:
    """True once a management reply is fully received.

    status/list replies end with a line that is exactly `END`; single-line
    replies start with `SUCCESS:` or `ERROR:`. Matching on whole lines (not a
    bare substring) avoids cutting off early if payload data happens to contain
    those words.
    """
    for line in response.split(b"\n"):
        stripped = line.strip()
        if stripped == b"END" or stripped.startswith(b"SUCCESS:") or stripped.startswith(b"ERROR:"):
            return True
    return False


def _effective_timeout(timeout: float) -> float:
    """Fail fast while the interface is known-degraded.

    The lock serializes all callers (poller + every SSE tick), so with the
    interface down each queued caller would otherwise wait the full timeout in
    line — the dashboard's "offline" banner lags by callers × timeout. The next
    successful command clears the degraded flag and restores full patience.
    """
    return min(timeout, 1.5) if _management_degraded else timeout


def _management_command(cmd: str, timeout: float = 5.0) -> str | None:
    """Send a command to the OpenVPN management interface and return the response."""
    timeout = _effective_timeout(timeout)
    try:
        with _management_lock:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            s.connect((settings.OPENVPN_MANAGEMENT_HOST, settings.OPENVPN_MANAGEMENT_PORT))
            try:
                # Skip welcome banner
                s.recv(4096)
                s.sendall(f"{cmd}\r\n".encode())
                response = b""
                while True:
                    try:
                        chunk = s.recv(4096)
                        if not chunk:
                            break
                        response += chunk
                        if _response_complete(response):
                            break
                    except socket.timeout:
                        break
            finally:
                s.close()
        clear_management_degraded()
        return response.decode(errors="replace")
    except (ConnectionRefusedError, OSError) as e:
        reason = f"OpenVPN management interface cevap vermiyor: {e}"
        set_management_degraded(reason)
        _log(f"[ERR] Management interface unavailable: {e}")
        return None


def _session_recency(conn: dict) -> tuple[int, int]:
    """Sort key for picking the newest of several sessions of one device."""
    def _num(value) -> int:
        try:
            return int(value)
        except (TypeError, ValueError):
            return -1
    return (_num(conn.get("connected_since_t")), _num(conn.get("client_id")))


def dedupe_connections(parsed: list[dict]) -> list[dict]:
    """Collapse duplicate CLIENT_LIST rows of the same device to the newest session.

    After sleep/wake the client reconnects from a new source port while the
    stale session lives on until keepalive reaps it, so `status 3` transiently
    lists the same CN twice. Everything downstream (poller `_peer_sessions`,
    live table) is keyed by device_username and assumes one row per device —
    feeding both rows flip-flops session tracking every poll: fake
    connect/disconnect log floods and whole-session byte totals re-added to
    lifetime/daily accounting on every cycle.
    """
    best: dict[str, dict] = {}
    for conn in parsed:
        current = best.get(conn["device_username"])
        if current is None or _session_recency(conn) > _session_recency(current):
            best[conn["device_username"]] = conn
    return list(best.values())


def get_active_connections(db: Session) -> list[dict]:
    """Query management interface for live connection list.

    Returns list of dicts enriched with DB user/device info.
    Raises ManagementUnavailableError when telemetry cannot be read, so callers
    do not mistake "management down" for "zero active clients".
    """
    if settings.ENV_MODE == "SIMULATION":
        return _simulated_connections(db)

    # status 3 = tab-delimited machine format (status 2 is comma-delimited).
    # We split on tab below, so we MUST request version 3 or every CLIENT_LIST
    # line collapses to one field and no connection is ever parsed.
    raw = _management_command("status 3")
    if raw is None:
        raise ManagementUnavailableError(
            _management_degraded_reason or "OpenVPN management interface cevap vermiyor"
        )
    # _management_command returns whatever arrived before a timeout/close. A
    # cut-off list is NOT "these are all the clients": the poller would mark the
    # missing ones disconnected, zero their counters, and re-add each session's
    # whole traffic when they reappear next poll. Only a reply ending in END counts.
    if not any(line.strip() == "END" for line in raw.splitlines()):
        raise ManagementUnavailableError("OpenVPN status yanıtı eksik geldi (END satırı yok)")

    # Parse raw lines first so we can batch-load all devices in one query.
    parsed = []
    for line in raw.splitlines():
        if not line.startswith("CLIENT_LIST"):
            continue
        # Format: CLIENT_LIST\tCN\tReal Address\tVirtual Address\tVirtual IPv6\tBytes Recv\tBytes Sent\tConnected Since\tConnected Since(t)\tUsername\t...
        parts = line.split("\t")
        if len(parts) < 9:
            continue
        parsed.append({
            "device_username": parts[9] if len(parts) > 9 and parts[9] else parts[1],
            "real_address": parts[2],
            "virtual_ip": parts[3],
            "rx_bytes": int(parts[5]) if parts[5].isdigit() else 0,
            "tx_bytes": int(parts[6]) if parts[6].isdigit() else 0,
            "connected_since": parts[7],
            "connected_since_t": parts[8] if len(parts) > 8 else "",
            "client_id": parts[10] if len(parts) > 10 else "",
            "peer_id": parts[11] if len(parts) > 11 else "",
        })

    parsed = dedupe_connections(parsed)

    if not parsed:
        return []

    # Single batch query — avoids N+1 per connection.
    usernames = [c["device_username"] for c in parsed]
    device_map = {
        d.device_username: d
        for d in db.query(VpnDevice)
        .filter(VpnDevice.device_username.in_(usernames))
        .options(
            joinedload(VpnDevice.user).joinedload(VpnUser.group),
            # _enrich_connection reads user.groups too — without this it was one
            # extra query per connected client on every poll and SSE tick.
            joinedload(VpnDevice.user).selectinload(VpnUser.groups),
        )
        .all()
    }

    connections = []
    for conn in parsed:
        _enrich_connection(conn, device_map)
        connections.append(conn)

    return connections


def _enrich_connection(conn: dict, device_map: dict) -> None:
    """Add user/device/group info from pre-loaded device map to a connection dict."""
    device = device_map.get(conn["device_username"])
    if device:
        conn["device_name"] = device.name
        user = device.user
        if user:
            conn["user_email"] = user.email
            conn["user_full_name"] = user.full_name
            names = [g.name for g in user.groups]
            if user.group and user.group.name not in names:
                names.insert(0, user.group.name)
            conn["group_name"] = ", ".join(names) if names else None
    else:
        conn.setdefault("device_name", conn["device_username"])
        conn.setdefault("user_email", None)
        conn.setdefault("user_full_name", None)
        conn.setdefault("group_name", None)


def disconnect_client(device_username: str) -> bool:
    """Kill an active OpenVPN connection via management interface."""
    if not _MANAGEMENT_USERNAME_RE.fullmatch(device_username or ""):
        _log(f"[ERR] kill rejected unsafe username: {device_username!r}")
        return False
    if settings.ENV_MODE == "SIMULATION":
        _log(f"[SIM] kill {device_username}")
        return True
    response = _management_command(f"kill {device_username}")
    if response is None:
        return False
    # "ERROR: common name '...' not found" = no live session, which is what the
    # caller wants. Reporting it as a failure quarantined the IP of every
    # offline device that was deleted.
    success = "SUCCESS" in response or "not found" in response
    _log(f"[{'OK' if success else 'ERR'}]  kill {device_username}: {response.strip()[:80]}")
    return success


# ─── .ovpn Config Generation ──────────────────────────────────────────────────

def _get_setting(db: Session, key: str, fallback: str = "") -> str:
    row = db.query(SystemSetting).filter(SystemSetting.key == key).first()
    return (row.value if row and row.value else None) or fallback


def normalize_dns_servers(raw: str) -> list[str]:
    servers: list[str] = []
    for part in str(raw or "").split(","):
        ip = part.strip()
        if not ip:
            continue
        try:
            parsed = ipaddress.ip_address(ip)
        except ValueError:
            raise ValueError(f"Gecersiz DNS IP adresi: {ip}")
        if parsed.version != 4:
            raise ValueError("DNS icin yalnizca IPv4 adresleri destekleniyor")
        servers.append(str(parsed))
    return servers


def get_dns_servers(db: Session) -> list[str]:
    candidates = [
        _get_setting(db, "vpn_dns_servers"),
        settings.VPN_DNS_SERVERS,
        "1.1.1.1, 8.8.8.8",
    ]
    for candidate in candidates:
        if candidate in (None, ""):
            continue
        try:
            return normalize_dns_servers(candidate)
        except ValueError as e:
            _log(f"[ERR] Invalid DNS setting ignored: {e}")
    return []


# ─── SIMULATION helpers ───────────────────────────────────────────────────────

_sim_states: dict[str, bool] = {}  # device_username → currently_active
_sim_sessions: dict[str, str] = {}  # device_username → stable connected_since_t


def _simulated_connections(db: Session) -> list[dict]:
    """Return realistic mock connections for SIMULATION mode."""
    import random
    devices = (
        db.query(VpnDevice)
        .filter(VpnDevice.is_active == True)
        .options(
            joinedload(VpnDevice.user).joinedload(VpnUser.group),
            # _enrich_connection reads user.groups too — without this it was one
            # extra query per connected client on every poll and SSE tick.
            joinedload(VpnDevice.user).selectinload(VpnUser.groups),
        )
        .all()
    )
    device_map = {d.device_username: d for d in devices}
    result = []
    for device in devices:
        prev = _sim_states.get(device.device_username, False)
        # 70% chance active; 5% chance disconnect if was active
        if prev:
            active = random.random() > 0.05
        else:
            active = random.random() > 0.30

        _sim_states[device.device_username] = active
        if not active:
            _sim_sessions.pop(device.device_username, None)
            continue

        connected_since_t = _sim_sessions.setdefault(
            device.device_username,
            str(int(datetime.datetime.utcnow().timestamp())),
        )
        rx = random.randint(1_000_000, 500_000_000)
        tx = random.randint(500_000, 100_000_000)
        conn = {
            "device_username": device.device_username,
            "real_address": f"91.{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}:443",
            "virtual_ip": device.assigned_ip,
            "rx_bytes": rx,
            "tx_bytes": tx,
            "connected_since": datetime.datetime.fromtimestamp(
                int(connected_since_t)
            ).strftime("%Y-%m-%d %H:%M:%S"),
            "connected_since_t": connected_since_t,
        }
        _enrich_connection(conn, device_map)
        result.append(conn)

    return result


def get_command_log() -> list:
    return OVPN_COMMAND_LOG
