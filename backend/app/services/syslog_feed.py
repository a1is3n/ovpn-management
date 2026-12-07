"""Mirror VPN session events to syslog, for Graylog.

The panel already derives clean connect/disconnect events (it dedupes stale
sessions, survives its own restarts and knows the user behind a device), so
Graylog is fed from there instead of adding client-connect scripts to OpenVPN,
which would have required restarting the server and dropping every client.

Lines are RFC5424 (timezone-aware; the container runs UTC while the host is
Europe/Istanbul) and look like:

    ovpn BAGLANDI cn=jdoe_laptop kullanici=x@y.z cihaz="Laptop" vpn_ip=10.9.0.51 gercek_ip=1.2.3.4
    ovpn AYRILDI  cn=jdoe_laptop kullanici=x@y.z cihaz="Laptop" vpn_ip=10.9.0.51 sure=3612 rx=1048576 tx=524288

Off unless SYSLOG_TARGET is set (host:port). The panel container runs with
network_mode: host, so 127.0.0.1:514 is the host's rsyslog.

Never raises: a logging sink must not be able to break the poller.
"""
import datetime
import socket

from backend.app.config import settings

TAG = "ovpn-oturum"
_FACILITY_LOCAL0_INFO = 134  # (16 << 3) | 6

_socket: socket.socket | None = None
_target: tuple[str, int] | None = None
_resolved = False
_warned = False


def _endpoint() -> tuple[str, int] | None:
    """Parse SYSLOG_TARGET once ('host:port', or '' to disable)."""
    global _resolved, _target
    if _resolved:
        return _target
    _resolved = True
    raw = (settings.SYSLOG_TARGET or "").strip()
    if raw:
        host, _, port = raw.rpartition(":")
        try:
            _target = (host or "127.0.0.1", int(port))
        except ValueError:
            print(f"[Syslog] Geçersiz SYSLOG_TARGET '{raw}' — oturum olayları gönderilmeyecek")
            _target = None
    return _target


def _quote(value) -> str:
    """Device names can contain spaces; keep key=value parseable."""
    text = str(value if value is not None else "")
    return f'"{text}"' if (" " in text or not text) else text


def send(message: str) -> None:
    global _socket, _warned
    target = _endpoint()
    if not target:
        return
    try:
        if _socket is None:
            _socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        # RFC5424, not the old BSD format: that one has no timezone field, so
        # rsyslog read this (UTC) container's clock as host-local and every
        # event landed 3 hours early in Graylog.
        stamp = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds")
        host = socket.gethostname()
        line = f"<{_FACILITY_LOCAL0_INFO}>1 {stamp} {host} {TAG} - - - {message}"
        _socket.sendto(line.encode("utf-8", "replace"), target)
    except Exception as e:  # pragma: no cover - sink must never break polling
        if not _warned:
            print(f"[Syslog] Oturum olayı gönderilemedi ({e}) — bu uyarı bir kez yazılır")
            _warned = True


def session_connected(device, real_address: str | None) -> None:
    send(
        f"ovpn BAGLANDI cn={device.device_username} "
        f"kullanici={device.user.email if device.user else '-'} "
        f"cihaz={_quote(device.name)} vpn_ip={device.assigned_ip} "
        f"gercek_ip={(real_address or '-').split(':')[0]}"
    )


def session_disconnected(device, duration_seconds: int | None, rx: int, tx: int) -> None:
    send(
        f"ovpn AYRILDI cn={device.device_username} "
        f"kullanici={device.user.email if device.user else '-'} "
        f"cihaz={_quote(device.name)} vpn_ip={device.assigned_ip} "
        f"sure={duration_seconds if duration_seconds is not None else '-'} rx={rx} tx={tx}"
    )
