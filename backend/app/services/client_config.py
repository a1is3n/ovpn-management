"""Client artifact generation — .ovpn profiles and ZIP install bundles.

Everything here produces text/bytes handed to the end user; nothing touches the
host (CCD files, nftables, the management socket — that's openvpn_manager's
job). Split out so "code that talks to the host" stays in one place.
"""
import re
import os
import datetime
import ipaddress
from sqlalchemy.orm import Session

from backend.app.config import settings
from backend.app.models import VpnDevice, VpnUser
from backend.app.services import openvpn_manager


class ServerConfigError(RuntimeError):
    """Raised when a client config is requested before the server CA/TLS-auth
    material is set up — so we never hand out a silently-broken .ovpn."""


def safe_download_stem(name: str) -> str:
    """Filesystem/script-safe basename for generated client artifacts."""
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", (name or "").strip()).strip("._-")
    return (stem or "device")[:64]


def _script_safe_text(value: str) -> str:
    """Plain text for README/install scripts; strips command metacharacters."""
    return re.sub(r"[^A-Za-z0-9 ._@-]+", "_", value or "")


_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)


def normalize_openvpn_endpoint(value: str, *, allow_placeholder: bool = False) -> str:
    endpoint = str(value or "").strip()
    if allow_placeholder and endpoint == "VPN_SERVER_IP":
        return endpoint
    if not endpoint:
        raise ValueError("OpenVPN endpoint bos olamaz")
    if _CONTROL_RE.search(endpoint) or any(ch.isspace() for ch in endpoint):
        raise ValueError("OpenVPN endpoint bosluk veya kontrol karakteri iceremez")
    if any(ch in endpoint for ch in "/?#"):
        raise ValueError("OpenVPN endpoint yalnizca host/IP degeri olmali")
    try:
        ipaddress.ip_address(endpoint)
        return endpoint
    except ValueError:
        pass
    if not _HOSTNAME_RE.match(endpoint):
        raise ValueError("OpenVPN endpoint gecerli bir IP veya hostname olmali")
    return endpoint


def normalize_openvpn_port(value: str | int) -> str:
    raw = str(value or "").strip()
    if not raw.isdigit():
        raise ValueError("OpenVPN port sayisal olmali")
    port = int(raw)
    if port < 1 or port > 65535:
        raise ValueError("OpenVPN port 1-65535 arasinda olmali")
    return str(port)


def normalize_openvpn_proto(value: str) -> str:
    proto = str(value or "").strip().lower()
    if proto not in {"udp", "tcp"}:
        raise ValueError("OpenVPN protokolu udp veya tcp olmali")
    return proto


# Pasted CA / tls-auth text goes verbatim between <ca>…</ca> / <tls-auth>…
# into every user's .ovpn. Anything but the bare PEM block(s) could close the
# tag and inject directives (`script-security 2` + `up "…"` = code execution on
# employees' machines), so accept exactly the expected armour and nothing else.
_CA_BLOCK = r"-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]{1,76}\n)+-----END CERTIFICATE-----"
_CA_RE = re.compile(rf"(?:{_CA_BLOCK}\n?)+")
_TLS_AUTH_RE = re.compile(
    r"-----BEGIN OpenVPN Static key V1-----\n(?:[0-9a-fA-F]{1,64}\n)+-----END OpenVPN Static key V1-----\n?"
)


def _pem_lines(value: str) -> str:
    """Normalise line endings/whitespace; drop blank and '#' comment lines
    (openvpn --genkey writes a comment header into ta.key). '' → clears."""
    lines = [ln.strip() for ln in str(value or "").replace("\r\n", "\n").replace("\r", "\n").split("\n")]
    return "\n".join(ln for ln in lines if ln and not ln.startswith("#"))


def normalize_ca_cert(value: str) -> str:
    text = _pem_lines(value)
    if text and not _CA_RE.fullmatch(text + "\n"):
        raise ValueError("CA sertifikası yalnızca PEM formatında CERTIFICATE blok(lar)ı içermelidir")
    return text


def normalize_tls_auth_key(value: str) -> str:
    text = _pem_lines(value)
    if text and not _TLS_AUTH_RE.fullmatch(text + "\n"):
        raise ValueError("TLS-auth anahtarı yalnızca 'OpenVPN Static key V1' bloğu içermelidir")
    return text


def _first_valid_client_setting(candidates, normalizer, default: str) -> str:
    for candidate in candidates:
        if candidate in (None, ""):
            continue
        try:
            return normalizer(candidate)
        except ValueError as e:
            openvpn_manager._log(f"[ERR] Invalid OpenVPN client setting ignored: {e}")
    return default


ENDPOINT_PLACEHOLDER = "VPN_SERVER_IP"


def resolve_client_endpoint(db: Session) -> str:
    """Resolve the effective remote endpoint for generated .ovpn profiles.

    Tries the DB setting, then the env default; falls back to the placeholder
    ``VPN_SERVER_IP`` when neither is a valid host/IP (so a profile is still
    produced, but an unconfigured endpoint is detectable via endpoint_configured).
    """
    return _first_valid_client_setting(
        [openvpn_manager._get_setting(db, "openvpn_endpoint"), settings.OPENVPN_ENDPOINT, ENDPOINT_PLACEHOLDER],
        lambda v: normalize_openvpn_endpoint(v, allow_placeholder=True),
        ENDPOINT_PLACEHOLDER,
    )


def endpoint_configured(db: Session) -> bool:
    """True when a real OpenVPN endpoint is set (not the placeholder).

    When False, every generated .ovpn carries ``remote VPN_SERVER_IP`` and will
    not connect — so callers can warn instead of silently shipping a dead profile.
    """
    return resolve_client_endpoint(db) != ENDPOINT_PLACEHOLDER


def _read_file_safe(path: str) -> str:
    """Read a file, return empty string on error."""
    try:
        with open(path) as f:
            return f.read().strip()
    except Exception:
        return ""


def get_ca_cert(db: Session) -> str:
    """Return CA certificate PEM (from DB setting or /etc/openvpn/ca.crt)."""
    # 1. DB setting (admin can paste CA cert in Settings page)
    ca = openvpn_manager._get_setting(db, "openvpn_ca_cert")
    if ca:
        return ca
    # 2. File on host
    ca = _read_file_safe(os.path.join(settings.OPENVPN_CONFIG_DIR, "ca.crt"))
    if ca:
        return ca
    return "# CA certificate not configured — paste into Settings → OpenVPN CA Cert"


def get_tls_auth_key(db: Session) -> str:
    """Return TLS-auth key (from DB setting or /etc/openvpn/ta.key)."""
    ta = openvpn_manager._get_setting(db, "openvpn_tls_auth_key")
    if ta:
        return ta
    ta = _read_file_safe(os.path.join(settings.OPENVPN_CONFIG_DIR, "ta.key"))
    if ta:
        return ta
    return "# TLS-auth key not configured"


def server_config_ready(db: Session) -> tuple[bool, str]:
    """Is the server-side crypto material present so a usable .ovpn can be built?

    A profile without the real CA cert (and TLS-auth key) connects to nothing —
    better to block the download with a clear message than to ship a file the
    user will only discover is broken at connect time.
    """
    ca = openvpn_manager._get_setting(db, "openvpn_ca_cert") or _read_file_safe(
        os.path.join(settings.OPENVPN_CONFIG_DIR, "ca.crt")
    )
    if not ca:
        return False, "CA sertifikası ayarlanmamış — Ayarlar → OpenVPN CA Cert alanına yapıştırın"
    ta = openvpn_manager._get_setting(db, "openvpn_tls_auth_key") or _read_file_safe(
        os.path.join(settings.OPENVPN_CONFIG_DIR, "ta.key")
    )
    if not ta:
        return False, "TLS-auth anahtarı ayarlanmamış — Ayarlar → OpenVPN TLS-Auth Key alanına yapıştırın"
    return True, ""


def generate_ovpn_config(device: VpnDevice, user: VpnUser, db: Session) -> str:
    """Generate a .ovpn config file for the device.

    The user authenticates with device_username + passcode when connecting.
    Private keys are never involved — this is username/password auth.

    Raises ServerConfigError if the CA/TLS-auth material isn't configured yet.
    """
    ready, reason = server_config_ready(db)
    if not ready:
        raise ServerConfigError(reason)

    endpoint = resolve_client_endpoint(db)
    port = _first_valid_client_setting(
        [openvpn_manager._get_setting(db, "openvpn_port"), settings.OPENVPN_PORT, "1194"],
        normalize_openvpn_port,
        "1194",
    )
    proto = _first_valid_client_setting(
        [openvpn_manager._get_setting(db, "openvpn_proto"), settings.OPENVPN_PROTO, "udp"],
        normalize_openvpn_proto,
        "udp",
    )
    # DNS is NOT written here: the server pushes it (push-routes.conf), so a
    # profile downloaded today keeps working when the DNS servers move. Baking
    # it in pinned every installed profile to the servers of its download day.
    exit_notify = "explicit-exit-notify 3" if proto.lower().startswith("udp") else ""

    ca_cert = get_ca_cert(db)
    tls_auth = get_tls_auth_key(db)

    # No `auth-nocache` in the template — deliberate: clients keep the passcode
    # in memory, so a global-route SIGHUP (which reconnects EVERY client) doesn't
    # prompt the whole company for credentials at once.

    # An unconfigured endpoint resolves to the placeholder; flag it loudly in the
    # file header so a non-connecting profile isn't handed out silently.
    endpoint_warning = (
        f"# UYARI: OpenVPN sunucu adresi ayarlanmamis ('{endpoint}'). Bu profil\n"
        f"#        baglanamaz. Yonetici: Ayarlar -> OpenVPN Endpoint alanini doldurun.\n"
        if endpoint == ENDPOINT_PLACEHOLDER else ""
    )

    return f"""# OpenVPN Client Config
# Device  : {device.name}
# Username : {device.device_username}
# Password : kullanıcı geçiş kodunuz (passcode)
# Generated: {datetime.datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC
{endpoint_warning}
client
dev tun
proto {proto}
remote {endpoint} {port}
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
auth-user-pass
# Bu profil istemci sertifikasi kullanmaz (kimlik: tls-auth + kullanici adi +
# gecis kodu). OpenVPN Connect'in cekirdegi aksi halde her profilde sertifika
# bekler ve Android'de ice aktarirken "sertifika sec / sertifikasiz devam et"
# uyarisi cikarir. setenv oldugu icin diger istemciler satiri yok sayar.
setenv CLIENT_CERT 0
cipher AES-256-GCM
auth SHA256
key-direction 1
verb 3
{exit_notify}

<ca>
{ca_cert}
</ca>
<tls-auth>
{tls_auth}
</tls-auth>
"""


def embed_credentials(profile: str, device_username: str, passcode: str) -> str:
    """Replace the bare `auth-user-pass` directive with an inline credential block.

    For keyboard-less clients (Android handheld terminals) that can't reasonably
    type a random passcode. OpenVPN's core has supported inline credentials
    since 2.6; OpenVPN Connect was verified to accept this form.

    The result is a credential in itself: whoever holds the file can connect as
    this device. Callers must only produce it for the passcode's owner.
    """
    block = f"<auth-user-pass>\n{device_username}\n{passcode}\n</auth-user-pass>"
    lines = profile.split("\n")
    if "auth-user-pass" not in lines:
        raise ServerConfigError("Profil şablonunda 'auth-user-pass' satırı bulunamadı")
    lines[lines.index("auth-user-pass")] = block
    for i, line in enumerate(lines):
        if line.startswith("# Password :"):
            lines[i] = "# Password : dosyanin icine gomuldu (<auth-user-pass> blogu)"
    return "\n".join(lines)


# ─── Install Package Generation ───────────────────────────────────────────────

def generate_install_package(device: VpnDevice, user: VpnUser, db: Session) -> bytes:
    """Return a ZIP bundle: .ovpn profile + per-platform install guides."""
    import io
    import zipfile

    ovpn_content = generate_ovpn_config(device, user, db)
    ovpn_filename = f"{safe_download_stem(device.device_username)}.ovpn"
    portal_url = openvpn_manager._get_setting(db, "portal_url") or "https://vpn.example.com/portal"

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(ovpn_filename, ovpn_content)
        zf.writestr("README.txt", _pkg_readme(device, ovpn_filename, portal_url))
        zf.writestr("windows/install.bat", _pkg_windows_bat(device, ovpn_filename))
        zf.writestr("macos/install.sh", _pkg_macos_sh(device))
        zf.writestr("linux/install.sh", _pkg_linux_sh(device, ovpn_filename))
    buf.seek(0)
    return buf.read()


def _pkg_readme(device: VpnDevice, ovpn_filename: str, portal_url: str) -> str:
    du = device.device_username
    device_name = _script_safe_text(device.name)
    return f"""===================================================
 OpenVPN Baglanti Paketi - {device_name}
===================================================

Baglanti Bilgileri
------------------
  VPN Kullanici Adi : {du}
  VPN Sifresi       : Portal gecis kodunuz
  Portal            : {portal_url}

Bu pakette:
  {ovpn_filename}     - OpenVPN baglanti profili
  windows/install.bat - Windows kurulum rehberi
  macos/install.sh    - macOS kurulum rehberi
  linux/install.sh    - Linux kurulum rehberi

---------------------------------------------------
WINDOWS
---------------------------------------------------
1. OpenVPN GUI indirin:
   https://openvpn.net/community-downloads/
2. {ovpn_filename} dosyasini su klasore kopyalayin:
   C:\\Users\\<kullanici>\\OpenVPN\\config\\
3. Sistem tepsisi -> OpenVPN ikonu -> sag tik -> Connect
4. Kullanici adi : {du}
   Sifre         : Portal gecis kodunuz

---------------------------------------------------
MACOS
---------------------------------------------------
Secenek A - Tunnelblick (onerilen):
  https://tunnelblick.net/downloads.html
  .ovpn dosyasini Tunnelblick ikonuna surukleyin.
Secenek B - OpenVPN Connect:
  https://apps.apple.com/app/openvpn-connect/id590379981

---------------------------------------------------
LINUX (Debian / Ubuntu)
---------------------------------------------------
  sudo apt update && sudo apt install -y openvpn
  sudo openvpn --config {ovpn_filename}
RHEL / Fedora:
  sudo dnf install -y openvpn
  sudo openvpn --config {ovpn_filename}

---------------------------------------------------
iOS / ANDROID
---------------------------------------------------
  "OpenVPN Connect" uygulamasini indirin.
  .ovpn dosyasini uygulamaya aktarin.
  Kullanici adi: {du}

===================================================
Destek: {portal_url}
===================================================
"""


def _pkg_windows_bat(device: VpnDevice, ovpn_filename: str) -> str:
    du = device.device_username
    device_name = _script_safe_text(device.name)
    return f"""@echo off
chcp 65001 > nul
echo.
echo  OpenVPN Kurulum Yardimcisi - {device_name}
echo  ==============================================
echo.
echo  Adim 1: OpenVPN GUI indirin ve kurun
echo  https://openvpn.net/community-downloads/
echo.
echo  Adim 2: {ovpn_filename} dosyasini kopyalayin:
echo  C:\\Users\\%USERNAME%\\OpenVPN\\config\\
echo.
echo  Adim 3: Sistem tepsisi -^> OpenVPN ikonu -^> Connect
echo.
echo  Baglanti bilgileri:
echo    Kullanici adi : {du}
echo    Sifre         : Portal gecis kodunuz
echo.
start https://openvpn.net/community-downloads/
pause
"""


def _pkg_macos_sh(device: VpnDevice) -> str:
    du = device.device_username
    device_name = _script_safe_text(device.name)
    return f"""#!/bin/bash
echo ""
echo " OpenVPN Kurulum - {device_name}"
echo " =================================="
echo ""
echo " Secenek A - Tunnelblick:"
echo "   brew install --cask tunnelblick"
echo "   veya https://tunnelblick.net/downloads.html"
echo "   .ovpn dosyasini Tunnelblick ikonuna surukleyin."
echo ""
echo " Secenek B - OpenVPN Connect:"
echo "   https://apps.apple.com/app/openvpn-connect/id590379981"
echo ""
echo " Kullanici adi : {du}"
echo " Sifre         : Portal gecis kodunuz"
echo ""
open "https://tunnelblick.net/downloads.html" 2>/dev/null || true
"""


def _pkg_linux_sh(device: VpnDevice, ovpn_filename: str) -> str:
    du = device.device_username
    device_name = _script_safe_text(device.name)
    return f"""#!/bin/bash
echo ""
echo " OpenVPN Kurulum - {device_name}"
echo " =================================="
echo ""
echo " Debian / Ubuntu:"
echo "   sudo apt update && sudo apt install -y openvpn"
echo " RHEL / Fedora:"
echo "   sudo dnf install -y openvpn"
echo ""
echo " Baglanmak icin:"
echo "   sudo openvpn --config {ovpn_filename}"
echo ""
echo " Kullanici adi : {du}"
echo " Sifre         : Portal gecis kodunuz"
echo ""
"""
