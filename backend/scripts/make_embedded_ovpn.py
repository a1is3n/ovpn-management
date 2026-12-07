#!/usr/bin/env python3
"""Write a .ovpn profile with the credentials embedded, for keyboard-less clients.

Handheld Android terminals can't reasonably type a random passcode, so the
profile carries it instead:

    <auth-user-pass>
    <device_username>
    <passcode>
    </auth-user-pass>

OpenVPN's own core has supported inline credentials since 2.6; whether a given
app does is a per-app question (OpenVPN Connect uses the separate openvpn3
core) — this script exists to make that testable with one real profile.

The panel stores only a bcrypt hash of the passcode, so it cannot be read back:
the passcode is typed in here (never echoed, never passed on the command line,
so it stays out of shell history) and verified against the hash before use.

Usage (on the host, as root):

    docker exec -it ovpn-admin-portal python /app/backend/scripts/make_embedded_ovpn.py jdoe_laptop

Writes /app/backend/data/<device_username>-embedded.ovpn (mode 0600), which is
<repo>/data/<device_username>-embedded.ovpn on the host. That file is a
credential: anyone holding it can connect as this device. Delete it once it is
on the terminal.
"""
import argparse
import getpass
import os
import sys

sys.path.insert(0, "/app")

import bcrypt

from backend.app.database import SessionLocal
from backend.app.models import VpnDevice
from backend.app.services import client_config

DEFAULT_OUT_DIR = "/app/backend/data"


def build_embedded_profile(device, user, db, passcode: str) -> str:
    return client_config.embed_credentials(
        client_config.generate_ovpn_config(device, user, db),
        device.device_username,
        passcode,
    )


def main() -> int:
    ap = argparse.ArgumentParser(description="Kimlik bilgisi gömülü .ovpn üret")
    ap.add_argument("device_username", help="ör. jdoe_laptop")
    ap.add_argument("--out-dir", default=DEFAULT_OUT_DIR)
    args = ap.parse_args()

    db = SessionLocal()
    try:
        device = (db.query(VpnDevice)
                  .filter(VpnDevice.device_username == args.device_username).first())
        if not device:
            print(f"Cihaz bulunamadı: {args.device_username}", file=sys.stderr)
            return 1
        user = device.user
        print(f"Cihaz : {device.name} ({device.device_username}, {device.assigned_ip})")
        print(f"Kullanıcı: {user.email}")

        passcode = getpass.getpass("Geçiş kodu (ekrana yazılmaz): ")
        if not passcode:
            print("Boş geçiş kodu — iptal.", file=sys.stderr)
            return 1
        if not bcrypt.checkpw(passcode.encode(), (user.passcode_hash or "").encode()):
            print("Geçiş kodu bu kullanıcının kodu ile eşleşmiyor — dosya üretilmedi.\n"
                  "Kodu hatırlamıyorsanız panelden 'Geçiş kodunu yenile' ile yeni kod alın\n"
                  "(dikkat: bu kullanıcının TÜM cihazlarındaki kayıtlı kod geçersiz olur).",
                  file=sys.stderr)
            return 1

        profile = build_embedded_profile(device, user, db, passcode)
    finally:
        db.close()

    os.makedirs(args.out_dir, exist_ok=True)
    out = os.path.join(args.out_dir, f"{args.device_username}-embedded.ovpn")
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(profile)
    print(f"\nYazıldı: {out} (izin 0600)")
    print("Bu dosya bir kimlik bilgisidir — terminale aktardıktan sonra silin.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
