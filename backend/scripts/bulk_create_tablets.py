#!/usr/bin/env python3
"""Create the field tablets in bulk and write one credential-embedded .ovpn each.

One profile per physical tablet. Sharing a profile between tablets looks like it
works but doesn't: duplicate-cn is off, so each new connection kicks the other
one and the pair reconnects every couple of minutes forever.

The tablet names come from a plain text file, one name per line (# starts a
comment), so the fleet list stays out of the repository. Default location:
/app/backend/data/tablet_fleet.txt, i.e. <repo>/data/tablet_fleet.txt on the
host. See tablet_fleet.example.txt next to this script. Names like
<Kind>-<Site>-<nn> let a VPN_FLAPPING warning or a log line name the tablet
without a lookup table; keep them ASCII (see the test for why).

The account stores only a bcrypt hash of the passcode, so it is typed in here
(never echoed, never on the command line) and checked against the hash before
any profile is written.

Usage (on the host, as root):

    docker exec -it ovpn-admin-portal \
        python /app/backend/scripts/bulk_create_tablets.py --email fleet@example.com --dry-run
    docker exec -it ovpn-admin-portal \
        python /app/backend/scripts/bulk_create_tablets.py --email fleet@example.com

Re-running is safe: a device whose name already exists is reused, not
duplicated, so an interrupted run can simply be repeated.

Output: /app/backend/data/tabletler/<name>.ovpn (0600) plus tabletler.zip,
which on the host is <repo>/data/tabletler/. Every one of those files is a
credential — anyone holding it can connect as that tablet. Delete them once
they are on the devices.
"""
import argparse
import getpass
import os
import sys
import zipfile

sys.path.insert(0, "/app")

import bcrypt

from backend.app.database import SessionLocal
from backend.app.models import VpnDevice, VpnUser
from backend.app.services import client_config, device_lifecycle
from backend.app.services.log_service import log_event

DEFAULT_LIST = "/app/backend/data/tablet_fleet.txt"
DEFAULT_OUT_DIR = "/app/backend/data/tabletler"


def fleet_names(path: str = DEFAULT_LIST) -> list[str]:
    """Device names from the fleet file: one per line, blank lines and # comments skipped."""
    names = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            name = line.split("#", 1)[0].strip()
            if name:
                names.append(name)
    if len(set(names)) != len(names):
        dupes = sorted({n for n in names if names.count(n) > 1})
        raise ValueError(f"Listede tekrar eden ad var: {', '.join(dupes)}")
    return names


def main() -> int:
    ap = argparse.ArgumentParser(description="Saha tabletlerini toplu oluştur ve profillerini üret")
    ap.add_argument("--email", required=True, help="cihazların açılacağı hesap")
    ap.add_argument("--list", default=DEFAULT_LIST, help=f"tablet adları dosyası (varsayılan {DEFAULT_LIST})")
    ap.add_argument("--out-dir", default=DEFAULT_OUT_DIR)
    ap.add_argument("--dry-run", action="store_true", help="hiçbir şey oluşturma, sadece planı yaz")
    args = ap.parse_args()

    names = fleet_names(args.list)
    db = SessionLocal()
    try:
        user = db.query(VpnUser).filter(VpnUser.email == args.email).first()
        if not user:
            print(f"Kullanıcı bulunamadı: {args.email}", file=sys.stderr)
            return 1

        existing = {d.name: d for d in db.query(VpnDevice).filter(VpnDevice.user_id == user.id)}
        to_create = [n for n in names if n not in existing]

        print(f"Hesap     : {user.email} (cihaz limiti {user.device_limit})")
        print(f"Mevcut    : {len(existing)} cihaz")
        print(f"Oluşacak  : {len(to_create)} cihaz, {len(names) - len(to_create)} tanesi zaten var")
        print(f"Toplamda  : {len(existing) + len(to_create)} cihaz olacak")
        if len(existing) + len(to_create) > user.device_limit:
            print(f"\nDUR: cihaz limiti {user.device_limit} aşılıyor. Panelden limiti yükseltin.",
                  file=sys.stderr)
            return 1
        print()
        for n in names:
            print(f"  {n:<26} {'(var)' if n in existing else 'yeni'}")

        if args.dry_run:
            print("\n--dry-run: hiçbir şey değiştirilmedi.")
            return 0

        passcode = getpass.getpass("\nGeçiş kodu (ekrana yazılmaz): ")
        if not passcode:
            print("Boş geçiş kodu — iptal.", file=sys.stderr)
            return 1
        if not bcrypt.checkpw(passcode.encode(), (user.passcode_hash or "").encode()):
            print("Geçiş kodu bu hesabın kodu ile eşleşmiyor — hiçbir şey yapılmadı.\n"
                  "Kodu hatırlamıyorsanız panelden 'Geçiş kodunu yenile' deyin\n"
                  "(dikkat: bu hesabın TÜM cihazlarındaki gömülü kod geçersiz olur).",
                  file=sys.stderr)
            return 1

        os.makedirs(args.out_dir, exist_ok=True)
        os.chmod(args.out_dir, 0o700)

        written = []
        for name in names:
            device = existing.get(name)
            if device is None:
                # Each create writes the CCD and rebuilds the firewall atomically;
                # a failure raises and leaves nothing half-made for that device.
                device = device_lifecycle.create_device(db, user, name)
                log_event("DEVICE_CREATE", actor=user.email, device_name=name,
                          details=f"Toplu saha tableti oluşturuldu ({device.device_username}, {device.assigned_ip})")
                status = "oluşturuldu"
            else:
                status = "mevcut"

            profile = client_config.embed_credentials(
                client_config.generate_ovpn_config(device, user, db),
                device.device_username,
                passcode,
            )
            path = os.path.join(args.out_dir, f"{name}.ovpn")
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(profile)
            written.append((name, device.device_username, device.assigned_ip, path))
            print(f"  {name:<26} {device.device_username:<32} {device.assigned_ip:<11} {status}")
    finally:
        db.close()

    zip_path = os.path.join(args.out_dir, "tabletler.zip")
    fd = os.open(zip_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as raw, zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as z:
        for name, _, _, path in written:
            z.write(path, f"{name}.ovpn")

    print(f"\n{len(written)} profil yazıldı: {args.out_dir} (dizin 0700, dosyalar 0600)")
    print(f"ZIP: {zip_path}")
    print("Bu dosyaların her biri bir kimlik bilgisidir — tabletlere aktardıktan sonra silin.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
