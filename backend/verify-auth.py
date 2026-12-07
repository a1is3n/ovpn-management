#!/usr/bin/env python3
"""OpenVPN auth-user-pass-verify hook.

OpenVPN calls this script for every connection attempt:
    auth-user-pass-verify /etc/openvpn/verify-auth.py via-file

The credentials file (passed as argv[1]) contains:
    Line 1: device_username  (e.g. alice_laptop)
    Line 2: passcode         (user's portal passcode)

Exit 0 → allow, Exit 1 → deny.

This script is intentionally dependency-light (stdlib + SQLAlchemy + bcrypt).
It reads directly from the same SQLite DB used by the management panel.
"""
import sys
import os

# Resolve DB path: prefer DATABASE_URL env var (set via server.conf setenv),
# fall back to the production host path where the Docker volume is bind-mounted.
# The container uses /app/backend/data/ but this script runs on the HOST.
_db_url = os.getenv("DATABASE_URL", "sqlite:////opt/ovpn-management/data/ovpn_management.db")
_db_path = _db_url.replace("sqlite:////", "/").replace("sqlite:///", "")

try:
    import bcrypt
    from sqlalchemy import create_engine, text
    from sqlalchemy.orm import sessionmaker
except ImportError as e:
    print(f"[verify-auth] Missing dependency: {e}", file=sys.stderr)
    sys.exit(1)


def deny(reason: str = "") -> None:
    if reason:
        print(f"[verify-auth] DENY: {reason}", file=sys.stderr)
    sys.exit(1)


def allow(username: str) -> None:
    print(f"[verify-auth] ALLOW: {username}", file=sys.stderr)
    sys.exit(0)


def main() -> None:
    if len(sys.argv) < 2:
        deny("No credentials file provided")

    creds_file = sys.argv[1]
    try:
        with open(creds_file) as f:
            lines = f.read().splitlines()
    except OSError as e:
        deny(f"Cannot read credentials file: {e}")

    if len(lines) < 2:
        deny("Credentials file malformed")

    device_username = lines[0].strip()
    passcode = lines[1].strip()

    if not device_username or not passcode:
        deny("Empty username or passcode")

    # Connect to DB. timeout makes a read wait out a concurrent panel write
    # instead of failing instantly with "database is locked" (the panel runs the
    # DB in WAL mode, so this is normally lock-free, but the timeout is a cheap
    # safety net that prevents a transient lock from denying a valid VPN auth).
    try:
        engine = create_engine(
            f"sqlite:///{_db_path}",
            connect_args={"check_same_thread": False, "timeout": 5},
        )
        Session = sessionmaker(bind=engine)
        db = Session()
    except Exception as e:
        deny(f"DB connection failed: {e}")

    try:
        # Fetch device + user in one query
        row = db.execute(text("""
            SELECT d.is_active, u.is_active AS user_active, u.passcode_hash
            FROM vpn_devices d
            JOIN vpn_users u ON d.user_id = u.id
            WHERE d.device_username = :du
            LIMIT 1
        """), {"du": device_username}).fetchone()
    except Exception as e:
        db.close()
        deny(f"DB query failed: {e}")
    finally:
        db.close()

    if row is None:
        deny(f"Unknown device: {device_username}")

    device_active, user_active, passcode_hash = row

    if not device_active:
        deny(f"Device disabled: {device_username}")

    if not user_active:
        deny(f"User account disabled: {device_username}")

    # bcrypt verify
    try:
        match = bcrypt.checkpw(passcode.encode(), passcode_hash.encode())
    except Exception as e:
        deny(f"Passcode check error: {e}")

    if not match:
        deny(f"Wrong passcode for: {device_username}")

    allow(device_username)


if __name__ == "__main__":
    main()
