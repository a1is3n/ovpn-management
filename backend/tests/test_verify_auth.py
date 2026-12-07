"""Smoke tests for verify-auth.py — the OpenVPN auth-user-pass-verify hook.

This script runs on the HOST (a separate process from the panel) on every VPN
connect, reading the shared SQLite DB directly. It is the single gate between a
client and the tunnel, so its exit code (0=allow, 1=deny) must be exactly right.

We exercise it end-to-end as a subprocess against a throwaway SQLite DB, the way
OpenVPN invokes it (credentials via a file in argv[1], DB via DATABASE_URL).
"""
import os
import sqlite3
import subprocess
import sys

import bcrypt
import pytest

_SCRIPT = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    "backend", "verify-auth.py",
)


def _make_db(path: str, *, device_active=1, user_active=1, passcode="s3cr3t-pass"):
    """Create a minimal DB with one user + device. Returns the device_username."""
    pw_hash = bcrypt.hashpw(passcode.encode(), bcrypt.gensalt()).decode()
    con = sqlite3.connect(path)
    con.executescript(
        """
        CREATE TABLE vpn_users (
            id INTEGER PRIMARY KEY, is_active INTEGER, passcode_hash TEXT
        );
        CREATE TABLE vpn_devices (
            id INTEGER PRIMARY KEY, user_id INTEGER, device_username TEXT,
            is_active INTEGER
        );
        """
    )
    con.execute("INSERT INTO vpn_users (id, is_active, passcode_hash) VALUES (1, ?, ?)",
                (user_active, pw_hash))
    con.execute(
        "INSERT INTO vpn_devices (id, user_id, device_username, is_active) VALUES (1, 1, ?, ?)",
        ("alice_laptop", device_active),
    )
    con.commit()
    con.close()
    return "alice_laptop"


def _run(tmp_path, creds_lines, db_path):
    creds = tmp_path / "creds.txt"
    creds.write_text("\n".join(creds_lines) + "\n")
    env = {**os.environ, "DATABASE_URL": f"sqlite:///{db_path}"}
    return subprocess.run(
        [sys.executable, _SCRIPT, str(creds)],
        env=env, capture_output=True, timeout=30,
    )


@pytest.fixture
def db_path(tmp_path):
    return str(tmp_path / "auth.db")


def test_valid_credentials_allow(tmp_path, db_path):
    un = _make_db(db_path, passcode="good-pass")
    res = _run(tmp_path, [un, "good-pass"], db_path)
    assert res.returncode == 0


def test_wrong_passcode_denies(tmp_path, db_path):
    un = _make_db(db_path, passcode="good-pass")
    res = _run(tmp_path, [un, "WRONG"], db_path)
    assert res.returncode == 1


def test_disabled_device_denies(tmp_path, db_path):
    un = _make_db(db_path, device_active=0, passcode="good-pass")
    res = _run(tmp_path, [un, "good-pass"], db_path)
    assert res.returncode == 1


def test_disabled_user_denies(tmp_path, db_path):
    un = _make_db(db_path, user_active=0, passcode="good-pass")
    res = _run(tmp_path, [un, "good-pass"], db_path)
    assert res.returncode == 1


def test_unknown_device_denies(tmp_path, db_path):
    _make_db(db_path, passcode="good-pass")
    res = _run(tmp_path, ["nope_unknown", "good-pass"], db_path)
    assert res.returncode == 1


def test_malformed_creds_file_denies(tmp_path, db_path):
    _make_db(db_path, passcode="good-pass")
    res = _run(tmp_path, ["only_one_line"], db_path)  # missing passcode line
    assert res.returncode == 1


def test_empty_passcode_denies(tmp_path, db_path):
    un = _make_db(db_path, passcode="good-pass")
    res = _run(tmp_path, [un, ""], db_path)
    assert res.returncode == 1
