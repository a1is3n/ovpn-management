"""Per-account admin login limits.

The per-IP limiter alone was avoidable two ways: rotate source addresses (an
IPv6 /64 is one subscriber), or log in to any other account from the same
address, which wiped the IP's counter between guesses. Each test below changes
the source address on every request so only the account counters can stop it.
"""
import itertools
import time
import pyotp
import pytest

from backend.app.services import rate_limit
from backend.tests.test_2fa import _make_admin, _enable_2fa_and_remember

_ips = (f"198.51.{i // 250}.{i % 250 + 1}" for i in itertools.count())


def _login(app_client, username, password="pw12345678", trust=None, ip=None):
    headers = {"CF-Connecting-IP": ip or next(_ips)}
    if trust:
        headers["X-Trust-Token"] = trust
    return app_client.post("/api/admin/login",
                           data={"username": username, "password": password}, headers=headers)


def _verify(app_client, partial, code, ip=None):
    return app_client.post("/api/admin/totp/verify-login",
                           json={"partial_token": partial, "totp_code": code},
                           headers={"CF-Connecting-IP": ip or next(_ips)})


@pytest.fixture(autouse=True)
def clean_trackers():
    trackers = (rate_limit.admin_login_tracker,
                rate_limit.admin_password_account_tracker,
                rate_limit.admin_totp_account_tracker)
    for t in trackers:
        t._store.clear()
    yield
    for t in trackers:
        t._store.clear()


def test_password_guessing_from_many_addresses_locks_the_account(app_client, admin_headers):
    _make_admin(app_client, admin_headers, "lock_pw")
    for _ in range(9):
        assert _login(app_client, "lock_pw", "wrong-guess").status_code == 401
    # the tenth wrong guess trips the limit; the right password no longer helps
    assert _login(app_client, "lock_pw", "wrong-guess").status_code == 401
    r = _login(app_client, "lock_pw")
    assert r.status_code == 429, r.text
    assert "saniye" in r.json()["detail"]


def test_lock_is_per_account_and_expires(app_client, admin_headers):
    _make_admin(app_client, admin_headers, "lock_a")
    _make_admin(app_client, admin_headers, "lock_b")
    for _ in range(10):
        _login(app_client, "lock_a", "wrong-guess")
    assert _login(app_client, "lock_a").status_code == 429
    assert _login(app_client, "lock_b").status_code == 200

    rate_limit.admin_password_account_tracker._store["lock_a"]["blocked_until"] = 0.0
    assert _login(app_client, "lock_a").status_code == 200


def test_unknown_username_locks_the_same_way(app_client):
    for _ in range(10):
        assert _login(app_client, "no_such_admin", "wrong-guess").status_code == 401
    assert _login(app_client, "no_such_admin", "wrong-guess").status_code == 429


def test_own_success_clears_only_own_counter(app_client, admin_headers):
    _make_admin(app_client, admin_headers, "lock_reset")
    for _ in range(9):
        _login(app_client, "lock_reset", "wrong-guess")
    assert _login(app_client, "lock_reset").status_code == 200
    for _ in range(9):
        assert _login(app_client, "lock_reset", "wrong-guess").status_code == 401
    assert _login(app_client, "lock_reset").status_code == 200


def test_trusted_device_is_not_locked_out_by_someone_elses_guessing(app_client, admin_headers):
    _make_admin(app_client, admin_headers, "lock_trusted")
    remembered = _enable_2fa_and_remember(app_client, "lock_trusted")
    for _ in range(10):
        _login(app_client, "lock_trusted", "wrong-guess")
    assert _login(app_client, "lock_trusted").status_code == 429

    r = _login(app_client, "lock_trusted", trust=remembered["trust"])
    assert r.status_code == 200, r.text
    assert r.json().get("access_token")


def test_another_accounts_trust_token_gives_no_exemption(app_client, admin_headers):
    _make_admin(app_client, admin_headers, "lock_victim")
    _make_admin(app_client, admin_headers, "lock_other")
    other = _enable_2fa_and_remember(app_client, "lock_other")
    for _ in range(10):
        _login(app_client, "lock_victim", "wrong-guess", trust=other["trust"])
    assert _login(app_client, "lock_victim", trust=other["trust"]).status_code == 429


def test_wrong_totp_codes_lock_the_account_despite_other_logins(app_client, admin_headers):
    """The measured hole: 40 wrong codes at one account with zero blocks, by
    logging in to a second account from the same address between guesses."""
    _make_admin(app_client, admin_headers, "lock_totp")
    _make_admin(app_client, admin_headers, "lock_helper")
    secret = _enable_2fa_and_remember(app_client, "lock_totp")["secret"]
    partial = _login(app_client, "lock_totp").json()["partial_token"]
    good = pyotp.TOTP(secret).now()
    bad = "000000" if good != "000000" else "111111"

    for _ in range(5):
        assert _verify(app_client, partial, bad, ip="203.0.113.9").status_code == 401
        # the old reset: a successful login from the same address
        assert _login(app_client, "lock_helper", ip="203.0.113.9").status_code == 200

    r = _verify(app_client, partial, pyotp.TOTP(secret).now())
    assert r.status_code == 429, r.text

    rate_limit.admin_totp_account_tracker._store["lock_totp"]["blocked_until"] = 0.0
    # Codes are single-use and the current one went into enabling the login
    # above; the next step's code is still inside the accepted window.
    next_code = pyotp.TOTP(secret).at(time.time() + 30)
    assert _verify(app_client, partial, next_code).status_code == 200


def test_totp_lock_is_logged_as_password_known(app_client, admin_headers, db):
    from backend.app.models import SystemLog
    _make_admin(app_client, admin_headers, "lock_totp_log")
    _enable_2fa_and_remember(app_client, "lock_totp_log")
    partial = _login(app_client, "lock_totp_log").json()["partial_token"]
    for _ in range(5):
        _verify(app_client, partial, "000000")
    row = (db.query(SystemLog)
           .filter(SystemLog.event_type == "ADMIN_LOGIN_FAIL", SystemLog.actor == "lock_totp_log")
           .order_by(SystemLog.id.desc()).first())
    assert "15 dakika" in row.details


def test_ipv6_addresses_share_one_slash_64_bucket():
    tracker = rate_limit._FailedLoginTracker()
    for i in range(rate_limit.MAX_FAILURES):
        tracker.record_failure(f"2001:db8:1:2::{i + 1:x}")
    assert tracker.is_blocked("2001:db8:1:2:ffff::1")
    assert not tracker.is_blocked("2001:db8:1:3::1")
    assert not tracker.is_blocked("192.0.2.1")
