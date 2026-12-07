"""Findings from the 2026-11-10 security review that are not login throttling
(see test_account_lockout.py for that)."""
import itertools
import pyotp
import pytest

from backend.app.http_hardening import MAX_BODY_BYTES
from backend.app.models import SystemLog
from backend.app.services import rate_limit
from backend.tests.test_2fa import _make_admin, _login, _enable_2fa_and_remember

_seq = itertools.count(1)


@pytest.fixture(autouse=True)
def clean_trackers():
    trackers = (rate_limit.admin_login_tracker, rate_limit.forgot_password_tracker,
                rate_limit.admin_password_account_tracker, rate_limit.admin_totp_account_tracker)
    for t in trackers:
        t._store.clear()
    yield
    for t in trackers:
        t._store.clear()


def _last_admin_action(db, needle):
    db.expire_all()
    return (db.query(SystemLog)
            .filter(SystemLog.event_type == "ADMIN_ACTION", SystemLog.details.contains(needle))
            .order_by(SystemLog.id.desc()).first())


# ── unauthenticated input bounds ──────────────────────────────────────────────

def test_forgot_password_rejects_an_oversized_username(app_client, db):
    before = db.query(SystemLog).count()
    r = app_client.post("/api/admin/forgot-password", json={"username": "x" * 65})
    assert r.status_code == 422
    db.expire_all()
    assert db.query(SystemLog).count() == before  # nothing was stored


def test_declared_oversized_body_is_refused(app_client):
    r = app_client.post("/api/admin/forgot-password",
                        json={"username": "x" * (MAX_BODY_BYTES + 1)})
    assert r.status_code == 413


def test_chunked_oversized_body_is_refused(app_client):
    def chunks():
        for _ in range(MAX_BODY_BYTES // 1024 + 2):
            yield b"a" * 1024
    r = app_client.post("/api/admin/forgot-password", content=chunks(),
                        headers={"Content-Type": "application/json"})
    assert r.status_code == 413


def test_chunked_body_under_the_cap_still_reaches_the_handler(app_client):
    r = app_client.post("/api/admin/forgot-password", content=iter([b'{"username":', b'"nobody"}']),
                        headers={"Content-Type": "application/json"})
    assert r.status_code == 200, r.text


# ── API schema and browser headers ────────────────────────────────────────────

@pytest.mark.parametrize("path", ["/openapi.json", "/docs", "/redoc"])
def test_api_schema_is_not_served(app_client, path):
    r = app_client.get(path)
    assert "openapi" not in r.text.lower() and "swagger" not in r.text.lower()


def test_security_headers_on_every_response(app_client):
    for path in ("/api/health", "/api/admin/me"):
        h = app_client.get(path).headers
        assert h["x-frame-options"] == "DENY"
        assert h["x-content-type-options"] == "nosniff"
        assert h["referrer-policy"] == "no-referrer"
        assert "frame-ancestors 'none'" in h["content-security-policy"]


# ── admin account lifecycle ───────────────────────────────────────────────────

def test_recreated_admin_does_not_accept_the_old_holders_token(app_client, admin_headers):
    name = "recycled_admin"
    _make_admin(app_client, admin_headers, name)
    old = {"Authorization": f"Bearer {_login(app_client, name).json()['access_token']}"}
    old_id = app_client.get("/api/admin/me", headers=old).json()["id"]

    assert app_client.delete(f"/api/admin/users/{old_id}", headers=admin_headers).status_code == 200
    _make_admin(app_client, admin_headers, name)
    new = {"Authorization": f"Bearer {_login(app_client, name).json()['access_token']}"}
    # the precondition that made the hole: SQLite reissues the freed id
    assert app_client.get("/api/admin/me", headers=new).json()["id"] == old_id

    assert app_client.get("/api/admin/me", headers=old).status_code == 401


def test_master_totp_reset_ends_the_targets_sessions(app_client, admin_headers):
    name = "totp_reset_target"
    _make_admin(app_client, admin_headers, name)
    session = {"Authorization": f"Bearer {_enable_2fa_and_remember(app_client, name)['access']}"}
    me = app_client.get("/api/admin/me", headers=session)
    assert me.status_code == 200

    r = app_client.delete(f"/api/admin/users/{me.json()['id']}/totp", headers=admin_headers)
    assert r.status_code == 200, r.text
    assert app_client.get("/api/admin/me", headers=session).status_code == 401


def test_totp_disable_guesses_are_limited_and_logged(app_client, admin_headers, db):
    name = "totp_disable_guess"
    _make_admin(app_client, admin_headers, name)
    remembered = _enable_2fa_and_remember(app_client, name)
    session = {"Authorization": f"Bearer {remembered['access']}"}
    good = pyotp.TOTP(remembered["secret"]).now()
    bad = "000000" if good != "000000" else "111111"

    for _ in range(5):
        r = app_client.post("/api/admin/totp/disable", headers=session, json={"totp_code": bad})
        assert r.status_code == 400
    assert _last_admin_action(db, "2FA devre dışı bırakma denemesi").actor == name

    r = app_client.post("/api/admin/totp/disable", headers=session,
                        json={"totp_code": pyotp.TOTP(remembered["secret"]).now()})
    assert r.status_code == 429, r.text


# ── audit trail for VPN user changes ──────────────────────────────────────────

def _user(app_client, admin_headers, **extra):
    r = app_client.post("/api/users", headers=admin_headers,
                        json={"email": f"audit-batch-{next(_seq)}@test.com", **extra})
    assert r.status_code == 201, r.text
    return r.json()


def test_user_create_update_delete_are_audited_as_the_admin(app_client, admin_headers, db):
    g = app_client.post("/api/groups", headers=admin_headers, json={"name": f"audit-batch-g{next(_seq)}"})
    assert g.status_code in (200, 201), g.text
    user = _user(app_client, admin_headers)

    row = _last_admin_action(db, f"Kullanıcı oluşturuldu: {user['email']}")
    assert row and row.actor == "admin"

    r = app_client.put(f"/api/users/{user['id']}", headers=admin_headers,
                       json={"group_ids": [g.json()["id"]], "is_active": False})
    assert r.status_code == 200, r.text
    row = _last_admin_action(db, f"Kullanıcı güncellendi: {user['email']}")
    assert row and row.actor == "admin"
    assert g.json()["name"] in row.details and "aktif → pasif" in row.details

    assert app_client.delete(f"/api/users/{user['id']}", headers=admin_headers).status_code == 200
    row = _last_admin_action(db, f"Kullanıcı silindi: {user['email']}")
    assert row and row.actor == "admin"


def test_unchanged_update_writes_no_audit_row(app_client, admin_headers, db):
    user = _user(app_client, admin_headers)
    r = app_client.put(f"/api/users/{user['id']}", headers=admin_headers, json={"notes": "yalnız not"})
    assert r.status_code == 200, r.text
    assert _last_admin_action(db, f"Kullanıcı güncellendi: {user['email']}") is None


def test_admin_device_add_names_the_admin_and_keeps_the_user_as_actor(app_client, admin_headers, db):
    user = _user(app_client, admin_headers)
    r = app_client.post(f"/api/users/{user['id']}/devices", headers=admin_headers, json={"name": "laptop2"})
    assert r.status_code == 201, r.text
    db.expire_all()
    row = (db.query(SystemLog).filter(SystemLog.event_type == "DEVICE_CREATE", SystemLog.actor == user["email"])
           .order_by(SystemLog.id.desc()).first())
    assert row and "(admin)" in row.details
