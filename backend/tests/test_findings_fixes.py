"""Regression guards for the 6 review findings (F1–F6):
token_version JWT invalidation, TOTP-enable 400, validation hardening, and the
device_username collision retry."""

import pyotp


# ── Release hardening: weak JWT secret must not boot production ───────────────

def test_weak_jwt_secret_fails_production_startup(monkeypatch):
    from backend.app import main
    from backend.app.config import settings

    monkeypatch.setattr(settings, "ENV_MODE", "PRODUCTION")
    monkeypatch.setattr(settings, "JWT_SECRET", "short")

    try:
        main._validate_startup_secrets()
    except RuntimeError as e:
        assert "JWT_SECRET" in str(e)
    else:
        raise AssertionError("weak production JWT_SECRET should fail startup")


# ── F1: token_version invalidates existing JWTs ───────────────────────────────

def test_admin_token_version_bump_invalidates_jwt(app_client, admin_headers, db):
    from backend.app.models import AdminUser

    assert app_client.get("/api/admin/me", headers=admin_headers).status_code == 200

    admin = db.query(AdminUser).filter(AdminUser.username == "admin").first()
    admin.token_version = (admin.token_version or 0) + 1
    db.commit()
    try:
        # the header token still carries the old tv → must now be rejected
        assert app_client.get("/api/admin/me", headers=admin_headers).status_code == 401
    finally:
        admin.token_version = admin.token_version - 1
        db.commit()


def test_portal_token_version_invalidates_jwt(app_client, admin_headers, db):
    from backend.app.models import VpnUser
    from backend.app.auth import get_password_hash

    u = app_client.post("/api/users", headers=admin_headers, json={"email": "tv-portal@test.com"}).json()
    user = db.query(VpnUser).filter(VpnUser.id == u["id"]).first()
    user.passcode_hash = get_password_hash("knownpass123")
    db.commit()

    login = app_client.post("/api/portal/login", json={"email": "tv-portal@test.com", "passcode": "knownpass123"})
    assert login.status_code == 200, login.text
    hdr = {"Authorization": f"Bearer {login.json()['access_token']}"}
    assert app_client.get("/api/portal/me", headers=hdr).status_code == 200

    user.token_version = (user.token_version or 0) + 1
    db.commit()
    assert app_client.get("/api/portal/me", headers=hdr).status_code == 401


def test_admin_password_change_bumps_token_version(app_client, admin_headers, db):
    """change-password increments token_version (so the just-used token dies)."""
    from backend.app.models import AdminUser
    before = db.query(AdminUser).filter(AdminUser.username == "admin").first().token_version

    r = app_client.post("/api/admin/change-password", headers=admin_headers,
                        json={"current_password": "admin12345", "new_password": "tempPass123456"})
    assert r.status_code == 200, r.text
    db.expire_all()
    after = db.query(AdminUser).filter(AdminUser.username == "admin").first().token_version
    assert after == before + 1

    # restore password so the session-scoped admin_headers keeps working downstream
    admin = db.query(AdminUser).filter(AdminUser.username == "admin").first()
    from backend.app.auth import get_password_hash
    admin.password_hash = get_password_hash("admin12345")
    db.commit()


# ── F4: concurrent device_username collision → regenerate, no 500 ─────────────

def test_create_device_with_ip_regenerates_username_on_collision(db):
    from backend.app.services import ip_pool
    from backend.app.models import VpnUser

    user = VpnUser(email="ippool-collide@test.com", passcode_hash="x", is_active=True)
    db.add(user)
    db.commit()
    db.refresh(user)

    ip_pool.create_device_with_ip(db, user_id=user.id, name="D1", device_username="taken_name")
    seq = iter(["taken_name", "fresh_unique_name"])
    dev = ip_pool.create_device_with_ip(db, user_id=user.id, name="D2", device_username=lambda: next(seq))
    assert dev.device_username == "fresh_unique_name"


# ── F5: TOTP enable with a malformed secret → 400 (not 500) ────────────────────

def test_totp_enable_invalid_secret_returns_400(app_client, admin_headers):
    # A fresh admin without 2FA can hit the bootstrap totp endpoints.
    app_client.post("/api/admin/users", headers=admin_headers,
                    json={"username": "totptest", "password": "password1234", "role": "admin"})
    login = app_client.post("/api/admin/login", data={"username": "totptest", "password": "password1234"})
    assert login.status_code == 200, login.text
    hdr = {"Authorization": f"Bearer {login.json()['access_token']}"}

    r = app_client.post("/api/admin/totp/enable", headers=hdr,
                        json={"secret": "not-valid-base32!!!", "totp_code": "123456"})
    assert r.status_code == 400, r.text


def test_totp_enable_valid_secret_still_works(app_client, admin_headers):
    app_client.post("/api/admin/users", headers=admin_headers,
                    json={"username": "totpok", "password": "password1234", "role": "admin"})
    login = app_client.post("/api/admin/login", data={"username": "totpok", "password": "password1234"})
    hdr = {"Authorization": f"Bearer {login.json()['access_token']}"}
    secret = app_client.get("/api/admin/totp/setup", headers=hdr).json()["secret"]
    r = app_client.post("/api/admin/totp/enable", headers=hdr,
                        json={"secret": secret, "totp_code": pyotp.TOTP(secret).now()})
    assert r.status_code == 200, r.text


# ── F6: validation hardening ──────────────────────────────────────────────────

def test_group_name_validation(app_client, admin_headers):
    assert app_client.post("/api/groups", headers=admin_headers, json={"name": "   "}).status_code == 422
    assert app_client.post("/api/groups", headers=admin_headers, json={"name": "x" * 65}).status_code == 422
    # a normal name still works
    assert app_client.post("/api/groups", headers=admin_headers, json={"name": "ValidGrpName"}).status_code == 201


def test_admin_email_validation(app_client, admin_headers):
    r = app_client.post("/api/admin/users", headers=admin_headers,
                        json={"username": "bademail", "password": "password1234", "email": "not-an-email"})
    assert r.status_code == 422, r.text
    # valid email accepted
    ok = app_client.post("/api/admin/users", headers=admin_headers,
                         json={"username": "goodemail", "password": "password1234", "email": "ok@example.com"})
    assert ok.status_code == 201, ok.text


def test_admin_username_validation(app_client, admin_headers):
    # spaces / too short rejected
    assert app_client.post("/api/admin/users", headers=admin_headers,
                           json={"username": "a b", "password": "password1234"}).status_code == 422
    assert app_client.post("/api/admin/users", headers=admin_headers,
                           json={"username": "ab", "password": "password1234"}).status_code == 422


# ── L1: VPN user full_name validation (length cap + control-char strip) ────────

def test_user_full_name_validation(app_client, admin_headers):
    # over-long name rejected
    assert app_client.post("/api/users", headers=admin_headers,
                           json={"email": "fn1@test.com", "full_name": "x" * 129}).status_code == 422
    # control character rejected
    assert app_client.post("/api/users", headers=admin_headers,
                           json={"email": "fn2@test.com", "full_name": "bad\nname"}).status_code == 422
    # a normal name is accepted and trimmed
    r = app_client.post("/api/users", headers=admin_headers,
                        json={"email": "fn3@test.com", "full_name": "  Alice Doe  "})
    assert r.status_code == 201, r.text
    assert r.json()["full_name"] == "Alice Doe"


# ── L5: SMTP test recipient must be a valid email (blocks header injection) ─────

def test_smtp_test_recipient_must_be_email(app_client, admin_headers):
    r = app_client.post("/api/settings/test", headers=admin_headers, json={
        "smtp_host": "smtp.example.com", "smtp_port": "587",
        "smtp_username": "u", "smtp_password": "p", "smtp_sender": "s@example.com",
        "test_recipient": "not-an-email",
    })
    assert r.status_code == 422, r.text


# ── L3: rate-limiter sweeps stale entries (no unbounded growth) ────────────────

def test_rate_limiter_sweeps_stale_entries(monkeypatch):
    from backend.app.services import rate_limit
    from backend.app.services.rate_limit import _FailedLoginTracker, WINDOW_SECONDS

    clock = [1000.0]
    monkeypatch.setattr(rate_limit.time, "time", lambda: clock[0])

    tracker = _FailedLoginTracker()
    tracker.record_failure("1.1.1.1")
    assert "1.1.1.1" in tracker._store

    # Advance past the failure window; a new IP's failure triggers the sweep.
    clock[0] += WINDOW_SECONDS + 1
    tracker.record_failure("2.2.2.2")
    assert "1.1.1.1" not in tracker._store  # stale entry evicted
    assert "2.2.2.2" in tracker._store
