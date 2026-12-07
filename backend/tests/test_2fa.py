"""Regression guard for the 2FA field-name bug (admin_user_id vs admin_id).

Every path below touches the TrustedDevice / RecoveryCode tables, which used to
raise AttributeError/TypeError. Uses a dedicated admin so it doesn't enable 2FA
on the default admin other tests log in as.
"""
import pyotp


def _make_admin(app_client, admin_headers, username):
    r = app_client.post("/api/admin/users", headers=admin_headers,
                        json={"username": username, "password": "pw12345678", "role": "admin"})
    assert r.status_code == 201, r.text


def _login(app_client, username, password="pw12345678", trust=None):
    headers = {"X-Trust-Token": trust} if trust else None
    return app_client.post("/api/admin/login",
                          data={"username": username, "password": password}, headers=headers)


def _enable_2fa_and_remember(app_client, username, password="pw12345678"):
    tok = _login(app_client, username, password).json()["access_token"]
    h = {"Authorization": f"Bearer {tok}"}
    secret = app_client.get("/api/admin/totp/setup", headers=h).json()["secret"]
    r = app_client.post("/api/admin/totp/enable", headers=h,
                       json={"secret": secret, "totp_code": pyotp.TOTP(secret).now()})
    assert r.status_code == 200, r.text

    partial = _login(app_client, username, password).json()["partial_token"]
    r = app_client.post("/api/admin/totp/verify-login", json={
        "partial_token": partial,
        "totp_code": pyotp.TOTP(secret).now(),
        "remember_device": True,
    })
    assert r.status_code == 200, r.text
    return {
        "secret": secret,
        "trust": r.json()["device_trust_token"],
        "access": r.json()["access_token"],
    }


def test_full_2fa_lifecycle(app_client, admin_headers):
    user = "twofa_user"
    _make_admin(app_client, admin_headers, user)

    # Login (no 2FA yet) → get a token to call setup/enable
    tok = _login(app_client, user).json()["access_token"]
    h = {"Authorization": f"Bearer {tok}"}

    secret = app_client.get("/api/admin/totp/setup", headers=h).json()["secret"]

    # enable → _generate_recovery_codes (used to crash)
    r = app_client.post("/api/admin/totp/enable", headers=h,
                       json={"secret": secret, "totp_code": pyotp.TOTP(secret).now()})
    assert r.status_code == 200, r.text
    codes = r.json()["recovery_codes"]
    assert len(codes) == 8

    # Re-login now requires TOTP
    r = _login(app_client, user)
    assert r.json().get("requires_totp") is True
    partial = r.json()["partial_token"]

    # verify-login + remember_device → _create_trust_token (used to crash)
    r = app_client.post("/api/admin/totp/verify-login", json={
        "partial_token": partial, "totp_code": pyotp.TOTP(secret).now(), "remember_device": True})
    assert r.status_code == 200, r.text
    trust = r.json()["device_trust_token"]
    assert trust

    # Trusted-device login skips 2FA → _verify_trust_token (used to crash)
    r = _login(app_client, user, trust=trust)
    assert r.status_code == 200 and r.json().get("access_token")

    # Recovery-code login → _use_recovery_code (used to crash)
    partial = _login(app_client, user).json()["partial_token"]
    r = app_client.post("/api/admin/totp/verify-login",
                       json={"partial_token": partial, "recovery_code": codes[0]})
    assert r.status_code == 200 and r.json().get("access_token")

    # A used recovery code must not work twice
    partial = _login(app_client, user).json()["partial_token"]
    r = app_client.post("/api/admin/totp/verify-login",
                       json={"partial_token": partial, "recovery_code": codes[0]})
    assert r.status_code == 401


def test_password_change_revokes_trusted_device(app_client, admin_headers):
    user = "trust_pw_change"
    _make_admin(app_client, admin_headers, user)
    remembered = _enable_2fa_and_remember(app_client, user)

    r = app_client.post("/api/admin/change-password",
                        headers={"Authorization": f"Bearer {remembered['access']}"},
                        json={"current_password": "pw12345678", "new_password": "pw87654321"})
    assert r.status_code == 200, r.text

    r = _login(app_client, user, password="pw87654321", trust=remembered["trust"])
    assert r.status_code == 200, r.text
    assert r.json().get("requires_totp") is True
    assert "access_token" not in r.json()


def test_password_reset_revokes_trusted_devices_and_other_reset_tokens(app_client, admin_headers, db):
    from backend.app.auth import create_reset_token
    from backend.app.models import AdminResetToken, AdminUser, TrustedDevice

    user = "trust_pw_reset"
    _make_admin(app_client, admin_headers, user)
    remembered = _enable_2fa_and_remember(app_client, user)
    admin = db.query(AdminUser).filter(AdminUser.username == user).first()

    token = create_reset_token(user, db)
    extra_token = create_reset_token(user, db)

    r = app_client.post("/api/admin/reset-password",
                        json={"token": token, "new_password": "pwreset987"})
    assert r.status_code == 200, r.text

    assert db.query(TrustedDevice).filter(TrustedDevice.admin_id == admin.id).count() == 0
    assert db.query(AdminResetToken).filter(
        AdminResetToken.admin_id == admin.id,
        AdminResetToken.used_at == None,
    ).count() == 0

    r = _login(app_client, user, password="pwreset987", trust=remembered["trust"])
    assert r.status_code == 200, r.text
    assert r.json().get("requires_totp") is True

    r = app_client.post("/api/admin/reset-password",
                        json={"token": extra_token, "new_password": "pwreset654"})
    assert r.status_code == 400


def test_delete_admin_cascades_reset_tokens(app_client, admin_headers, db):
    from backend.app.auth import create_reset_token
    from backend.app.models import AdminResetToken, AdminUser

    user = "reset_token_delete"
    _make_admin(app_client, admin_headers, user)
    admin = db.query(AdminUser).filter(AdminUser.username == user).first()
    create_reset_token(user, db)
    assert db.query(AdminResetToken).filter(AdminResetToken.admin_id == admin.id).count() == 1

    r = app_client.delete(f"/api/admin/users/{admin.id}", headers=admin_headers)
    assert r.status_code == 200, r.text
    assert db.query(AdminResetToken).filter(AdminResetToken.admin_id == admin.id).count() == 0
