"""Audit trail answers "which admin did this" + SMTP test is master-only.

ADMIN_ACTION events for admin-on-target operations record the ACTING admin as
actor and the target in details. Device/VPN events keep actor = the user's
email on purpose — they feed user-facing history and name resolution.
"""
import pyotp


def _latest_admin_action(db, needle: str):
    from backend.app.models import SystemLog
    return (
        db.query(SystemLog)
        .filter(SystemLog.event_type == "ADMIN_ACTION", SystemLog.details.ilike(f"%{needle}%"))
        .order_by(SystemLog.id.desc())
        .first()
    )


def test_create_admin_audit_records_acting_admin(app_client, admin_headers, db):
    r = app_client.post("/api/admin/users", headers=admin_headers,
                        json={"username": "audit_target", "password": "pw12345678", "role": "admin"})
    assert r.status_code == 201, r.text

    log = _latest_admin_action(db, "audit_target")
    assert log is not None
    assert log.actor == "admin"                 # the master who performed it
    assert "audit_target" in log.details        # the created account, in details


def test_regenerate_passcode_audit_records_acting_admin(app_client, admin_headers, db):
    u = app_client.post("/api/users", headers=admin_headers,
                        json={"email": "audit-regen@test.com"}).json()
    r = app_client.post(f"/api/users/{u['id']}/regenerate-passcode", headers=admin_headers)
    assert r.status_code == 200, r.text

    log = _latest_admin_action(db, "audit-regen@test.com")
    assert log is not None
    assert log.actor == "admin"
    assert "audit-regen@test.com" in log.details


def test_change_role_audit_records_acting_admin(app_client, admin_headers, db):
    r = app_client.post("/api/admin/users", headers=admin_headers,
                        json={"username": "audit_role", "password": "pw12345678", "role": "admin"})
    target_id = r.json()["id"]
    r = app_client.put(f"/api/admin/users/{target_id}/role", headers=admin_headers,
                       json={"role": "master"})
    assert r.status_code == 200, r.text

    log = _latest_admin_action(db, "audit_role kullanıcısının rolü")
    assert log is not None
    assert log.actor == "admin"

    # tidy up: drop back so other master-count logic isn't affected
    app_client.put(f"/api/admin/users/{target_id}/role", headers=admin_headers,
                   json={"role": "admin"})


def test_smtp_test_requires_master(app_client, admin_headers):
    """A non-master admin must get 403 from /api/settings/test — the endpoint can
    send mail with the STORED smtp password, so it's gated like PUT /settings."""
    r = app_client.post("/api/admin/users", headers=admin_headers,
                        json={"username": "smtp_nonmaster", "password": "pw12345678", "role": "admin"})
    assert r.status_code == 201, r.text

    # Login + mandatory TOTP bootstrap to obtain a usable non-master token.
    tok = app_client.post("/api/admin/login",
                          data={"username": "smtp_nonmaster", "password": "pw12345678"}).json()["access_token"]
    h = {"Authorization": f"Bearer {tok}"}
    secret = app_client.get("/api/admin/totp/setup", headers=h).json()["secret"]
    assert app_client.post("/api/admin/totp/enable", headers=h,
                           json={"secret": secret, "totp_code": pyotp.TOTP(secret).now()}).status_code == 200

    body = {"smtp_host": "mail.test", "smtp_port": "587", "smtp_username": "u",
            "smtp_password": "p", "smtp_sender": "s@test.com", "test_recipient": "r@test.com"}
    denied = app_client.post("/api/settings/test", headers=h, json=body)
    assert denied.status_code == 403, denied.text
