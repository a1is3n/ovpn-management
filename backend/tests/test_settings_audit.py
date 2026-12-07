"""Settings changes leave an audit trail, and created_at actually gets written.

Both gaps showed up on the same day: a DNS change had silently moved the
servers some weeks earlier with nothing in the logs to date it, and no device
carried a creation time to narrow it down with either.
"""
from backend.app.models import SystemLog, VpnDevice


def _settings_audit(db):
    return [r for r in db.query(SystemLog).filter(SystemLog.event_type == "ADMIN_ACTION").all()
            if r.details and r.details.startswith("Ayarlar güncellendi")]


def test_changing_a_setting_records_before_and_after(app_client, admin_headers, db):
    app_client.put("/api/settings", headers=admin_headers,
                   json={"vpn_dns_servers": "10.20.30.11, 10.20.30.12"})

    r = app_client.put("/api/settings", headers=admin_headers,
                       json={"vpn_dns_servers": "10.20.30.15, 10.20.30.16"})
    assert r.status_code == 200, r.text

    line = _settings_audit(db)[-1].details
    assert "DNS sunucuları" in line
    assert "'10.20.30.11, 10.20.30.12' → '10.20.30.15, 10.20.30.16'" in line


def test_unchanged_settings_are_not_logged(app_client, admin_headers, db):
    """The form resubmits every field; only real changes belong in the log."""
    app_client.put("/api/settings", headers=admin_headers, json={"smtp_host": "mail.example.com"})
    before = len(_settings_audit(db))

    app_client.put("/api/settings", headers=admin_headers, json={"smtp_host": "mail.example.com"})

    assert len(_settings_audit(db)) == before


def test_secrets_are_recorded_as_changed_not_quoted(app_client, admin_headers, db):
    r = app_client.put("/api/settings", headers=admin_headers,
                       json={"smtp_password": "hunter2-not-in-the-log"})
    assert r.status_code == 200, r.text

    line = _settings_audit(db)[-1].details
    assert "SMTP şifre: değiştirildi" in line
    assert "hunter2" not in line


def test_bulky_settings_are_summarised_by_length(app_client, admin_headers, db):
    pem = ("-----BEGIN CERTIFICATE-----\n" + "A" * 64 + "\n-----END CERTIFICATE-----\n")
    r = app_client.put("/api/settings", headers=admin_headers, json={"openvpn_ca_cert": pem})
    assert r.status_code == 200, r.text

    line = _settings_audit(db)[-1].details
    assert "CA sertifikası: değiştirildi (" in line
    assert "BEGIN CERTIFICATE" not in line


def test_new_devices_get_a_creation_time(app_client, admin_headers, db):
    """server_default alone never wrote this column — the tables have no DEFAULT."""
    u = app_client.post("/api/users", headers=admin_headers,
                        json={"email": "created-at@test.com"}).json()
    app_client.post(f"/api/users/{u['id']}/devices", headers=admin_headers, json={"name": "Laptop"})

    device = db.query(VpnDevice).filter(VpnDevice.user_id == u["id"]).first()
    assert device.created_at is not None


def test_new_users_get_a_creation_time(app_client, admin_headers, db):
    from backend.app.models import VpnUser

    app_client.post("/api/users", headers=admin_headers, json={"email": "user-created@test.com"})

    user = db.query(VpnUser).filter(VpnUser.email == "user-created@test.com").first()
    assert user.created_at is not None
