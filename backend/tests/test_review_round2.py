"""Regression guards for the second review round (B/R/C findings):

B2  admin login is constant-time-ish — unknown user behaves like wrong password
C1  create_user surfaces a one-time passcode when SMTP can't email it
C6  .ovpn / package download is blocked until CA + TLS-auth are configured
C7  admin email change requires the current password
R3  expired trust/reset tokens are swept
R4  device rename validates the name (422 on injection chars)
R7  CCD route parsing + change detection (selective kick substrate)
"""
import datetime


# ── B2: admin login doesn't 500 / behaves the same for unknown vs wrong-pass ──

def test_admin_login_unknown_user_is_401(app_client):
    r = app_client.post("/api/admin/login", data={"username": "no_such_admin", "password": "whatever12345"})
    assert r.status_code == 401


def test_admin_login_wrong_password_is_401(app_client):
    r = app_client.post("/api/admin/login", data={"username": "admin", "password": "definitely-wrong"})
    assert r.status_code == 401


# ── C1: one-time passcode is always returned on create ────────────────────────

def test_create_user_returns_one_time_passcode_without_smtp(app_client, admin_headers):
    r = app_client.post("/api/users", headers=admin_headers, json={"email": "c1-otp@test.com"})
    assert r.status_code == 201, r.text
    otp = r.json().get("one_time_passcode")
    assert otp and len(otp) >= 8  # passcode handed back exactly once on create
    assert r.json().get("credentials_emailed") is False  # SMTP off in tests

    # Reading the user back never re-exposes it.
    uid = r.json()["id"]
    g = app_client.get(f"/api/users/{uid}", headers=admin_headers)
    assert g.status_code == 200
    assert g.json().get("one_time_passcode") is None


# ── Admin passcode regenerate & show (copyable, one-time) ─────────────────────

def test_regenerate_passcode_returns_working_code_once(app_client, admin_headers):
    u = app_client.post("/api/users", headers=admin_headers,
                        json={"email": "regen-pass@test.com"}).json()

    r = app_client.post(f"/api/users/{u['id']}/regenerate-passcode", headers=admin_headers)
    assert r.status_code == 200, r.text
    passcode = r.json().get("passcode")
    assert passcode and len(passcode) >= 8
    assert r.json()["email"] == "regen-pass@test.com"

    # The returned code actually logs into the portal…
    login = app_client.post("/api/portal/login",
                            json={"email": "regen-pass@test.com", "passcode": passcode})
    assert login.status_code == 200, login.text

    # …and regenerating again invalidates it (old code rejected, new one works).
    r2 = app_client.post(f"/api/users/{u['id']}/regenerate-passcode", headers=admin_headers)
    assert r2.status_code == 200
    old = app_client.post("/api/portal/login",
                          json={"email": "regen-pass@test.com", "passcode": passcode})
    assert old.status_code == 401


# ── C6: block client-config download until server crypto is configured ────────

def test_ovpn_download_blocked_until_server_crypto_configured(app_client, admin_headers, db):
    from backend.app.models import SystemSetting

    # Ensure a clean precondition: no CA / TLS-auth set yet.
    db.query(SystemSetting).filter(
        SystemSetting.key.in_(["openvpn_ca_cert", "openvpn_tls_auth_key"])
    ).delete(synchronize_session=False)
    db.commit()

    u = app_client.post("/api/users", headers=admin_headers, json={"email": "c6-dl@test.com"}).json()
    dev = app_client.post(f"/api/users/{u['id']}/devices", headers=admin_headers,
                          json={"name": "C6Device"}).json()

    blocked = app_client.get(f"/api/users/{u['id']}/devices/{dev['id']}/config", headers=admin_headers)
    assert blocked.status_code == 409, blocked.text

    pkg_blocked = app_client.get(f"/api/users/{u['id']}/devices/{dev['id']}/package", headers=admin_headers)
    assert pkg_blocked.status_code == 409

    app_client.put("/api/settings", headers=admin_headers, json={
        "openvpn_ca_cert": "-----BEGIN CERTIFICATE-----\nVEVTVA==\n-----END CERTIFICATE-----",
        "openvpn_tls_auth_key": "-----BEGIN OpenVPN Static key V1-----\n0123456789abcdef\n-----END OpenVPN Static key V1-----",
    })

    ok = app_client.get(f"/api/users/{u['id']}/devices/{dev['id']}/config", headers=admin_headers)
    assert ok.status_code == 200, ok.text
    assert "BEGIN CERTIFICATE" in ok.json()["content"]


# ── C7: admin email change needs the current password ─────────────────────────

def test_change_email_requires_current_password(app_client, admin_headers):
    wrong = app_client.put("/api/admin/me/email", headers=admin_headers,
                           json={"email": "c7@test.com", "current_password": "not-my-password"})
    assert wrong.status_code == 400

    ok = app_client.put("/api/admin/me/email", headers=admin_headers,
                        json={"email": "c7@test.com", "current_password": "admin12345"})
    assert ok.status_code == 200, ok.text


# ── R3: expired trust/reset tokens are swept ──────────────────────────────────

def test_cleanup_expired_tokens(db):
    from backend.app.services import stats_poller
    from backend.app.models import AdminUser, TrustedDevice, AdminResetToken

    admin = db.query(AdminUser).first()
    past = datetime.datetime.utcnow() - datetime.timedelta(days=1)
    future = datetime.datetime.utcnow() + datetime.timedelta(days=1)

    db.add(TrustedDevice(admin_id=admin.id, token_hash="r3_expired", expires_at=past))
    db.add(TrustedDevice(admin_id=admin.id, token_hash="r3_valid", expires_at=future))
    db.add(AdminResetToken(admin_id=admin.id, token_hash="r3_used", expires_at=future, used_at=past))
    db.add(AdminResetToken(admin_id=admin.id, token_hash="r3_live", expires_at=future))
    db.commit()

    stats_poller.cleanup_expired_tokens()
    db.expire_all()

    trust = {t.token_hash for t in db.query(TrustedDevice).all()}
    assert "r3_expired" not in trust and "r3_valid" in trust
    resets = {t.token_hash for t in db.query(AdminResetToken).all()}
    assert "r3_used" not in resets and "r3_live" in resets


# ── R4: device rename validates the name ──────────────────────────────────────

def test_device_rename_validates_name(app_client, admin_headers):
    u = app_client.post("/api/users", headers=admin_headers, json={"email": "r4-rename@test.com"}).json()
    dev = app_client.post(f"/api/users/{u['id']}/devices", headers=admin_headers,
                          json={"name": "R4Device"}).json()

    bad = app_client.patch(f"/api/users/{u['id']}/devices/{dev['id']}/rename",
                           headers=admin_headers, json={"name": "bad\nname"})
    assert bad.status_code == 422  # model-level validation

    ok = app_client.patch(f"/api/users/{u['id']}/devices/{dev['id']}/rename",
                          headers=admin_headers, json={"name": "RenamedDevice"})
    assert ok.status_code == 200, ok.text
    assert ok.json()["name"] == "RenamedDevice"


# ── R7: CCD route writing ───────────────────────────────────────────────────────

def test_ccd_route_write_roundtrip(tmp_path, monkeypatch):
    from backend.app.services import openvpn_manager as om
    from backend.app.config import settings

    monkeypatch.setattr(settings, "ENV_MODE", "PRODUCTION")
    monkeypatch.setattr(settings, "OPENVPN_CCD_DIR", str(tmp_path))

    routes = ["10.0.0.0 255.0.0.0", "192.168.1.0 255.255.255.0"]
    assert om.write_ccd_file("r7_dev", "10.9.0.5", routes) is True
    content = (tmp_path / "r7_dev").read_text()
    assert content.splitlines()[0].startswith("ifconfig-push 10.9.0.5 ")
    for route in routes:
        assert f'push "route {route}"' in content

    # No routes → CCD contains only the ifconfig-push line.
    assert om.write_ccd_file("r7_bare", "10.9.0.6", []) is True
    bare_lines = (tmp_path / "r7_bare").read_text().splitlines()
    assert len(bare_lines) == 1 and bare_lines[0].startswith("ifconfig-push 10.9.0.6 ")


# ── Admin user notes (free-text description) ──────────────────────────────────

def test_user_notes_crud(app_client, admin_headers):
    r = app_client.post("/api/users", headers=admin_headers,
                        json={"email": "notes@test.com", "notes": "  Muhasebe departmanı  "})
    assert r.status_code == 201, r.text
    assert r.json()["notes"] == "Muhasebe departmanı"  # trimmed
    uid = r.json()["id"]

    up = app_client.put(f"/api/users/{uid}", headers=admin_headers, json={"notes": "Yeni not"})
    assert up.status_code == 200 and up.json()["notes"] == "Yeni not"

    # Omitting the field preserves the note; sending "" clears it.
    keep = app_client.put(f"/api/users/{uid}", headers=admin_headers, json={"full_name": "Ad Soyad"})
    assert keep.status_code == 200 and keep.json()["notes"] == "Yeni not"
    clear = app_client.put(f"/api/users/{uid}", headers=admin_headers, json={"notes": ""})
    assert clear.status_code == 200 and clear.json()["notes"] is None

    too_long = app_client.post("/api/users", headers=admin_headers,
                               json={"email": "notes2@test.com", "notes": "x" * 501})
    assert too_long.status_code == 422


