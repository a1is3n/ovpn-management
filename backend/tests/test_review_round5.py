"""Round-5 audit fixes.

1. Portal "resend passcode" no longer rotates on an unauthenticated request —
   it emails a single-use confirm link; only confirming rotates.
2. ACL restore never edits an unrelated rule that reused a deleted rule's id.
3. A truncated `status 3` reply is not treated as the full client list.
4. Log date filters use the local (REPORT_TIMEZONE) calendar day.
5. Smaller ones: clearing full_name, strict CA/tls-auth PEM, admin token bound
   to the account id, IP quarantine after a failed kill.
"""
import datetime
import json

import pytest
from jose import jwt

from backend.app.config import settings
from backend.app.models import AclRule, SystemLog, VpnUser


# ── 1. passcode reset via confirm link ───────────────────────────────────────

def test_resend_passcode_emails_link_and_only_confirm_rotates(app_client, admin_headers, db, monkeypatch):
    from backend.app.services import mail_service
    sent = {}
    monkeypatch.setattr(mail_service, "public_base_url", lambda db: "https://vpn.example")
    monkeypatch.setattr(mail_service, "send_portal_reset_link_email",
                        lambda db, email, url: sent.update(email=email, url=url) or True)

    created = app_client.post("/api/users", headers=admin_headers, json={"email": "reset5@test.com"})
    assert created.status_code == 201, created.text
    old_code = created.json()["one_time_passcode"]

    r = app_client.post("/api/portal/resend-passcode", json={"email": "reset5@test.com"})
    assert r.status_code == 200
    assert sent["email"] == "reset5@test.com"
    assert sent["url"].startswith("https://vpn.example/portal/reset-passcode?token=")

    # The request alone changes nothing — the old code (= VPN password) still works.
    assert app_client.post("/api/portal/login",
                           json={"email": "reset5@test.com", "passcode": old_code}).status_code == 200

    token = sent["url"].split("token=", 1)[1]
    # The reset token is not a portal session token.
    assert app_client.get("/api/portal/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401

    c = app_client.post("/api/portal/confirm-passcode-reset", json={"token": token})
    assert c.status_code == 200, c.text
    new_code = c.json()["passcode"]
    assert app_client.post("/api/portal/login",
                           json={"email": "reset5@test.com", "passcode": new_code}).status_code == 200
    assert app_client.post("/api/portal/login",
                           json={"email": "reset5@test.com", "passcode": old_code}).status_code == 401

    # Single use: rotating bumped token_version, so the same link is dead.
    again = app_client.post("/api/portal/confirm-passcode-reset", json={"token": token})
    assert again.status_code == 400


def test_confirm_rejects_non_reset_tokens(app_client):
    portal_like = jwt.encode({"sub": "reset5@test.com", "scope": "portal", "tv": 0},
                             settings.JWT_SECRET, algorithm=settings.JWT_ALGORITHM)
    assert app_client.post("/api/portal/confirm-passcode-reset",
                           json={"token": portal_like}).status_code == 400
    assert app_client.post("/api/portal/confirm-passcode-reset",
                           json={"token": "garbage"}).status_code == 400


# ── 2. ACL restore vs id reuse ───────────────────────────────────────────────

def _last_log(db, event_type):
    db.expire_all()
    return (db.query(SystemLog).filter(SystemLog.event_type == event_type)
            .order_by(SystemLog.id.desc()).first())


def test_delete_restore_inserts_new_row_instead_of_overwriting(app_client, admin_headers, db):
    g = app_client.post("/api/groups", headers=admin_headers, json={"name": "R5Reuse"}).json()
    base = {"group_id": g["id"], "action": "ALLOW"}
    a = app_client.post("/api/groups/rules", headers=admin_headers,
                        json={**base, "target_network": "10.130.1.0/24"}).json()
    app_client.delete(f"/api/groups/rules/{a['id']}", headers=admin_headers)
    del_log = _last_log(db, "ACL_RULE_DELETE")

    b = app_client.post("/api/groups/rules", headers=admin_headers,
                        json={**base, "target_network": "10.130.2.0/24"}).json()
    # The deleted rule's id now belongs to rule B.
    details = json.loads(del_log.details)
    details["before"]["id"] = b["id"]
    del_log.details = json.dumps(details)
    db.commit()

    r = app_client.post("/api/groups/rules/restore", headers=admin_headers, json={"log_id": del_log.id})
    assert r.status_code == 200, r.text
    assert r.json()["rule"]["id"] != b["id"]
    db.expire_all()
    assert db.query(AclRule).get(b["id"]).target_network == "10.130.2.0/24"  # B untouched
    assert db.query(AclRule).filter(AclRule.target_network == "10.130.1.0/24").count() == 1

    dup = app_client.post("/api/groups/rules/restore", headers=admin_headers, json={"log_id": del_log.id})
    assert dup.status_code == 409


def test_update_restore_refuses_row_with_different_identity(app_client, admin_headers, db):
    g = app_client.post("/api/groups", headers=admin_headers, json={"name": "R5Ident"}).json()
    rule = app_client.post("/api/groups/rules", headers=admin_headers, json={
        "group_id": g["id"], "target_network": "10.131.0.0/24", "action": "ALLOW"}).json()
    app_client.patch(f"/api/groups/rules/{rule['id']}", headers=admin_headers, json={"priority": 7})
    log = _last_log(db, "ACL_RULE_UPDATE")
    assert json.loads(log.details)["before"]["created_at"]

    details = json.loads(log.details)
    details["before"]["created_at"] = "1999-01-01 00:00:00"  # a different rule's birth
    log.details = json.dumps(details)
    db.commit()
    r = app_client.post("/api/groups/rules/restore", headers=admin_headers, json={"log_id": log.id})
    assert r.status_code == 409, r.text


# ── 3. truncated status reply ────────────────────────────────────────────────

def test_truncated_status_is_management_unavailable(db, monkeypatch):
    from backend.app.services import openvpn_manager
    monkeypatch.setattr(openvpn_manager.settings, "ENV_MODE", "PRODUCTION")
    monkeypatch.setattr(openvpn_manager, "_management_command",
                        lambda cmd, timeout=5.0: "TITLE\tOpenVPN\nCLIENT_LIST\tdev_a\t1.2.3.4:5\t10.9.0.9\t\t10\t20\n")
    with pytest.raises(openvpn_manager.ManagementUnavailableError):
        openvpn_manager.get_active_connections(db)


# ── 4. local-day log filter ──────────────────────────────────────────────────

def test_log_date_filter_uses_local_calendar_day(app_client, admin_headers, db, monkeypatch):
    monkeypatch.setattr(settings, "REPORT_TIMEZONE", "Europe/Istanbul")
    marker = "r5-local-day-marker"
    # 2026-07-26 22:30 UTC = 2026-07-27 01:30 in Istanbul.
    db.add(SystemLog(timestamp=datetime.datetime(2026, 7, 26, 22, 30), event_type="ADMIN_ACTION",
                     severity="INFO", actor="admin", details=marker))
    db.commit()

    def hits(day):
        r = app_client.get(f"/api/logs?search={marker}&from_date={day}&to_date={day}", headers=admin_headers)
        assert r.status_code == 200, r.text
        return r.json()["total"]

    assert hits("2026-07-27") == 1
    assert hits("2026-07-26") == 0


# ── 5. smaller fixes ─────────────────────────────────────────────────────────

def test_full_name_can_be_cleared(app_client, admin_headers):
    u = app_client.post("/api/users", headers=admin_headers,
                        json={"email": "r5name@test.com", "full_name": "Ad Soyad"}).json()
    r = app_client.put(f"/api/users/{u['id']}", headers=admin_headers, json={"full_name": ""})
    assert r.status_code == 200, r.text
    assert r.json()["full_name"] is None
    # Unsent → kept.
    app_client.put(f"/api/users/{u['id']}", headers=admin_headers, json={"full_name": "Yeni Ad"})
    r = app_client.put(f"/api/users/{u['id']}", headers=admin_headers, json={"notes": "x"})
    assert r.json()["full_name"] == "Yeni Ad"


_CA = "-----BEGIN CERTIFICATE-----\nQUJDRA==\n-----END CERTIFICATE-----"


@pytest.mark.parametrize("value", [
    _CA + "\n</ca>\nscript-security 2\nup /tmp/x",
    "script-security 2",
    _CA.replace("QUJDRA==", "not base64 !"),
])
def test_ca_cert_setting_rejects_anything_but_pem(app_client, admin_headers, value):
    r = app_client.put("/api/settings", headers=admin_headers, json={"openvpn_ca_cert": value})
    assert r.status_code == 400, r.text


def test_pem_normalizers_accept_real_shapes():
    from backend.app.services.client_config import normalize_ca_cert, normalize_tls_auth_key
    assert normalize_ca_cert(_CA.replace("\n", "\r\n") + "\n") == _CA
    assert normalize_ca_cert(_CA + "\n" + _CA) == _CA + "\n" + _CA  # chain
    ta = ("#\n# 2048 bit OpenVPN static key\n#\n-----BEGIN OpenVPN Static key V1-----\n"
          + "0123456789abcdef" * 2 + "\n-----END OpenVPN Static key V1-----\n")
    assert normalize_tls_auth_key(ta).startswith("-----BEGIN OpenVPN Static key V1-----")
    assert normalize_tls_auth_key("") == ""


def test_admin_token_is_bound_to_account_id(app_client, admin_headers, db):
    from backend.app.models import AdminUser
    admin = db.query(AdminUser).filter(AdminUser.username == "admin").first()
    forged_aid = jwt.encode({"sub": "admin", "aid": admin.id + 999, "tv": admin.token_version,
                             "exp": datetime.datetime.utcnow() + datetime.timedelta(minutes=5)},
                            settings.JWT_SECRET, algorithm=settings.JWT_ALGORITHM)
    assert app_client.get("/api/admin/me", headers={"Authorization": f"Bearer {forged_aid}"}).status_code == 401
    token = admin_headers["Authorization"].split(" ", 1)[1]
    assert jwt.get_unverified_claims(token)["aid"] == admin.id


def test_quarantined_ip_is_skipped_while_others_are_free(db):
    from backend.app.services import ip_pool
    first = ip_pool.allocate_next_ip(db)
    ip_pool.quarantine_ip(first)
    try:
        assert ip_pool.allocate_next_ip(db) != first
    finally:
        ip_pool._quarantine.pop(first, None)
    assert ip_pool.allocate_next_ip(db) == first


def test_confirmed_reset_also_mails_the_new_passcode(app_client, admin_headers, db, monkeypatch):
    """The account-creation flow mails the code, so a self-service reset should
    too — users went looking for it in their inbox."""
    from backend.app.services import mail_service
    mailed = {}
    monkeypatch.setattr(mail_service, "public_base_url", lambda db: "https://vpn.example")
    monkeypatch.setattr(mail_service, "send_portal_reset_link_email",
                        lambda db, email, url: mailed.update(link=url) or True)
    monkeypatch.setattr(mail_service, "send_portal_credentials_email",
                        lambda db, peer, email, passcode: mailed.update(code_mail=(email, passcode)) or True)

    created = app_client.post("/api/users", headers=admin_headers, json={"email": "mailed-reset@test.com"})
    assert created.status_code == 201, created.text
    app_client.post("/api/portal/resend-passcode", json={"email": "mailed-reset@test.com"})
    token = mailed["link"].split("token=", 1)[1]

    r = app_client.post("/api/portal/confirm-passcode-reset", json={"token": token})
    assert r.status_code == 200, r.text
    assert r.json()["emailed"] is True
    assert mailed["code_mail"] == ("mailed-reset@test.com", r.json()["passcode"])


def test_reset_still_succeeds_when_the_mail_fails(app_client, admin_headers, monkeypatch):
    from backend.app.services import mail_service
    link = {}
    monkeypatch.setattr(mail_service, "public_base_url", lambda db: "https://vpn.example")
    monkeypatch.setattr(mail_service, "send_portal_reset_link_email",
                        lambda db, email, url: link.update(url=url) or True)

    def _boom(*a, **k):
        raise RuntimeError("smtp down")
    monkeypatch.setattr(mail_service, "send_portal_credentials_email", _boom)

    app_client.post("/api/users", headers=admin_headers, json={"email": "mailfail-reset@test.com"})
    app_client.post("/api/portal/resend-passcode", json={"email": "mailfail-reset@test.com"})
    r = app_client.post("/api/portal/confirm-passcode-reset",
                        json={"token": link["url"].split("token=", 1)[1]})
    assert r.status_code == 200, r.text          # rotation stands
    assert r.json()["emailed"] is False          # page says so, user saves it there
    assert app_client.post("/api/portal/login", json={"email": "mailfail-reset@test.com",
                                                      "passcode": r.json()["passcode"]}).status_code == 200
