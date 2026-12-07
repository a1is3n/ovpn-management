"""Round-4 audit fixes.

1. Search terms are LIKE-escaped — '_' and '%' are literals, not wildcards.
2. XLSX export still renders (it moved to openpyxl's write_only streaming mode).
3. 2FA can't be silently rebound to a new authenticator while it is enabled.
4. Group descriptions and ACL priorities are bounded like every other input.
"""
import io


def test_log_search_treats_underscore_as_literal(app_client, admin_headers, db):
    import datetime
    from backend.app.models import SystemLog

    for details in ("wildcard_probe_alpha", "wildcardXprobe_alpha"):
        db.add(SystemLog(timestamp=datetime.datetime.utcnow(), event_type="ADMIN_ACTION",
                         severity="INFO", actor="admin", details=details))
    db.commit()

    r = app_client.get("/api/logs?search=wildcard_probe", headers=admin_headers)
    assert r.status_code == 200, r.text
    hits = {log["details"] for log in r.json()["logs"]}
    assert "wildcard_probe_alpha" in hits
    assert "wildcardXprobe_alpha" not in hits  # '_' must not match 'X'

    # A bare '%' is a literal too — it must not return the whole table.
    everything = app_client.get("/api/logs?search=%25", headers=admin_headers)
    assert everything.status_code == 200
    assert everything.json()["total"] == 0


def test_user_search_treats_underscore_as_literal(app_client, admin_headers):
    for email in ("wild_probe@test.com", "wildXprobe@test.com"):
        assert app_client.post("/api/users", headers=admin_headers,
                               json={"email": email}).status_code == 201

    r = app_client.get("/api/users?search=wild_probe", headers=admin_headers)
    assert r.status_code == 200, r.text
    emails = {u["email"] for u in r.json()["items"]}
    assert emails == {"wild_probe@test.com"}


def test_xlsx_export_streams_a_valid_workbook(app_client, admin_headers, db):
    import datetime
    import openpyxl
    from backend.app.models import SystemLog

    marker = "xlsx-export-marker"
    db.add(SystemLog(timestamp=datetime.datetime.utcnow(), event_type="ADMIN_ACTION",
                     severity="WARNING", actor="=cmd", device_name="XlsxDev",
                     ip_address="127.0.0.1", details=f"{marker}: değişiklik"))
    db.commit()

    ticket = app_client.get("/api/logs/export-ticket", headers=admin_headers).json()["ticket"]
    r = app_client.get(f"/api/logs/export.xlsx?token={ticket}&search={marker}")
    assert r.status_code == 200, r.text

    wb = openpyxl.load_workbook(io.BytesIO(r.content))
    ws = wb.active
    rows = list(ws.values)
    assert rows[0][0] == "Zaman (UTC)"
    assert len(rows) == 2
    assert rows[1][3] == "'=cmd"          # formula guard survived
    assert marker in rows[1][6]


def test_totp_cannot_be_rebound_while_enabled(app_client, admin_headers):
    setup = app_client.get("/api/admin/totp/setup", headers=admin_headers)
    assert setup.status_code == 200, setup.text

    import pyotp
    secret = setup.json()["secret"]
    r = app_client.post("/api/admin/totp/enable", headers=admin_headers,
                        json={"secret": secret, "totp_code": pyotp.TOTP(secret).now()})
    # admin_headers already completed 2FA enrolment, so this is a rebind attempt.
    assert r.status_code == 400, r.text
    assert "devre dışı" in r.json()["detail"]


def test_group_description_and_rule_priority_are_bounded(app_client, admin_headers):
    too_long = app_client.post("/api/groups", headers=admin_headers,
                               json={"name": "BoundsGroup", "description": "x" * 256})
    assert too_long.status_code == 422, too_long.text

    ctrl = app_client.post("/api/groups", headers=admin_headers,
                           json={"name": "BoundsGroup2", "description": "bad\x07desc"})
    assert ctrl.status_code == 422, ctrl.text

    bad_priority = app_client.post("/api/groups/rules", headers=admin_headers,
                                   json={"target_network": "10.88.0.0/24", "action": "ALLOW",
                                         "priority": 10**9})
    assert bad_priority.status_code == 422, bad_priority.text

    ok = app_client.post("/api/groups", headers=admin_headers,
                         json={"name": "BoundsGroup3", "description": "  normal açıklama  "})
    assert ok.status_code == 201, ok.text
    assert ok.json()["description"] == "normal açıklama"  # trimmed
