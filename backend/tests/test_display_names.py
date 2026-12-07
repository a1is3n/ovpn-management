"""Read-time display-name resolution.

SystemLog / VpnDailyUsage denormalize only the user's email, so the person's
name is joined in when the row is read (log_service.resolve_user_names). These
guard that the name reaches the UI, that missing/deleted users degrade to the
raw actor, and that the Logs search matches the name the admin can actually see.
"""
import datetime


def _connect_log(actor, device_name):
    from backend.app.services.log_service import log_event
    log_event("VPN_CONNECT", "INFO", actor=actor, device_name=device_name,
              details="OpenVPN bağlantısı kuruldu")


def _recent_row(app_client, admin_headers, device_name):
    r = app_client.get("/api/connections/recent?limit=50", headers=admin_headers)
    assert r.status_code == 200, r.text
    matches = [e for e in r.json() if e["device_name"] == device_name]
    assert matches, f"no recent entry for {device_name}"
    return matches[0]


def test_recent_connections_resolve_full_name(app_client, admin_headers):
    app_client.post("/api/users", headers=admin_headers,
                    json={"email": "dn-named@test.com", "full_name": "Deniz Arslan"})
    _connect_log("dn-named@test.com", "dn_named_laptop")

    row = _recent_row(app_client, admin_headers, "dn_named_laptop")
    assert row["user_full_name"] == "Deniz Arslan"
    assert row["actor"] == "dn-named@test.com"


def test_recent_connections_null_name_for_unnamed_and_deleted_users(app_client, admin_headers):
    # User exists but has no full_name.
    app_client.post("/api/users", headers=admin_headers, json={"email": "dn-anon@test.com"})
    _connect_log("dn-anon@test.com", "dn_anon_laptop")
    # Actor whose user was deleted (or never existed) — the row must still render.
    _connect_log("dn-ghost@test.com", "dn_ghost_laptop")

    assert _recent_row(app_client, admin_headers, "dn_anon_laptop")["user_full_name"] is None
    assert _recent_row(app_client, admin_headers, "dn_ghost_laptop")["user_full_name"] is None


def test_logs_expose_full_name_but_not_for_admin_actors(app_client, admin_headers):
    from backend.app.services.log_service import log_event

    app_client.post("/api/users", headers=admin_headers,
                    json={"email": "dn-logs@test.com", "full_name": "Mehmet Yildiz"})
    _connect_log("dn-logs@test.com", "dn_logs_laptop")
    log_event("SETTINGS_UPDATE", "INFO", actor="admin", device_name="dn_logs_adminevent")

    r = app_client.get("/api/logs?search=dn_logs_laptop", headers=admin_headers)
    assert r.status_code == 200, r.text
    assert r.json()["logs"][0]["user_full_name"] == "Mehmet Yildiz"

    # Admin actors are usernames, not VPN emails — they never resolve to a name.
    r = app_client.get("/api/logs?search=dn_logs_adminevent", headers=admin_headers)
    assert r.status_code == 200
    assert r.json()["logs"][0]["user_full_name"] is None


def test_logs_search_matches_full_name(app_client, admin_headers):
    app_client.post("/api/users", headers=admin_headers,
                    json={"email": "dn-search@test.com", "full_name": "Zeynep Kaya"})
    _connect_log("dn-search@test.com", "dn_search_laptop")

    # The log row stores only the email — searching the displayed name must still hit.
    r = app_client.get("/api/logs?search=zeynep", headers=admin_headers)
    assert r.status_code == 200, r.text
    names = {log["device_name"] for log in r.json()["logs"]}
    assert "dn_search_laptop" in names


def test_email_change_carries_history_over(app_client, admin_headers, db):
    """Renaming a user's email must not orphan their logs/daily usage.

    SystemLog.actor and VpnDailyUsage.user_email are denormalized at write time;
    update_user migrates them so /users/{id}/stats and name resolution keep
    finding the history under the new address.
    """
    import datetime
    from backend.app.models import VpnDailyUsage

    u = app_client.post("/api/users", headers=admin_headers,
                        json={"email": "rename-old@test.com", "full_name": "Eski Adres"}).json()
    _connect_log("rename-old@test.com", "rename_laptop")
    db.add(VpnDailyUsage(
        usage_date=datetime.date(2037, 5, 1), user_id=u["id"],
        user_email="rename-old@test.com", device_id=990,
        device_name_snapshot="rename_laptop", device_username="rename_laptop",
        connection_count=3, rx_bytes=100, tx_bytes=200,
    ))
    db.commit()

    r = app_client.put(f"/api/users/{u['id']}", headers=admin_headers,
                       json={"email": "rename-new@test.com"})
    assert r.status_code == 200, r.text

    # Connection history still reachable under the new email.
    stats = app_client.get(f"/api/users/{u['id']}/stats", headers=admin_headers).json()
    assert any(log["device_name"] == "rename_laptop" for log in stats["connection_logs"])

    # Daily usage row follows too.
    db.expire_all()
    usage = db.query(VpnDailyUsage).filter(VpnDailyUsage.user_id == u["id"]).first()
    assert usage.user_email == "rename-new@test.com"

    # Recent feed resolves the name via the new address.
    row = _recent_row(app_client, admin_headers, "rename_laptop")
    assert row["actor"] == "rename-new@test.com"
    assert row["user_full_name"] == "Eski Adres"


def test_connection_summary_resolves_full_name(app_client, admin_headers, db):
    from backend.app.models import VpnDailyUsage

    app_client.post("/api/users", headers=admin_headers,
                    json={"email": "dn-usage@test.com", "full_name": "Ayse Demir"})

    day = datetime.date(2037, 3, 4)
    db.add(VpnDailyUsage(
        usage_date=day, user_id=901, user_email="dn-usage@test.com",
        device_id=911, device_name_snapshot="dn_usage_laptop",
        device_username="dn_usage_laptop", connection_count=1,
        rx_bytes=10, tx_bytes=20,
    ))
    db.add(VpnDailyUsage(
        usage_date=day, user_id=902, user_email="dn-usage-ghost@test.com",
        device_id=912, device_name_snapshot="dn_usage_ghost",
        device_username="dn_usage_ghost", connection_count=1,
        rx_bytes=10, tx_bytes=20,
    ))
    db.commit()

    r = app_client.get(f"/api/logs/connection-summary?day={day.isoformat()}", headers=admin_headers)
    assert r.status_code == 200, r.text
    by_device = {row["device_name"]: row for row in r.json()["rows"]}
    assert by_device["dn_usage_laptop"]["user_full_name"] == "Ayse Demir"
    assert by_device["dn_usage_ghost"]["user_full_name"] is None
