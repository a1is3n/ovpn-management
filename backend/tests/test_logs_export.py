import datetime


def test_connection_summary_returns_daily_usage_rows(app_client, admin_headers, db):
    from backend.app.models import VpnDailyUsage

    db.add(VpnDailyUsage(
        usage_date=datetime.date(2036, 6, 10),
        user_id=10,
        user_email="alice@example.com",
        device_id=101,
        device_name_snapshot="alice-laptop",
        device_username="alice_laptop",
        connection_count=2,
        rx_bytes=1024,
        tx_bytes=2048,
        last_seen_at=datetime.datetime(2036, 6, 10, 12, 30),
    ))
    db.add(VpnDailyUsage(
        usage_date=datetime.date(2036, 6, 10),
        user_id=11,
        user_email="bob@example.com",
        device_id=102,
        device_name_snapshot="bob-phone",
        device_username="bob_phone",
        connection_count=1,
        rx_bytes=512,
        tx_bytes=256,
        last_seen_at=datetime.datetime(2036, 6, 10, 13, 0),
    ))
    db.add(VpnDailyUsage(
        usage_date=datetime.date(2036, 6, 9),
        user_id=12,
        user_email="older@example.com",
        device_id=103,
        device_name_snapshot="older-device",
        device_username="older_device",
        connection_count=9,
        rx_bytes=999,
        tx_bytes=999,
    ))
    db.commit()

    r = app_client.get("/api/logs/connection-summary?day=2036-06-10", headers=admin_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["date"] == "2036-06-10"
    assert body["total_users"] == 2
    assert body["total_devices"] == 2
    assert body["total_connections"] == 3
    assert body["total_bytes"] == 3840
    assert [row["user_email"] for row in body["rows"]] == ["alice@example.com", "bob@example.com"]
    assert body["rows"][0]["device_name"] == "alice-laptop"


def test_csv_export_handles_unicode_and_formula_cells(app_client, admin_headers, db):
    from backend.app.models import SystemLog

    marker = "unicode-export-marker"
    db.add(SystemLog(
        timestamp=datetime.datetime.utcnow(),
        event_type="ADMIN_ACTION",
        severity="WARNING",
        actor="=cmd",
        device_name="LogDev",
        ip_address="127.0.0.1",
        details=f"{marker}: Rol değiştirildi: admin → master",
    ))
    db.commit()

    ticket = app_client.get("/api/logs/export-ticket", headers=admin_headers).json()["ticket"]
    r = app_client.get(f"/api/logs/export.csv?token={ticket}&search={marker}")

    assert r.status_code == 200, r.text
    assert r.content.startswith(b"\xef\xbb\xbf")
    text = r.content.decode("utf-8-sig")
    assert "Önem" in text
    assert "admin → master" in text
    assert "'=cmd" in text
