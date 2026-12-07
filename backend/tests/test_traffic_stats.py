"""F1: get_user_stats totals come from the durable lifetime_* columns only,
NOT lifetime + latest snapshot (which double-counted / lost data after the 24h
snapshot prune)."""
import pytest


def test_user_stats_total_is_lifetime_only(app_client, admin_headers, db):
    from backend.app.models import VpnDevice, TrafficSnapshot

    u = app_client.post("/api/users", headers=admin_headers,
                       json={"email": "traffic@test.com"}).json()
    app_client.post(f"/api/users/{u['id']}/devices", headers=admin_headers, json={"name": "TrafDev"})

    dev = db.query(VpnDevice).filter(VpnDevice.name == "TrafDev").first()
    dev.is_active = False  # keep the SIMULATION poller from touching counters mid-test
    dev.lifetime_rx_bytes = 1000
    dev.lifetime_tx_bytes = 500
    # A stale snapshot with larger numbers — must NOT be added to the total.
    db.add(TrafficSnapshot(device_username=dev.device_username, rx_bytes=9999, tx_bytes=8888, is_active=True))
    db.commit()

    r = app_client.get(f"/api/users/{u['id']}/stats", headers=admin_headers)
    assert r.status_code == 200, r.text
    dt = next(d for d in r.json()["devices_traffic"] if d["device_name"] == "TrafDev")
    assert dt["total_rx"] == 1000   # lifetime only (not 1000 + 9999)
    assert dt["total_tx"] == 500


def test_user_stats_includes_daily_usage_rollups(app_client, admin_headers, db):
    import datetime
    from backend.app.models import VpnDevice, VpnDailyUsage
    from backend.app.services import stats_poller

    u = app_client.post("/api/users", headers=admin_headers,
                        json={"email": "daily-usage@test.com"}).json()
    app_client.post(f"/api/users/{u['id']}/devices", headers=admin_headers, json={"name": "DailyDevice"})
    dev = db.query(VpnDevice).filter(VpnDevice.name == "DailyDevice").first()
    dev.is_active = False  # keep the SIMULATION poller from racing the explicit samples below
    dev.lifetime_rx_bytes = 0
    dev.lifetime_tx_bytes = 0
    dev.last_rx_counter = 0
    dev.last_tx_counter = 0
    db.commit()

    stats_poller._peer_states.clear()
    stats_poller._peer_sessions.clear()

    stats_poller._process_connections([{
        "device_username": dev.device_username,
        "real_address": "198.51.100.7:11791",
        "rx_bytes": 100,
        "tx_bytes": 40,
        "connected_since_t": "1780908362",
        "client_id": "6",
        "peer_id": "0",
    }], db, startup_scan=False, current_time=datetime.datetime(2026, 2, 11, 9, 0), record_snapshot=False)
    stats_poller._process_connections([{
        "device_username": dev.device_username,
        "real_address": "198.51.100.7:11791",
        "rx_bytes": 150,
        "tx_bytes": 70,
        "connected_since_t": "1780908362",
        "client_id": "6",
        "peer_id": "0",
    }], db, startup_scan=False, current_time=datetime.datetime(2026, 2, 11, 9, 5), record_snapshot=False)
    stats_poller._process_connections([{
        "device_username": dev.device_username,
        "real_address": "198.51.100.7:12499",
        "rx_bytes": 20,
        "tx_bytes": 10,
        "connected_since_t": "1780909000",
        "client_id": "7",
        "peer_id": "0",
    }], db, startup_scan=False, current_time=datetime.datetime(2026, 2, 11, 10, 0), record_snapshot=False)
    stats_poller._process_connections([{
        "device_username": dev.device_username,
        "real_address": "198.51.100.7:12499",
        "rx_bytes": 40,
        "tx_bytes": 15,
        "connected_since_t": "1780909000",
        "client_id": "7",
        "peer_id": "0",
    }], db, startup_scan=False, current_time=datetime.datetime(2026, 2, 12, 1, 0), record_snapshot=False)
    db.commit()

    day_11 = db.query(VpnDailyUsage).filter(VpnDailyUsage.usage_date == datetime.date(2026, 2, 11)).first()
    assert day_11.connection_count == 2
    assert day_11.rx_bytes == 170
    assert day_11.tx_bytes == 80

    r = app_client.get(f"/api/users/{u['id']}/stats", headers=admin_headers)
    assert r.status_code == 200, r.text
    rows = r.json()["daily_usage"]
    assert rows[0]["date"] == "2026-02-12"
    assert rows[0]["connection_count"] == 1
    assert rows[0]["device_name"] == "DailyDevice"
    assert rows[0]["total_bytes"] == 25
    assert rows[1]["date"] == "2026-02-11"
    assert rows[1]["connection_count"] == 2
    assert rows[1]["total_bytes"] == 250

    stats_poller._peer_states.clear()
    stats_poller._peer_sessions.clear()


def test_daily_usage_cleanup_keeps_two_year_window(db):
    import datetime
    from backend.app.models import VpnDailyUsage
    from backend.app.services import stats_poller

    today = datetime.datetime.utcnow().date()
    stale_day = today - datetime.timedelta(days=stats_poller.DAILY_USAGE_RETENTION_DAYS + 1)
    kept_day = today - datetime.timedelta(days=stats_poller.DAILY_USAGE_RETENTION_DAYS)

    db.add(VpnDailyUsage(
        usage_date=stale_day,
        user_id=9001,
        user_email="old-daily@test.com",
        device_id=9001,
        device_name_snapshot="OldDaily",
        device_username="old_daily",
        connection_count=1,
        rx_bytes=1,
        tx_bytes=1,
    ))
    db.add(VpnDailyUsage(
        usage_date=kept_day,
        user_id=9002,
        user_email="kept-daily@test.com",
        device_id=9002,
        device_name_snapshot="KeptDaily",
        device_username="kept_daily",
        connection_count=1,
        rx_bytes=1,
        tx_bytes=1,
    ))
    db.commit()

    stats_poller.cleanup_old_daily_usage()

    assert db.query(VpnDailyUsage).filter(VpnDailyUsage.user_email == "old-daily@test.com").first() is None
    assert db.query(VpnDailyUsage).filter(VpnDailyUsage.user_email == "kept-daily@test.com").first() is not None


def test_first_seen_after_initial_poll_logs_normal_connect(monkeypatch, app_client, admin_headers, db):
    import datetime
    from backend.app.models import VpnDevice
    from backend.app.services import stats_poller

    u = app_client.post("/api/users", headers=admin_headers,
                        json={"email": "poll-log@test.com"}).json()
    app_client.post(f"/api/users/{u['id']}/devices", headers=admin_headers, json={"name": "BootSeen"})
    app_client.post(f"/api/users/{u['id']}/devices", headers=admin_headers, json={"name": "NewSeen"})
    boot_dev = db.query(VpnDevice).filter(VpnDevice.name == "BootSeen").first()
    new_dev = db.query(VpnDevice).filter(VpnDevice.name == "NewSeen").first()
    boot_dev.last_seen_at = datetime.datetime.utcnow()
    db.commit()

    events = []

    def capture(event_type, severity="INFO", actor=None, device_name=None, ip_address=None, details=None):
        events.append({
            "event_type": event_type,
            "device_name": device_name,
            "details": details,
        })

    monkeypatch.setattr(stats_poller, "log_event", capture)
    stats_poller._peer_states.clear()

    stats_poller._process_connections([{
        "device_username": boot_dev.device_username,
        "real_address": "198.51.100.7:12415",
        "rx_bytes": 10,
        "tx_bytes": 5,
    }], db, startup_scan=True)
    # The startup scan now also writes one SYSTEM_START summary; pick the device's own event.
    boot_event = next(e for e in reversed(events) if e["device_name"] == "BootSeen")
    assert boot_event["details"] == "Sistem başlangıcında bağlı bulundu"

    stats_poller._process_connections([{
        "device_username": boot_dev.device_username,
        "real_address": "198.51.100.7:12415",
        "rx_bytes": 20,
        "tx_bytes": 10,
    }, {
        "device_username": new_dev.device_username,
        "real_address": "198.51.100.7:13000",
        "rx_bytes": 1,
        "tx_bytes": 1,
    }], db, startup_scan=False)

    new_event = next(e for e in reversed(events) if e["device_name"] == "NewSeen")
    assert new_event["details"] == "OpenVPN bağlantısı kuruldu"
    stats_poller._peer_states.clear()
    stats_poller._peer_sessions.clear()


def test_brand_new_device_seen_on_initial_poll_logs_normal_connect(monkeypatch, app_client, admin_headers, db):
    from backend.app.models import VpnDevice
    from backend.app.services import stats_poller

    u = app_client.post("/api/users", headers=admin_headers,
                        json={"email": "new-at-startup@test.com"}).json()
    app_client.post(f"/api/users/{u['id']}/devices", headers=admin_headers, json={"name": "FreshConnect"})
    dev = db.query(VpnDevice).filter(VpnDevice.name == "FreshConnect").first()
    assert dev.last_seen_at is None

    events = []
    monkeypatch.setattr(stats_poller, "log_event", lambda *args, **kwargs: events.append(kwargs))
    stats_poller._peer_states.clear()

    stats_poller._process_connections([{
        "device_username": dev.device_username,
        "real_address": "198.51.100.7:12415",
        "rx_bytes": 10,
        "tx_bytes": 5,
    }], db, startup_scan=True)

    fresh_event = next(e for e in reversed(events) if e.get("device_name") == "FreshConnect")
    assert fresh_event["details"] == "OpenVPN bağlantısı kuruldu"
    stats_poller._peer_states.clear()
    stats_poller._peer_sessions.clear()


def test_fast_reconnect_same_device_logs_replaced_session(monkeypatch, app_client, admin_headers, db):
    from backend.app.models import VpnDevice
    from backend.app.services import stats_poller

    u = app_client.post("/api/users", headers=admin_headers,
                        json={"email": "fast-reconnect@test.com"}).json()
    app_client.post(f"/api/users/{u['id']}/devices", headers=admin_headers, json={"name": "FastReconnect"})
    dev = db.query(VpnDevice).filter(VpnDevice.name == "FastReconnect").first()
    dev.is_active = False  # keep the SIMULATION poller from touching counters mid-test
    dev.lifetime_rx_bytes = 0
    dev.lifetime_tx_bytes = 0
    dev.last_rx_counter = 0
    dev.last_tx_counter = 0
    db.commit()

    events = []

    def capture(event_type, severity="INFO", actor=None, device_name=None, ip_address=None, details=None):
        events.append({
            "event_type": event_type,
            "device_name": device_name,
            "ip_address": ip_address,
            "details": details,
        })

    monkeypatch.setattr(stats_poller, "log_event", capture)
    stats_poller._peer_states.clear()
    stats_poller._peer_sessions.clear()

    stats_poller._process_connections([{
        "device_username": dev.device_username,
        "real_address": "198.51.100.7:11791",
        "rx_bytes": 100,
        "tx_bytes": 50,
        "connected_since_t": "1780908362",
        "client_id": "6",
        "peer_id": "0",
    }], db, startup_scan=False)

    stats_poller._process_connections([{
        "device_username": dev.device_username,
        "real_address": "198.51.100.7:12499",
        "rx_bytes": 20,
        "tx_bytes": 10,
        "connected_since_t": "1780908403",
        "client_id": "7",
        "peer_id": "0",
    }], db, startup_scan=False)

    assert [e["event_type"] for e in events] == ["VPN_CONNECT", "VPN_DISCONNECT", "VPN_CONNECT"]
    assert events[-1]["ip_address"] == "198.51.100.7:12499"
    assert events[-1]["details"] == "OpenVPN bağlantısı kuruldu"
    assert dev.lifetime_rx_bytes == 120
    assert dev.lifetime_tx_bytes == 60
    stats_poller._peer_states.clear()
    stats_poller._peer_sessions.clear()


def test_management_unavailable_is_not_reported_as_empty_list(monkeypatch, db):
    from backend.app.services import device_lifecycle, openvpn_manager

    monkeypatch.setattr(openvpn_manager.settings, "ENV_MODE", "PRODUCTION")

    def unavailable(_cmd):
        openvpn_manager.set_management_degraded("down")
        return None

    monkeypatch.setattr(openvpn_manager, "_management_command", unavailable)

    with pytest.raises(openvpn_manager.ManagementUnavailableError):
        openvpn_manager.get_active_connections(db)

    status = device_lifecycle.host_status()
    assert status["degraded"] is True
    assert status["management"]["degraded"] is True

    def available(_cmd):
        openvpn_manager.clear_management_degraded()
        return "TITLE\tOpenVPN\nEND\n"

    monkeypatch.setattr(openvpn_manager, "_management_command", available)
    assert openvpn_manager.get_active_connections(db) == []
    assert device_lifecycle.host_status()["management"]["degraded"] is False


def test_management_probe_sets_and_clears_health(monkeypatch):
    from backend.app.services import openvpn_manager

    monkeypatch.setattr(openvpn_manager.settings, "ENV_MODE", "PRODUCTION")

    def unavailable(_cmd, timeout=2.0):
        openvpn_manager.set_management_degraded("probe down")
        return None

    monkeypatch.setattr(openvpn_manager, "_management_command", unavailable)
    assert openvpn_manager.probe_management() is False
    assert openvpn_manager.management_status()["degraded"] is True

    def available(_cmd, timeout=2.0):
        openvpn_manager.clear_management_degraded()
        return "SUCCESS: probe ok"

    monkeypatch.setattr(openvpn_manager, "_management_command", available)
    assert openvpn_manager.probe_management() is True
    assert openvpn_manager.management_status()["degraded"] is False


def test_poll_once_management_unavailable_keeps_peer_state(monkeypatch, app_client, admin_headers, db):
    from backend.app.models import VpnDevice
    from backend.app.services import openvpn_manager, stats_poller

    u = app_client.post("/api/users", headers=admin_headers,
                        json={"email": "mgmt-down@test.com"}).json()
    app_client.post(f"/api/users/{u['id']}/devices", headers=admin_headers, json={"name": "MgmtDown"})
    dev = db.query(VpnDevice).filter(VpnDevice.name == "MgmtDown").first()
    dev.is_active = False
    dev.last_rx_counter = 1234
    dev.last_tx_counter = 567
    db.commit()

    events = []
    monkeypatch.setattr(stats_poller, "log_event", lambda *args, **kwargs: events.append((args, kwargs)))

    def unavailable(_db):
        raise openvpn_manager.ManagementUnavailableError("down")

    monkeypatch.setattr(openvpn_manager, "get_active_connections", unavailable)
    stats_poller._peer_states.clear()
    stats_poller._peer_sessions.clear()
    stats_poller._peer_states[dev.device_username] = True
    stats_poller._peer_sessions[dev.device_username] = "session"
    stats_poller._completed_initial_poll = True

    assert stats_poller.poll_once() is False

    db.expire_all()
    refreshed = db.query(VpnDevice).filter(VpnDevice.id == dev.id).first()
    assert refreshed.last_rx_counter == 1234
    assert refreshed.last_tx_counter == 567
    assert stats_poller._peer_states[dev.device_username] is True
    assert stats_poller._peer_sessions[dev.device_username] == "session"
    assert all(
        not (args and args[0] == "VPN_DISCONNECT" and kwargs.get("device_name") == "MgmtDown")
        for args, kwargs in events
    )

    stats_poller._peer_states.clear()
    stats_poller._peer_sessions.clear()
