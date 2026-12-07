"""Panel restarts vs VPN sessions.

The poller's session map is in memory, so after a restart (deploy, docker
update, reboot) every connected client used to be logged as a fresh VPN_CONNECT
("Sistem başlangıcında bağlı bulundu"), and sessions that ended while the panel
was down left no trace. The persisted session key (vpn_daily_usage) now tells
the two apart:

- same session  → no per-device event (nothing happened to the VPN)
- new session   → a normal connect, and its traffic counted from zero
- one SYSTEM_START summary per startup, naming sessions that ended meanwhile
"""
import datetime

import pytest

from backend.app.models import VpnDailyUsage, VpnDevice
from backend.app.services import stats_poller

NOW = datetime.datetime(2026, 9, 22, 11, 42, 57)
YESTERDAY = datetime.date(2026, 9, 21)  # the session key lives on the newest row, even across midnight


@pytest.fixture
def events(monkeypatch):
    captured = []
    monkeypatch.setattr(stats_poller, "log_event",
                        lambda event_type, severity="INFO", **kw: captured.append({"type": event_type, **kw}))
    stats_poller._peer_states.clear()
    stats_poller._peer_sessions.clear()
    yield captured
    stats_poller._peer_states.clear()
    stats_poller._peer_sessions.clear()


def _device(app_client, admin_headers, db, email, *, last_rx, session_key):
    u = app_client.post("/api/users", headers=admin_headers, json={"email": email}).json()
    app_client.post(f"/api/users/{u['id']}/devices", headers=admin_headers, json={"name": "Laptop"})
    dev = db.query(VpnDevice).filter(VpnDevice.user_id == u["id"]).first()
    dev.is_active = False  # keep the SIMULATION poller out of this device
    dev.last_seen_at = NOW - datetime.timedelta(minutes=1)
    dev.last_rx_counter, dev.last_tx_counter = last_rx, last_rx
    dev.lifetime_rx_bytes = dev.lifetime_tx_bytes = 0
    db.add(VpnDailyUsage(usage_date=YESTERDAY, user_id=u["id"], user_email=email, device_id=dev.id,
                         device_name_snapshot="Laptop", device_username=dev.device_username,
                         connection_count=1, rx_bytes=0, tx_bytes=0, last_session_key=session_key))
    db.commit()
    return dev


def _conn(dev, since_t, rx):
    return {"device_username": dev.device_username, "real_address": "1.2.3.4:5",
            "connected_since_t": str(since_t), "client_id": "7", "peer_id": "0",
            "rx_bytes": rx, "tx_bytes": rx}


def test_same_session_after_restart_is_silent_and_counts_only_the_delta(app_client, admin_headers, db, events):
    dev = _device(app_client, admin_headers, db, "rs-same@test.com", last_rx=100, session_key="1790000000|7|0")

    stats_poller._process_connections([_conn(dev, 1790000000, 150)], db, startup_scan=True,
                                      current_time=NOW, record_snapshot=False)
    db.commit()

    assert not [e for e in events if e["type"] == "VPN_CONNECT" and e.get("device_name") == "Laptop"
                and e.get("actor") == "rs-same@test.com"]
    start = next(e for e in events if e["type"] == "SYSTEM_START")
    assert "kesintisiz devam ediyor" in start["details"]
    assert dev.device_username not in start["details"]  # it did not end
    db.refresh(dev)
    assert dev.lifetime_rx_bytes == 50  # 150 - 100, not the whole session again


def test_new_session_after_reboot_logs_connect_and_counts_from_zero(app_client, admin_headers, db, events):
    dev = _device(app_client, admin_headers, db, "rs-new@test.com", last_rx=100, session_key="1790000000|7|0")

    # The old session (100 B) ended during the reboot; the new one is already at 500 B.
    stats_poller._process_connections([_conn(dev, 1790000900, 500)], db, startup_scan=True,
                                      current_time=NOW, record_snapshot=False)
    db.commit()

    connect = [e for e in events if e["type"] == "VPN_CONNECT" and e.get("actor") == "rs-new@test.com"]
    assert [e["details"] for e in connect] == ["OpenVPN bağlantısı kuruldu"]
    start = next(e for e in events if e["type"] == "SYSTEM_START")
    # The name list is truncated at 10 on a busy DB, so assert the fact, not the name.
    assert "sona erdi" in start["details"]
    db.refresh(dev)
    assert dev.lifetime_rx_bytes == 500  # was 400: the old session's counter was subtracted


def test_session_that_ended_while_panel_was_down_is_reported_and_reset(app_client, admin_headers, db, events):
    dev = _device(app_client, admin_headers, db, "rs-gone@test.com", last_rx=100, session_key="1790000000|7|0")
    # The summary names at most ten ended sessions. Devices left by earlier
    # tests (the SIMULATION poller gives them counters) could push this one off
    # that list depending on how long the suite had been running.
    db.query(VpnDevice).filter(VpnDevice.id != dev.id).update(
        {"last_rx_counter": 0, "last_tx_counter": 0})

    stats_poller._process_connections([], db, startup_scan=True, current_time=NOW, record_snapshot=False)
    db.commit()

    start = next(e for e in events if e["type"] == "SYSTEM_START")
    assert dev.device_username in start["details"]
    db.refresh(dev)
    assert (dev.last_rx_counter, dev.last_tx_counter) == (0, 0)


def test_no_summary_outside_startup(app_client, admin_headers, db, events):
    dev = _device(app_client, admin_headers, db, "rs-steady@test.com", last_rx=0, session_key="1790000000|7|0")
    stats_poller._process_connections([_conn(dev, 1790001000, 10)], db, startup_scan=False,
                                      current_time=NOW, record_snapshot=False)
    db.commit()
    assert not [e for e in events if e["type"] == "SYSTEM_START"]
