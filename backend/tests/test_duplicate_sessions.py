"""Duplicate CLIENT_LIST rows for one device (sleep/wake stale session).

After a laptop sleeps and reconnects from a new source port, the stale session
survives in `status 3` until keepalive reaps it — the same CN appears twice.
The poller keys state by device_username, so without deduplication the two rows
flip-flopped session tracking every poll: fake connect/disconnect pairs every
5 seconds and whole-session byte totals re-added to lifetime/daily accounting
on each cycle — dozens of fake connects and gigabytes of phantom traffic in a
single night.
"""


def _conn(dev, rx, tx, session="1780900000", client_id="1", port=11791):
    return {
        "device_username": dev.device_username,
        "real_address": f"198.51.100.7:{port}",
        "rx_bytes": rx,
        "tx_bytes": tx,
        "connected_since_t": session,
        "client_id": client_id,
        "peer_id": "0",
    }


def test_dedupe_keeps_newest_session_per_device():
    from backend.app.services.openvpn_manager import dedupe_connections

    stale = {"device_username": "dev_a", "rx_bytes": 100, "connected_since_t": "1000", "client_id": "3"}
    fresh = {"device_username": "dev_a", "rx_bytes": 5, "connected_since_t": "2000", "client_id": "7"}
    other = {"device_username": "dev_b", "rx_bytes": 9, "connected_since_t": "1500", "client_id": "5"}

    result = dedupe_connections([stale, fresh, other])
    assert len(result) == 2
    by_dev = {c["device_username"]: c for c in result}
    assert by_dev["dev_a"] is fresh  # newest connected_since_t wins
    assert by_dev["dev_b"] is other

    # Same connect second → higher client_id (later instance) wins.
    tie_old = {"device_username": "dev_c", "connected_since_t": "3000", "client_id": "10"}
    tie_new = {"device_username": "dev_c", "connected_since_t": "3000", "client_id": "11"}
    assert dedupe_connections([tie_new, tie_old]) == [tie_new]

    # Unparseable metadata never crashes the poll.
    weird = {"device_username": "dev_d", "connected_since_t": "", "client_id": None}
    assert dedupe_connections([weird]) == [weird]


def test_overlapping_sessions_do_not_flood_logs_or_recount_traffic(app_client, admin_headers, db):
    from backend.app.models import VpnDevice, SystemLog
    from backend.app.services import stats_poller
    from backend.app.services.openvpn_manager import dedupe_connections

    u = app_client.post("/api/users", headers=admin_headers,
                        json={"email": "dup-session@test.com"}).json()
    app_client.post(f"/api/users/{u['id']}/devices", headers=admin_headers, json={"name": "DupSess"})
    dev = db.query(VpnDevice).filter(VpnDevice.name == "DupSess").first()
    dev.is_active = False  # keep the SIMULATION poller from touching counters mid-test
    dev.lifetime_rx_bytes = 0
    dev.lifetime_tx_bytes = 0
    dev.last_rx_counter = 0
    dev.last_tx_counter = 0
    db.commit()

    stats_poller._peer_states.clear()
    stats_poller._peer_sessions.clear()

    def events():
        return [
            (row.event_type, row.details) for row in
            db.query(SystemLog).filter(SystemLog.device_name == "DupSess",
                                       SystemLog.event_type.in_(["VPN_CONNECT", "VPN_DISCONNECT"]))
            .order_by(SystemLog.id).all()
        ]

    old = lambda rx, tx: _conn(dev, rx, tx, session="1780900000", client_id="1", port=2071)
    new = lambda rx, tx: _conn(dev, rx, tx, session="1780950000", client_id="2", port=2846)

    # Normal single session, two polls: one connect event, 1000 bytes lifetime.
    stats_poller._process_connections(dedupe_connections([old(400, 40)]), db, startup_scan=False)
    stats_poller._process_connections(dedupe_connections([old(1000, 100)]), db, startup_scan=False)
    db.commit()
    assert dev.lifetime_rx_bytes == 1000
    assert [e for e, _ in events()] == ["VPN_CONNECT"]

    # Laptop wakes: status now lists BOTH the stale and the fresh session.
    # First overlapping poll = one real session change (disconnect + connect).
    stats_poller._process_connections(dedupe_connections([old(1000, 100), new(50, 5)]), db, startup_scan=False)
    db.commit()
    assert [e for e, _ in events()] == ["VPN_CONNECT", "VPN_DISCONNECT", "VPN_CONNECT"]
    assert dev.lifetime_rx_bytes == 1050  # new session counted from zero, old NOT re-added

    # Overlap persists for more polls — before the fix each of these produced
    # another disconnect/connect pair and re-added both session totals.
    stats_poller._process_connections(dedupe_connections([old(1000, 100), new(80, 8)]), db, startup_scan=False)
    stats_poller._process_connections(dedupe_connections([old(1000, 100), new(90, 9)]), db, startup_scan=False)
    db.commit()
    assert [e for e, _ in events()] == ["VPN_CONNECT", "VPN_DISCONNECT", "VPN_CONNECT"]
    assert dev.lifetime_rx_bytes == 1090

    # Keepalive reaps the stale session — no phantom disconnect for the device.
    stats_poller._process_connections(dedupe_connections([new(120, 12)]), db, startup_scan=False)
    db.commit()
    assert [e for e, _ in events()] == ["VPN_CONNECT", "VPN_DISCONNECT", "VPN_CONNECT"]
    assert dev.lifetime_rx_bytes == 1120

    stats_poller._peer_states.clear()
    stats_poller._peer_sessions.clear()


def test_overlapping_sessions_do_not_inflate_daily_connection_count(app_client, admin_headers, db):
    from backend.app.models import VpnDevice, VpnDailyUsage
    from backend.app.services import stats_poller
    from backend.app.services.openvpn_manager import dedupe_connections

    u = app_client.post("/api/users", headers=admin_headers,
                        json={"email": "dup-daily@test.com"}).json()
    app_client.post(f"/api/users/{u['id']}/devices", headers=admin_headers, json={"name": "DupDaily"})
    dev = db.query(VpnDevice).filter(VpnDevice.name == "DupDaily").first()
    dev.is_active = False
    db.commit()

    stats_poller._peer_states.clear()
    stats_poller._peer_sessions.clear()

    old = lambda rx: _conn(dev, rx, 0, session="1780900000", client_id="1")
    new = lambda rx: _conn(dev, rx, 0, session="1780950000", client_id="2")

    stats_poller._process_connections(dedupe_connections([old(100)]), db, startup_scan=False)
    for rx in (10, 20, 30):  # overlap window: three consecutive duplicate polls
        stats_poller._process_connections(dedupe_connections([old(100), new(rx)]), db, startup_scan=False)
    db.commit()

    usage = db.query(VpnDailyUsage).filter(VpnDailyUsage.device_id == dev.id).one()
    # Initial connect + one real session change = 2 (was +2 per duplicate poll).
    assert usage.connection_count == 2

    stats_poller._peer_states.clear()
    stats_poller._peer_sessions.clear()
