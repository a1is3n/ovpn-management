"""Round-3 review fixes.

1. Kick with a failed kill must not double-count the surviving session's
   traffic (clear_peer_state no longer zeros the persisted counters).
2. Undoing an ACL_RULE_CREATE refuses when the rule no longer matches the
   audit snapshot (SQLite id reuse / rule edited since).
3. Management commands fail fast while the interface is known-degraded.
"""
import json


def _conn(dev, rx, tx, session="1780900000"):
    return {
        "device_username": dev.device_username,
        "real_address": "198.51.100.7:11791",
        "rx_bytes": rx,
        "tx_bytes": tx,
        "connected_since_t": session,
        "client_id": "1",
        "peer_id": "0",
    }


def test_kick_with_surviving_session_does_not_double_count(monkeypatch, app_client, admin_headers, db):
    from backend.app.models import VpnDevice
    from backend.app.services import stats_poller

    u = app_client.post("/api/users", headers=admin_headers,
                        json={"email": "kick-count@test.com"}).json()
    app_client.post(f"/api/users/{u['id']}/devices", headers=admin_headers, json={"name": "KickCount"})
    dev = db.query(VpnDevice).filter(VpnDevice.name == "KickCount").first()
    dev.is_active = False  # keep the SIMULATION poller from touching counters mid-test
    dev.lifetime_rx_bytes = 0
    dev.lifetime_tx_bytes = 0
    dev.last_rx_counter = 0
    dev.last_tx_counter = 0
    db.commit()

    monkeypatch.setattr(stats_poller, "log_event", lambda *a, **k: None)
    stats_poller._peer_states.clear()
    stats_poller._peer_sessions.clear()

    # Session polled twice: 1000 bytes folded into lifetime, counter at 1000.
    stats_poller._process_connections([_conn(dev, 400, 40)], db, startup_scan=False)
    stats_poller._process_connections([_conn(dev, 1000, 100)], db, startup_scan=False)
    db.commit()  # poll_once commits after each cycle
    assert dev.lifetime_rx_bytes == 1000

    # Admin kicks — but the kill fails and the session survives in status.
    stats_poller.clear_peer_state(dev.device_username)
    db.refresh(dev)
    assert dev.last_rx_counter == 1000  # counter deliberately NOT zeroed

    # Next poll rediscovers the same session: only the new 500 bytes count.
    stats_poller._process_connections([_conn(dev, 1500, 150)], db, startup_scan=False)
    assert dev.lifetime_rx_bytes == 1500  # was 2500 before the fix

    # A genuinely new session (counter reset) still counts from zero.
    stats_poller._process_connections([_conn(dev, 1500, 150)], db, startup_scan=False)  # settle
    stats_poller.clear_peer_state(dev.device_username)
    stats_poller._process_connections([_conn(dev, 200, 20, session="1780999999")], db, startup_scan=False)
    assert dev.lifetime_rx_bytes == 1700

    stats_poller._peer_states.clear()
    stats_poller._peer_sessions.clear()


def test_acl_create_undo_refuses_mismatched_rule(app_client, admin_headers, db):
    from backend.app.models import AclRule, SystemLog

    r = app_client.post("/api/groups/rules", headers=admin_headers,
                        json={"target_network": "10.77.1.0/24", "action": "ALLOW"})
    assert r.status_code == 201, r.text
    rule_id = r.json()["id"]

    # Forge the id-reuse scenario: an audit entry whose snapshot points at this
    # id but records a different network (as if the id was recycled).
    import datetime
    db.add(SystemLog(
        timestamp=datetime.datetime.utcnow(),
        event_type="ACL_RULE_CREATE", severity="INFO", actor="admin",
        details=json.dumps({"after": {"id": rule_id, "target_network": "10.99.9.0/24",
                                      "action": "ALLOW", "priority": 100, "is_active": True}}),
    ))
    db.commit()
    log_id = db.query(SystemLog).order_by(SystemLog.id.desc()).first().id

    denied = app_client.post("/api/groups/rules/restore", headers=admin_headers,
                             json={"log_id": log_id})
    assert denied.status_code == 409, denied.text
    assert "eşleşmiyor" in denied.json()["detail"]
    # The mismatched rule was NOT deleted.
    assert db.query(AclRule).filter(AclRule.id == rule_id).count() == 1

    # A genuine undo (snapshot matches) still works.
    genuine = (
        db.query(SystemLog)
        .filter(SystemLog.event_type == "ACL_RULE_CREATE", SystemLog.details.ilike("%10.77.1.0/24%"))
        .order_by(SystemLog.id.desc()).first()
    )
    ok = app_client.post("/api/groups/rules/restore", headers=admin_headers,
                         json={"log_id": genuine.id})
    assert ok.status_code == 200, ok.text
    db.expire_all()
    assert db.query(AclRule).filter(AclRule.id == rule_id).count() == 0


def test_management_timeout_shrinks_when_degraded():
    from backend.app.services import openvpn_manager as om

    om.clear_management_degraded()
    assert om._effective_timeout(5.0) == 5.0

    om.set_management_degraded("test")
    try:
        assert om._effective_timeout(5.0) == 1.5
        assert om._effective_timeout(1.0) == 1.0  # never raises a short timeout
    finally:
        om.clear_management_degraded()
