"""Atomic nftables model: ruleset generation, degraded health state, /api/health,
reconcile (repair), and mutation-gating when the firewall apply fails."""

from backend.app.models import VpnDevice, VpnUser
from backend.app.services import nft_manager, openvpn_manager


def test_build_ruleset_structure(app_client, admin_headers, db):
    g = app_client.post("/api/groups", json={"name": "FwGrp"}, headers=admin_headers).json()
    app_client.post("/api/groups/rules", headers=admin_headers,
                    json={"group_id": g["id"], "target_network": "10.77.0.0/16", "action": "ALLOW"})
    u = app_client.post("/api/users", headers=admin_headers,
                        json={"email": "fw@test.com", "group_id": g["id"]}).json()
    app_client.post(f"/api/users/{u['id']}/devices", headers=admin_headers, json={"name": "FwDev"})

    script = nft_manager.build_ruleset(db)
    set_name = nft_manager.group_set_name("FwGrp", g["id"])

    assert f"table inet {nft_manager.NFT_TABLE} {{" in script
    assert f"set {set_name}" in script
    assert "jump chain_global" in script
    assert f"ip saddr @{set_name} ip daddr 10.77.0.0/16 accept" in script
    assert "set active_profile_members" in script
    assert "chain forward {" in script
    # subnet catch-all reject is present
    assert "reject" in script


def test_full_rebuild_succeeds_in_simulation(app_client, admin_headers, db):
    assert nft_manager.rebuild_firewall(db) is True
    assert nft_manager.is_firewall_degraded() is False


def test_health_ok_when_not_degraded(app_client):
    nft_manager.clear_firewall_degraded()
    r = app_client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_health_503_when_degraded(app_client, admin_headers):
    nft_manager.set_firewall_degraded("test degraded")
    try:
        r = app_client.get("/api/health")
        assert r.status_code == 503
        assert r.json()["status"] == "degraded"
        # B6: the unauthenticated endpoint must NOT leak the reason/host detail.
        assert "firewall" not in r.json()
        assert "test degraded" not in r.text
        # The detail is available only to authenticated admins.
        admin = app_client.get("/api/admin/firewall-status", headers=admin_headers)
        assert admin.json()["firewall"]["reason"] == "test degraded"
    finally:
        nft_manager.clear_firewall_degraded()


def test_health_503_when_ccd_degraded(app_client):
    openvpn_manager.set_ccd_degraded("ccd test degraded")
    try:
        r = app_client.get("/api/health")
        assert r.status_code == 503
        assert r.json()["status"] == "degraded"
        assert "ccd" not in r.json()
        assert "ccd test degraded" not in r.text
    finally:
        openvpn_manager.clear_ccd_degraded()


def test_health_503_when_management_degraded(app_client):
    openvpn_manager.set_management_degraded("management test degraded")
    try:
        r = app_client.get("/api/health")
        assert r.status_code == 503
        assert r.json()["status"] == "degraded"
        assert "management" not in r.json()
        assert "management test degraded" not in r.text
    finally:
        openvpn_manager.clear_management_degraded()


def test_firewall_status_endpoint(app_client, admin_headers):
    nft_manager.clear_firewall_degraded()
    r = app_client.get("/api/admin/firewall-status", headers=admin_headers)
    assert r.status_code == 200
    assert r.json()["degraded"] is False


def test_reconcile_clears_degraded(app_client, admin_headers):
    nft_manager.set_firewall_degraded("simulate failure")
    r = app_client.post("/api/admin/reconcile", headers=admin_headers)
    assert r.status_code == 200, r.text
    assert r.json()["report"]["firewall_ok"] is True
    assert r.json()["report"]["management_ok"] is True
    assert nft_manager.is_firewall_degraded() is False


def test_device_toggle_502_when_rebuild_fails(monkeypatch, app_client, admin_headers):
    """A device toggle must return 502 (not false success) when the firewall
    apply fails — the core 'kick/disable reported success but host unchanged' fix."""
    g = app_client.post("/api/groups", json={"name": "GateGrp"}, headers=admin_headers).json()
    u = app_client.post("/api/users", headers=admin_headers,
                        json={"email": "gate@test.com", "group_id": g["id"]}).json()
    dev = app_client.post(f"/api/users/{u['id']}/devices", headers=admin_headers,
                          json={"name": "GateDev"}).json()

    monkeypatch.setattr(nft_manager, "rebuild_firewall", lambda db: False)
    r = app_client.patch(f"/api/users/{u['id']}/devices/{dev['id']}/toggle", headers=admin_headers)
    assert r.status_code == 502


def test_reconcile_502_when_ccd_sync_fails(monkeypatch, app_client, admin_headers):
    monkeypatch.setattr(openvpn_manager, "sync_devices", lambda db: False)
    r = app_client.post("/api/admin/reconcile", headers=admin_headers)
    assert r.status_code == 502
    assert "CCD" in r.json()["detail"]


def test_reconcile_502_when_management_probe_fails(monkeypatch, app_client, admin_headers):
    def fail_probe():
        openvpn_manager.set_management_degraded("management down")
        return False

    monkeypatch.setattr(openvpn_manager, "probe_management", fail_probe)
    r = app_client.post("/api/admin/reconcile", headers=admin_headers)
    assert r.status_code == 502
    assert "management" in r.json()["detail"].lower()
    openvpn_manager.clear_management_degraded()


def test_device_activate_502_when_ccd_write_fails(monkeypatch, app_client, admin_headers, db):
    """Re-activating a device must not report success when its CCD cannot be written."""
    u = app_client.post("/api/users", headers=admin_headers,
                        json={"email": "ccd-toggle@test.com"}).json()
    dev = app_client.post(f"/api/users/{u['id']}/devices", headers=admin_headers,
                          json={"name": "CcdToggle"}).json()

    r = app_client.patch(f"/api/users/{u['id']}/devices/{dev['id']}/toggle", headers=admin_headers)
    assert r.status_code == 200, r.text

    monkeypatch.setattr(openvpn_manager, "sync_device_ccd", lambda device, db: False)
    r = app_client.patch(f"/api/users/{u['id']}/devices/{dev['id']}/toggle", headers=admin_headers)
    assert r.status_code == 502

    db.expire_all()
    row = db.query(VpnDevice).filter(VpnDevice.id == dev["id"]).first()
    assert row.is_active is False


def test_user_reactivate_502_when_ccd_write_fails(monkeypatch, app_client, admin_headers, db):
    """User reactivation restores CCDs before committing the user as active."""
    u = app_client.post("/api/users", headers=admin_headers,
                        json={"email": "ccd-user-reactivate@test.com"}).json()
    app_client.post(f"/api/users/{u['id']}/devices", headers=admin_headers,
                    json={"name": "CcdUserDevice"})

    r = app_client.put(f"/api/users/{u['id']}", headers=admin_headers, json={"is_active": False})
    assert r.status_code == 200, r.text

    monkeypatch.setattr(openvpn_manager, "sync_device_ccd", lambda device, db: False)
    r = app_client.put(f"/api/users/{u['id']}", headers=admin_headers, json={"is_active": True})
    assert r.status_code == 502

    db.expire_all()
    row = db.query(VpnUser).filter(VpnUser.id == u["id"]).first()
    assert row.is_active is False


def test_user_custom_routes_502_when_ccd_write_fails(monkeypatch, app_client, admin_headers, db):
    """Per-user route edits must not report success when active device CCD refresh fails."""
    u = app_client.post("/api/users", headers=admin_headers,
                        json={"email": "ccd-custom-routes@test.com"}).json()
    app_client.post(f"/api/users/{u['id']}/devices", headers=admin_headers,
                    json={"name": "CcdRouteDevice"})

    monkeypatch.setattr(openvpn_manager, "sync_device_ccd", lambda device, db: False)
    r = app_client.put(f"/api/users/{u['id']}", headers=admin_headers,
                       json={"custom_routes": "10.55.0.0/24"})
    assert r.status_code == 502

    db.expire_all()
    row = db.query(VpnUser).filter(VpnUser.id == u["id"]).first()
    assert row.custom_routes in (None, "")


def test_user_custom_routes_refresh_disconnects_active_devices(monkeypatch, app_client, admin_headers):
    """Successful per-user route edits rewrite CCDs and ask active clients to reconnect."""
    u = app_client.post("/api/users", headers=admin_headers,
                        json={"email": "ccd-custom-routes-ok@test.com"}).json()
    dev = app_client.post(f"/api/users/{u['id']}/devices", headers=admin_headers,
                          json={"name": "CcdRouteOk"}).json()

    disconnected = []
    monkeypatch.setattr(openvpn_manager, "sync_device_ccd", lambda device, db: True)
    monkeypatch.setattr(openvpn_manager, "disconnect_client", lambda username: disconnected.append(username) or True)

    r = app_client.put(f"/api/users/{u['id']}", headers=admin_headers,
                       json={"custom_routes": "10.56.0.0/24"})
    assert r.status_code == 200, r.text
    assert disconnected == [dev["device_username"]]


def test_group_migration_does_not_kick_clients(app_client, admin_headers, db):
    """Group membership change: nftables rebuilt, but no CCD refresh or kick.

    Routes are static (from Settings vpn_routes) — group changes only affect
    the firewall. Clients stay connected and continue to use their existing routes.
    """
    g1 = app_client.post("/api/groups", json={"name": "MigOldGroup"}, headers=admin_headers).json()
    g2 = app_client.post("/api/groups", json={"name": "MigNewGroup"}, headers=admin_headers).json()
    u = app_client.post("/api/users", headers=admin_headers,
                        json={"email": "mig-group@test.com", "group_id": g1["id"]}).json()
    app_client.post(f"/api/users/{u['id']}/devices", headers=admin_headers,
                    json={"name": "MigGroupDevice"})

    r = app_client.put(f"/api/users/{u['id']}", headers=admin_headers, json={"group_id": g2["id"]})
    assert r.status_code == 200, r.text

    db.expire_all()
    row = db.query(VpnUser).filter(VpnUser.id == u["id"]).first()
    assert row.group_id == g2["id"]
    # No CCD degraded state expected — there is no CCD refresh step anymore
    assert openvpn_manager.is_ccd_degraded() is False


def test_acl_mutation_only_updates_firewall(app_client, admin_headers, db):
    """ACL change: firewall is rebuilt atomically, CCD files are not touched.

    Routes are static — adding/removing an ACL rule changes nftables only.
    """
    from backend.app.models import AclRule

    r = app_client.post("/api/groups/rules", headers=admin_headers,
                        json={"target_network": "10.200.0.0/24", "action": "ALLOW"})
    assert r.status_code == 201, r.text

    db.expire_all()
    rule = db.query(AclRule).filter(AclRule.id == r.json()["id"]).first()
    assert rule is not None
    assert rule.target_network == "10.200.0.0/24"
    # No CCD degraded state — there is no CCD refresh step for ACL changes
    assert openvpn_manager.is_ccd_degraded() is False
