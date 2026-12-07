"""Split-tunnel route derivation: CIDR→route conversion and static Settings-based routes."""
from backend.app.services import openvpn_manager as m


def test_cidr_to_route():
    assert m._cidr_to_route("192.168.10.0/24") == "192.168.10.0 255.255.255.0"
    assert m._cidr_to_route("10.5.5.7/32") == "10.5.5.7 255.255.255.255"
    assert m._cidr_to_route("10.20.0.0/16") == "10.20.0.0 255.255.0.0"
    assert m._cidr_to_route("not-a-net") is None
    assert m._cidr_to_route("2001:db8::/32") is None  # IPv4 only


def test_subnet_mask_default():
    # OPENVPN_SUBNET defaults to 10.9.0.0/24
    assert m._get_subnet_mask() == "255.255.255.0"


def test_normalize_vpn_routes():
    assert m.normalize_vpn_routes("10.0.0.0/8, 10.20.30.0/24") == "10.0.0.0/8, 10.20.30.0/24"
    assert m.normalize_vpn_routes("10.0.0.5/8") == "10.0.0.0/8"  # host bits zeroed
    assert m.normalize_vpn_routes("") == ""
    assert m.normalize_vpn_routes("  ") == ""

    import pytest
    with pytest.raises(ValueError):
        m.normalize_vpn_routes("not-a-cidr")
    with pytest.raises(ValueError):
        m.normalize_vpn_routes("2001:db8::/32")  # IPv6 rejected


def test_disconnect_client_rejects_unsafe_management_username(monkeypatch):
    monkeypatch.setattr(m.settings, "ENV_MODE", "PRODUCTION")

    commands = []
    monkeypatch.setattr(m, "_management_command", lambda cmd: commands.append(cmd) or "SUCCESS: client killed")

    assert m.disconnect_client("safe_user_01") is True
    assert commands == ["kill safe_user_01"]

    assert m.disconnect_client("safe_user\nstatus 3") is False
    assert commands == ["kill safe_user_01"]


def test_get_static_routes_from_settings(app_client, admin_headers, db):
    """Static routes come from Settings vpn_routes key, not from ACL rules."""
    from backend.app.models import SystemSetting

    # Set vpn_routes in DB directly
    setting = db.query(SystemSetting).filter(SystemSetting.key == "vpn_routes").first()
    if setting:
        setting.value = "10.20.30.0/24, 192.168.1.0/24"
    else:
        db.add(SystemSetting(key="vpn_routes", value="10.20.30.0/24, 192.168.1.0/24"))
    db.commit()

    routes = m.get_static_routes(db)
    assert "10.20.30.0 255.255.255.0" in routes
    assert "192.168.1.0 255.255.255.0" in routes

    # Clean up
    db.query(SystemSetting).filter(SystemSetting.key == "vpn_routes").delete()
    db.commit()


def test_get_static_routes_empty_when_not_configured(db):
    """No vpn_routes key → empty list (device gets no push routes)."""
    from backend.app.models import SystemSetting

    db.query(SystemSetting).filter(SystemSetting.key == "vpn_routes").delete()
    db.commit()
    assert m.get_static_routes(db) == []


def test_all_devices_get_same_routes_regardless_of_group(app_client, admin_headers, db):
    """Grouped and ungrouped devices both receive the same static routes."""
    from backend.app.models import VpnDevice, SystemSetting

    setting = db.query(SystemSetting).filter(SystemSetting.key == "vpn_routes").first()
    if setting:
        setting.value = "10.99.0.0/24"
    else:
        db.add(SystemSetting(key="vpn_routes", value="10.99.0.0/24"))
    db.commit()

    g = app_client.post("/api/groups", json={"name": "StaticRouteGrp"}, headers=admin_headers).json()
    u1 = app_client.post("/api/users", headers=admin_headers,
                         json={"email": "staticgrp@test.com", "group_id": g["id"]}).json()
    u2 = app_client.post("/api/users", headers=admin_headers,
                         json={"email": "staticnogrp@test.com"}).json()
    app_client.post(f"/api/users/{u1['id']}/devices", headers=admin_headers, json={"name": "StatGrpDev"})
    app_client.post(f"/api/users/{u2['id']}/devices", headers=admin_headers, json={"name": "StatNoGrpDev"})

    dev1 = db.query(VpnDevice).filter(VpnDevice.name == "StatGrpDev").first()
    dev2 = db.query(VpnDevice).filter(VpnDevice.name == "StatNoGrpDev").first()

    assert m.sync_device_ccd(dev1, db) is True
    assert m.sync_device_ccd(dev2, db) is True
    # Both devices share the same static route list
    assert m.get_static_routes(db) == ["10.99.0.0 255.255.255.0"]

    db.query(SystemSetting).filter(SystemSetting.key == "vpn_routes").delete()
    db.commit()


def test_user_create_update_with_multiple_access_profiles(app_client, admin_headers):
    oracle = app_client.post("/api/groups", json={"name": "UserOracle"}, headers=admin_headers).json()
    erp = app_client.post("/api/groups", json={"name": "UserErp"}, headers=admin_headers).json()
    rdp = app_client.post("/api/groups", json={"name": "UserRdp"}, headers=admin_headers).json()

    created = app_client.post(
        "/api/users",
        headers=admin_headers,
        json={"email": "multi-profile@test.com", "group_ids": [oracle["id"], erp["id"]]},
    )
    assert created.status_code == 201, created.text
    user = created.json()
    assert user["group_id"] == oracle["id"]
    assert [g["id"] for g in user["groups"]] == [oracle["id"], erp["id"]]

    updated = app_client.put(
        f"/api/users/{user['id']}",
        headers=admin_headers,
        json={"group_ids": [rdp["id"]]},
    )
    assert updated.status_code == 200, updated.text
    user = updated.json()
    assert user["group_id"] == rdp["id"]
    assert [g["id"] for g in user["groups"]] == [rdp["id"]]

    listed = app_client.get(f"/api/users?group_id={erp['id']}", headers=admin_headers)
    assert listed.status_code == 200, listed.text
    assert all(u["id"] != user["id"] for u in listed.json()["items"])

    listed = app_client.get(f"/api/users?group_id={rdp['id']}", headers=admin_headers)
    assert listed.status_code == 200, listed.text
    assert any(u["id"] == user["id"] for u in listed.json()["items"])


def test_vpn_routes_write_failure_returns_502(monkeypatch, app_client, admin_headers):
    from backend.app.routers import settings as settings_router

    monkeypatch.setattr(settings_router, "write_push_routes_file", lambda routes, dns: False)

    r = app_client.put(
        "/api/settings",
        headers=admin_headers,
        json={"vpn_routes": "10.42.0.0/24"},
    )

    assert r.status_code == 502
    assert "Global route" in r.json()["detail"]


def test_vpn_routes_sighup_failure_returns_502(monkeypatch, app_client, admin_headers):
    from backend.app.routers import settings as settings_router

    writes = []
    monkeypatch.setattr(settings_router, "write_push_routes_file",
                        lambda routes, dns: writes.append(routes) is None or True)
    monkeypatch.setattr(settings_router, "signal_sighup", lambda: False)

    r = app_client.put(
        "/api/settings",
        headers=admin_headers,
        json={"vpn_routes": "10.20.0.0/24"},
    )

    assert r.status_code == 502
    assert writes == [["10.20.0.0 255.255.255.0"]]
    assert "SIGHUP" in r.json()["detail"]


def test_vpn_routes_apply_success_writes_and_reloads(monkeypatch, app_client, admin_headers):
    from backend.app.routers import settings as settings_router

    calls = {"write": [], "sighup": 0}

    def fake_write(routes, dns):
        calls["write"].append(routes)
        return True

    def fake_sighup():
        calls["sighup"] += 1
        return True

    monkeypatch.setattr(settings_router, "write_push_routes_file", fake_write)
    monkeypatch.setattr(settings_router, "signal_sighup", fake_sighup)

    r = app_client.put(
        "/api/settings",
        headers=admin_headers,
        json={"vpn_routes": "10.44.0.5/24"},
    )

    assert r.status_code == 200, r.text
    assert calls == {"write": [["10.44.0.0 255.255.255.0"]], "sighup": 1}
