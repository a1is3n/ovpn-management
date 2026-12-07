"""ACL rule validation — invalid networks/ports must 400, not silently create a
rule that nft will reject."""


def test_invalid_network_rejected(app_client, admin_headers):
    g = app_client.post("/api/groups", json={"name": "AclGrp"}, headers=admin_headers).json()
    r = app_client.post("/api/groups/rules", headers=admin_headers,
                       json={"group_id": g["id"], "target_network": "not-a-network", "action": "ALLOW"})
    assert r.status_code == 400


def test_host_bits_normalized(app_client, admin_headers):
    g = app_client.post("/api/groups", json={"name": "AclGrp2"}, headers=admin_headers).json()
    r = app_client.post("/api/groups/rules", headers=admin_headers,
                       json={"group_id": g["id"], "target_network": "10.0.0.5/8", "action": "ALLOW"})
    assert r.status_code == 201, r.text
    assert r.json()["target_network"] == "10.0.0.0/8"  # host bits cleared


def test_invalid_port_rejected(app_client, admin_headers):
    g = app_client.post("/api/groups", json={"name": "AclGrp3"}, headers=admin_headers).json()
    r = app_client.post("/api/groups/rules", headers=admin_headers,
                       json={"group_id": g["id"], "target_network": "10.0.0.0/8",
                             "action": "ALLOW", "port": 99999})
    assert r.status_code == 400


def test_device_name_rejects_script_metacharacters(app_client, admin_headers):
    u = app_client.post("/api/users", headers=admin_headers,
                        json={"email": "script-name@test.com"}).json()
    r = app_client.post(f"/api/users/{u['id']}/devices", headers=admin_headers,
                        json={"name": "Laptop$(touch pwn)"})
    assert r.status_code == 422
