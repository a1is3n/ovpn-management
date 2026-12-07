def _create_portal_user_and_login(app_client, admin_headers, *, email="portal-perms@test.com"):
    created = app_client.post("/api/users", headers=admin_headers, json={"email": email})
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["portal_can_create_devices"] is False
    assert body["portal_can_delete_devices"] is False
    passcode = body["one_time_passcode"]

    login = app_client.post("/api/portal/login", json={"email": email, "passcode": passcode})
    assert login.status_code == 200, login.text
    return body, {"Authorization": f"Bearer {login.json()['access_token']}"}


def test_portal_device_create_delete_default_denied(app_client, admin_headers):
    user, portal_headers = _create_portal_user_and_login(app_client, admin_headers)

    me = app_client.get("/api/portal/me", headers=portal_headers)
    assert me.status_code == 200, me.text
    assert me.json()["portal_can_create_devices"] is False
    assert me.json()["portal_can_delete_devices"] is False

    create = app_client.post("/api/portal/devices", headers=portal_headers, json={"name": "Denied"})
    assert create.status_code == 403

    admin_device = app_client.post(
        f"/api/users/{user['id']}/devices",
        headers=admin_headers,
        json={"name": "AdminOnly"},
    )
    assert admin_device.status_code == 201, admin_device.text

    delete = app_client.delete(f"/api/portal/devices/{admin_device.json()['id']}", headers=portal_headers)
    assert delete.status_code == 403


def test_admin_can_enable_portal_device_permissions(app_client, admin_headers):
    user, portal_headers = _create_portal_user_and_login(
        app_client,
        admin_headers,
        email="portal-perms-enabled@test.com",
    )

    update = app_client.put(
        f"/api/users/{user['id']}",
        headers=admin_headers,
        json={"portal_can_create_devices": True, "portal_can_delete_devices": True},
    )
    assert update.status_code == 200, update.text
    assert update.json()["portal_can_create_devices"] is True
    assert update.json()["portal_can_delete_devices"] is True

    create = app_client.post("/api/portal/devices", headers=portal_headers, json={"name": "SelfServe"})
    assert create.status_code == 201, create.text

    delete = app_client.delete(f"/api/portal/devices/{create.json()['id']}", headers=portal_headers)
    assert delete.status_code == 200, delete.text
