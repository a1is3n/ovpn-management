"""Per-account device limit (0023).

MAX_DEVICES_PER_USER is one number for everyone; a handheld-terminal account
carries one device per terminal, so the cap moved onto the account. NULL keeps
following the global default.
"""
import itertools

from backend.app.config import settings

_seq = itertools.count(1)


def _user(app_client, admin_headers, **extra):
    r = app_client.post("/api/users", headers=admin_headers,
                        json={"email": f"limit-{next(_seq)}@test.com", **extra})
    assert r.status_code == 201, r.text
    return r.json()


def _add_device(app_client, admin_headers, user_id, name):
    return app_client.post(f"/api/users/{user_id}/devices", headers=admin_headers, json={"name": name})


def test_default_limit_applies_when_unset(app_client, admin_headers):
    user = _user(app_client, admin_headers)
    assert user["max_devices"] is None
    assert user["device_limit"] == settings.MAX_DEVICES_PER_USER

    for i in range(settings.MAX_DEVICES_PER_USER):
        assert _add_device(app_client, admin_headers, user["id"], f"Dev{i}").status_code == 201
    over = _add_device(app_client, admin_headers, user["id"], "OneTooMany")
    assert over.status_code == 400
    assert str(settings.MAX_DEVICES_PER_USER) in over.json()["detail"]


def test_account_limit_overrides_the_default(app_client, admin_headers):
    limit = settings.MAX_DEVICES_PER_USER + 2
    user = _user(app_client, admin_headers, max_devices=limit)
    assert user["device_limit"] == limit

    for i in range(limit):
        assert _add_device(app_client, admin_headers, user["id"], f"Term{i}").status_code == 201
    assert _add_device(app_client, admin_headers, user["id"], "Extra").status_code == 400


def test_limit_can_be_raised_and_cleared_after_creation(app_client, admin_headers):
    user = _user(app_client, admin_headers)
    for i in range(settings.MAX_DEVICES_PER_USER):
        _add_device(app_client, admin_headers, user["id"], f"D{i}")
    assert _add_device(app_client, admin_headers, user["id"], "Blocked").status_code == 400

    raised = app_client.put(f"/api/users/{user['id']}", headers=admin_headers,
                            json={"max_devices": settings.MAX_DEVICES_PER_USER + 1})
    assert raised.status_code == 200, raised.text
    assert raised.json()["device_limit"] == settings.MAX_DEVICES_PER_USER + 1
    assert _add_device(app_client, admin_headers, user["id"], "NowFits").status_code == 201

    # Explicit null → back to the global default (and already over it).
    cleared = app_client.put(f"/api/users/{user['id']}", headers=admin_headers, json={"max_devices": None})
    assert cleared.json()["max_devices"] is None
    assert cleared.json()["device_limit"] == settings.MAX_DEVICES_PER_USER
    assert _add_device(app_client, admin_headers, user["id"], "OverAgain").status_code == 400


def test_limit_is_bounded_and_unsent_value_is_kept(app_client, admin_headers):
    assert app_client.post("/api/users", headers=admin_headers,
                           json={"email": f"limit-bad-{next(_seq)}@test.com",
                                 "max_devices": 0}).status_code == 422
    assert app_client.post("/api/users", headers=admin_headers,
                           json={"email": f"limit-bad2-{next(_seq)}@test.com",
                                 "max_devices": 10**6}).status_code == 422

    user = _user(app_client, admin_headers, max_devices=7)
    kept = app_client.put(f"/api/users/{user['id']}", headers=admin_headers, json={"notes": "dokunma"})
    assert kept.json()["max_devices"] == 7


def test_portal_self_service_uses_the_account_limit(app_client, admin_headers):
    created = app_client.post("/api/users", headers=admin_headers,
                              json={"email": f"limit-portal-{next(_seq)}@test.com",
                                    "max_devices": 1, "portal_can_create_devices": True})
    user, passcode = created.json(), created.json()["one_time_passcode"]
    token = app_client.post("/api/portal/login",
                            json={"email": user["email"], "passcode": passcode}).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    assert app_client.post("/api/portal/devices", headers=headers, json={"name": "First"}).status_code == 201
    blocked = app_client.post("/api/portal/devices", headers=headers, json={"name": "Second"})
    assert blocked.status_code == 400
    assert "1" in blocked.json()["detail"]
