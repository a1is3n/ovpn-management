"""Portal download of a .ovpn with the credentials embedded.

For Android handheld terminals: typing a random passcode on a barcode scanner
is impractical, so the profile carries it. The passcode exists only as a bcrypt
hash, so the portal user re-enters it at download time — that is the one moment
the panel can see it.
"""
import itertools

import pytest

_seq = itertools.count(1)


def _configure_server_crypto(app_client, admin_headers):
    app_client.put("/api/settings", headers=admin_headers, json={
        "openvpn_ca_cert": "-----BEGIN CERTIFICATE-----\nVEVTVA==\n-----END CERTIFICATE-----",
        "openvpn_tls_auth_key": "-----BEGIN OpenVPN Static key V1-----\n0123456789abcdef\n-----END OpenVPN Static key V1-----",
    })


@pytest.fixture
def terminal(app_client, admin_headers):
    """A portal-authenticated user with one device."""
    _configure_server_crypto(app_client, admin_headers)
    email = f"handheld-{next(_seq)}@test.com"  # the session DB is shared across tests
    created = app_client.post("/api/users", headers=admin_headers, json={"email": email})
    assert created.status_code == 201, created.text
    user, passcode = created.json(), created.json()["one_time_passcode"]
    device = app_client.post(f"/api/users/{user['id']}/devices", headers=admin_headers,
                             json={"name": "ELT 01"}).json()
    token = app_client.post("/api/portal/login",
                            json={"email": email, "passcode": passcode}).json()["access_token"]
    return {"device": device, "passcode": passcode,
            "headers": {"Authorization": f"Bearer {token}"}}


def test_embedded_profile_carries_username_and_passcode(app_client, terminal):
    r = app_client.post(f"/api/portal/devices/{terminal['device']['id']}/config-embedded",
                        headers=terminal["headers"], json={"passcode": terminal["passcode"]})
    assert r.status_code == 200, r.text
    content = r.json()["content"]
    lines = content.split("\n")
    i = lines.index("<auth-user-pass>")
    assert lines[i + 1] == terminal["device"]["device_username"]
    assert lines[i + 2] == terminal["passcode"]
    assert lines[i + 3] == "</auth-user-pass>"
    # The bare directive must be gone, or the client would also prompt.
    assert "auth-user-pass" not in lines
    assert r.json()["filename"].endswith("-gomulu.ovpn")
    # Everything else is the normal profile.
    assert "<ca>" in content and "remote-cert-tls server" in content


def test_wrong_passcode_is_rejected(app_client, terminal):
    r = app_client.post(f"/api/portal/devices/{terminal['device']['id']}/config-embedded",
                        headers=terminal["headers"], json={"passcode": "not-my-passcode"})
    assert r.status_code == 401, r.text


def test_requires_portal_session(app_client, terminal):
    r = app_client.post(f"/api/portal/devices/{terminal['device']['id']}/config-embedded",
                        json={"passcode": terminal["passcode"]})
    assert r.status_code == 401


def test_cannot_fetch_another_users_device(app_client, admin_headers, terminal):
    other = app_client.post("/api/users", headers=admin_headers,
                            json={"email": f"handheld-other-{next(_seq)}@test.com"}).json()
    other_device = app_client.post(f"/api/users/{other['id']}/devices", headers=admin_headers,
                                   json={"name": "ELT 02"}).json()
    r = app_client.post(f"/api/portal/devices/{other_device['id']}/config-embedded",
                        headers=terminal["headers"], json={"passcode": terminal["passcode"]})
    assert r.status_code == 404, r.text
