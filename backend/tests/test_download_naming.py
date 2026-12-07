"""Client artifacts are named after device_username, not the device's display name.

Several users each name a device "Work Laptop"; naming the download after it
produced identical files (work_laptop.ovpn) that overwrite each other in the
Downloads folder. device_username is unique and already filesystem-safe.
"""
import io
import zipfile


def _configure_server_crypto(app_client, admin_headers):
    app_client.put("/api/settings", headers=admin_headers, json={
        "openvpn_ca_cert": "-----BEGIN CERTIFICATE-----\nVEVTVA==\n-----END CERTIFICATE-----",
        "openvpn_tls_auth_key": "-----BEGIN OpenVPN Static key V1-----\n0123456789abcdef\n-----END OpenVPN Static key V1-----",
    })


def test_downloads_are_named_after_device_username(app_client, admin_headers):
    _configure_server_crypto(app_client, admin_headers)

    u = app_client.post("/api/users", headers=admin_headers,
                        json={"email": "dl-name@test.com"}).json()
    dev = app_client.post(f"/api/users/{u['id']}/devices", headers=admin_headers,
                          json={"name": "Work Laptop"}).json()

    username = dev["device_username"]
    assert username == "dl_name_work_laptop"  # email local part + device name
    assert username != dev["name"]

    cfg = app_client.get(f"/api/users/{u['id']}/devices/{dev['id']}/config", headers=admin_headers)
    assert cfg.status_code == 200, cfg.text
    assert cfg.json()["filename"] == f"{username}.ovpn"

    pkg = app_client.get(f"/api/users/{u['id']}/devices/{dev['id']}/package", headers=admin_headers)
    assert pkg.status_code == 200, pkg.text
    assert f'filename="{username}_vpn_kurulum.zip"' in pkg.headers["content-disposition"]

    # The .ovpn inside the ZIP carries the same name (install scripts reference it).
    with zipfile.ZipFile(io.BytesIO(pkg.content)) as zf:
        assert f"{username}.ovpn" in zf.namelist()
        readme = zf.read("README.txt").decode()
        assert f"{username}.ovpn" in readme


def test_profile_declares_it_uses_no_client_certificate(app_client, admin_headers):
    """Without `setenv CLIENT_CERT 0`, OpenVPN Connect (openvpn3) assumes every
    profile has a client certificate and asks the user to pick one on import."""
    _configure_server_crypto(app_client, admin_headers)
    u = app_client.post("/api/users", headers=admin_headers,
                        json={"email": "no-cert-prompt@test.com"}).json()
    dev = app_client.post(f"/api/users/{u['id']}/devices", headers=admin_headers,
                          json={"name": "Tablet"}).json()
    cfg = app_client.get(f"/api/users/{u['id']}/devices/{dev['id']}/config", headers=admin_headers)
    assert cfg.status_code == 200, cfg.text
    lines = cfg.json()["content"].split("\n")
    assert "setenv CLIENT_CERT 0" in lines
    assert "auth-user-pass" in lines  # still username/password auth
