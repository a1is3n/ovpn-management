"""Regression guard: scoped tokens (sse, export, totp_pending, portal) must
not grant access to admin endpoints, even though they carry an admin username
as the 'sub' claim."""
from datetime import timedelta
from backend.app.auth import create_access_token, create_reset_token


def _scoped(scope: str, username: str = "admin") -> dict:
    tok = create_access_token({"sub": username, "scope": scope},
                              expires_delta=timedelta(seconds=90))
    return {"Authorization": f"Bearer {tok}"}


def test_sse_token_rejected_on_admin_endpoint(app_client):
    r = app_client.get("/api/users", headers=_scoped("sse"))
    assert r.status_code == 401, r.text


def test_export_token_rejected_on_admin_endpoint(app_client):
    r = app_client.get("/api/users", headers=_scoped("export"))
    assert r.status_code == 401, r.text


def test_totp_pending_token_rejected_on_admin_endpoint(app_client):
    r = app_client.get("/api/users", headers=_scoped("totp_pending"))
    assert r.status_code == 401, r.text


def test_portal_token_rejected_on_admin_endpoint(app_client):
    r = app_client.get("/api/users", headers=_scoped("portal"))
    assert r.status_code == 401, r.text


def test_admin_reset_token_rejected_on_admin_endpoint(app_client):
    tok = create_reset_token("admin")
    r = app_client.get("/api/users", headers={"Authorization": f"Bearer {tok}"})
    assert r.status_code == 401, r.text


def test_unscoped_admin_token_accepted(app_client, admin_headers):
    r = app_client.get("/api/users", headers=admin_headers)
    assert r.status_code == 200, r.text


def test_admin_without_2fa_is_limited_to_bootstrap(app_client, admin_headers):
    r = app_client.post("/api/admin/users", headers=admin_headers,
                        json={"username": "needs_2fa", "password": "pw12345678", "role": "admin"})
    assert r.status_code == 201, r.text

    login = app_client.post("/api/admin/login", data={"username": "needs_2fa", "password": "pw12345678"})
    assert login.status_code == 200, login.text
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    assert app_client.get("/api/admin/me", headers=headers).status_code == 200
    assert app_client.get("/api/admin/totp/setup", headers=headers).status_code == 200
    blocked = app_client.get("/api/users", headers=headers)
    assert blocked.status_code == 403, blocked.text


def test_admin_reset_token_is_single_use(app_client, admin_headers, db):
    r = app_client.post("/api/admin/users", headers=admin_headers,
                        json={"username": "reset_once", "password": "pw12345678", "role": "admin"})
    assert r.status_code == 201, r.text

    tok = create_reset_token("reset_once", db)
    first = app_client.post("/api/admin/reset-password", json={"token": tok, "new_password": "newpass123"})
    assert first.status_code == 200, first.text
    second = app_client.post("/api/admin/reset-password", json={"token": tok, "new_password": "againpass123"})
    assert second.status_code == 400, second.text
