"""Pytest fixtures. Env is set BEFORE any backend import so the SQLAlchemy
engine binds to a throwaway SQLite DB and the app runs in SIMULATION mode
(no real nft/OpenVPN calls)."""
import os
import tempfile

os.environ["ENV_MODE"] = "SIMULATION"
os.environ["DATABASE_URL"] = f"sqlite:///{tempfile.mktemp(suffix='.db')}"
os.environ["JWT_SECRET"] = "test-secret-" + "x" * 40
os.environ["ADMIN_USERNAME"] = "admin"
os.environ["ADMIN_PASSWORD"] = "admin12345"

import pytest
import pyotp
from starlette.testclient import TestClient


@pytest.fixture(scope="session")
def app_client():
    # Imported here so the env above is in place first.
    from backend.app.main import app
    with TestClient(app) as c:
        yield c


@pytest.fixture
def db():
    from backend.app.database import SessionLocal
    s = SessionLocal()
    try:
        yield s
    finally:
        s.close()


@pytest.fixture(autouse=True)
def clear_host_health_state():
    from backend.app.services import nft_manager, openvpn_manager
    nft_manager.clear_firewall_degraded()
    openvpn_manager.clear_ccd_degraded()
    openvpn_manager.clear_push_routes_degraded()
    openvpn_manager.clear_management_degraded()
    yield
    nft_manager.clear_firewall_degraded()
    openvpn_manager.clear_ccd_degraded()
    openvpn_manager.clear_push_routes_degraded()
    openvpn_manager.clear_management_degraded()


@pytest.fixture
def admin_headers(app_client, db):
    """Bearer header for the default (master) admin with mandatory 2FA satisfied."""
    r = app_client.post("/api/admin/login", data={"username": "admin", "password": "admin12345"})
    assert r.status_code == 200, r.text
    body = r.json()

    if body.get("requires_totp"):
        from backend.app.models import AdminUser
        admin = db.query(AdminUser).filter(AdminUser.username == "admin").first()
        assert admin and admin.totp_secret
        # The session-wide admin logs in for nearly every test, many times in
        # one 30-second step; codes are single-use, so forget the last one.
        admin.totp_last_counter = None
        db.commit()
        vr = app_client.post("/api/admin/totp/verify-login", json={
            "partial_token": body["partial_token"],
            "totp_code": pyotp.TOTP(admin.totp_secret).now(),
        })
        assert vr.status_code == 200, vr.text
        return {"Authorization": f"Bearer {vr.json()['access_token']}"}

    headers = {"Authorization": f"Bearer {body['access_token']}"}
    me = app_client.get("/api/admin/me", headers=headers)
    assert me.status_code == 200, me.text
    if not me.json()["totp_enabled"]:
        setup = app_client.get("/api/admin/totp/setup", headers=headers)
        assert setup.status_code == 200, setup.text
        secret = setup.json()["secret"]
        enable = app_client.post("/api/admin/totp/enable", headers=headers, json={
            "secret": secret,
            "totp_code": pyotp.TOTP(secret).now(),
        })
        assert enable.status_code == 200, enable.text
    return headers
