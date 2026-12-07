from backend.app.auth import get_password_hash


def _create_portal_user(db, email="portal-audit@test.com", passcode="portal-pass-123", active=True):
    from backend.app.models import VpnUser

    user = VpnUser(
        email=email,
        passcode_hash=get_password_hash(passcode),
        is_active=active,
    )
    db.add(user)
    db.commit()
    return user


def test_portal_login_success_is_audited(app_client, db):
    from backend.app.models import SystemLog

    user = _create_portal_user(db)

    r = app_client.post("/api/portal/login", json={
        "email": user.email,
        "passcode": "portal-pass-123",
    })

    assert r.status_code == 200, r.text
    log = db.query(SystemLog).filter(
        SystemLog.event_type == "PORTAL_LOGIN",
        SystemLog.actor == user.email,
    ).order_by(SystemLog.id.desc()).first()
    assert log is not None
    assert log.severity == "INFO"


def test_portal_login_failure_is_audited_without_changing_response(app_client, db):
    from backend.app.models import SystemLog

    user = _create_portal_user(db, email="portal-audit-fail@test.com")

    r = app_client.post("/api/portal/login", json={
        "email": user.email,
        "passcode": "wrong-pass",
    })

    assert r.status_code == 401, r.text
    assert r.json()["detail"] == "E-posta veya geçiş kodu hatalı"
    log = db.query(SystemLog).filter(
        SystemLog.event_type == "PORTAL_LOGIN_FAIL",
        SystemLog.actor == user.email,
    ).order_by(SystemLog.id.desc()).first()
    assert log is not None
    assert log.severity == "WARNING"
