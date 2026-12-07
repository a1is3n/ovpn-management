"""Round-6 audit fixes.

1. A new admin password over bcrypt's 72-byte limit is a clear 400, not a 500
   (bcrypt 5 raises instead of truncating; Turkish letters are 2 bytes each).
2. VPN user e-mail addresses are case-insensitive: stored lower-case, so a
   differently typed address neither creates a second account nor fails login.
3. Reset mails go out after the response through their own DB session; a
   failure there is logged, never raised.
"""
from backend.app.auth import new_password_problem
from backend.app.models import VpnUser


# ── 1. password byte limit ───────────────────────────────────────────────────

def test_password_problem_counts_bytes_not_characters():
    assert new_password_problem("kisa") is not None
    assert new_password_problem("a" * 72) is None
    assert "72 bayt" in new_password_problem("a" * 73)
    # 40 characters, 80 bytes: passes a character check, breaks bcrypt.
    assert "72 bayt" in new_password_problem("ş" * 40)


def test_overlong_admin_password_is_400_not_500(app_client, admin_headers):
    r = app_client.post("/api/admin/users", headers=admin_headers, json={
        "username": "uzunparola", "password": "ş" * 40, "role": "admin",
    })
    assert r.status_code == 400, r.text
    assert "72 bayt" in r.json()["detail"]


# ── 2. case-insensitive VPN user e-mail ──────────────────────────────────────

def test_vpn_user_email_is_case_insensitive(app_client, admin_headers, db):
    created = app_client.post("/api/users", headers=admin_headers, json={"email": "Mixed.Case@Test.com"})
    assert created.status_code == 201, created.text
    assert created.json()["email"] == "mixed.case@test.com"
    code = created.json()["one_time_passcode"]

    dup = app_client.post("/api/users", headers=admin_headers, json={"email": "mixed.case@test.com"})
    assert dup.status_code == 400, dup.text
    assert db.query(VpnUser).filter(VpnUser.email.ilike("mixed.case@test.com")).count() == 1

    login = app_client.post("/api/portal/login", json={"email": "MIXED.case@TEST.com", "passcode": code})
    assert login.status_code == 200, login.text


# ── 3. background mail ───────────────────────────────────────────────────────

def test_background_mail_uses_own_session_and_swallows_errors():
    from backend.app.services import mail_service
    seen = {}

    def ok(db, *args):
        seen["db_open"] = db.is_active
        seen["args"] = args

    mail_service.send_in_background(ok, "a@test.com", "https://x")
    assert seen == {"db_open": True, "args": ("a@test.com", "https://x")}

    def boom(db, *args):
        raise RuntimeError("smtp down")

    mail_service.send_in_background(boom, "a@test.com")  # must not raise
