"""Round-7 review fixes.

1. A password-reset link resets the account it was issued for, never another
   account that later took the same username; a rename voids it.
2. The VPN policy also guards the server itself (input hook), not only
   forwarded traffic.
3. Killing a device that has no live session is not a failure, so deleting an
   offline device does not quarantine its IP.
4. A DNS change whose push-routes write fails changes nothing; a failed
   firewall apply puts the file back.
5. After SIGHUP, the old process answering `pid` is not proof of a reload.
6. TOTP codes are single-use.
7. A totp_pending token dies with a password change.
"""
import time

import pyotp

from backend.app.auth import create_reset_token
from backend.app.models import AdminUser, SystemSetting
from backend.app.services import device_lifecycle, ip_pool, nft_manager, openvpn_manager
from backend.tests.test_2fa import _enable_2fa_and_remember, _login, _make_admin


# ── 1. reset link bound to the account ────────────────────────────────────────

def test_reset_link_does_not_reach_a_new_account_with_the_old_name(app_client, admin_headers, db):
    _make_admin(app_client, admin_headers, "rst_orig")
    token = create_reset_token("rst_orig", db)
    orig = db.query(AdminUser).filter(AdminUser.username == "rst_orig").first()

    # The owner renames; someone else is then created under the old name.
    orig.username = "rst_orig2"
    orig.token_version += 1  # what /change-username does
    db.commit()
    _make_admin(app_client, admin_headers, "rst_orig")
    newcomer = db.query(AdminUser).filter(AdminUser.username == "rst_orig").first()
    before = newcomer.password_hash

    r = app_client.post("/api/admin/reset-password",
                        json={"token": token, "new_password": "takeover123"})
    assert r.status_code == 400, r.text
    db.expire_all()
    assert db.get(AdminUser, newcomer.id).password_hash == before


def test_rename_voids_an_outstanding_reset_link(app_client, admin_headers, db):
    _make_admin(app_client, admin_headers, "rst_rename")
    h = {"Authorization": f"Bearer {_enable_2fa_and_remember(app_client, 'rst_rename')['access']}"}
    token = create_reset_token("rst_rename", db)
    r = app_client.post("/api/admin/change-username", headers=h,
                        json={"current_password": "pw12345678", "new_username": "rst_renamed"})
    assert r.status_code == 200, r.text

    r = app_client.post("/api/admin/reset-password",
                        json={"token": token, "new_password": "newpass123"})
    assert r.status_code == 400, r.text


def test_reset_link_still_works_for_its_own_account(app_client, admin_headers, db):
    _make_admin(app_client, admin_headers, "rst_ok")
    token = create_reset_token("rst_ok", db)
    r = app_client.post("/api/admin/reset-password",
                        json={"token": token, "new_password": "newpass123"})
    assert r.status_code == 200, r.text
    assert _login(app_client, "rst_ok", "newpass123").status_code == 200


# ── 2. input hook ─────────────────────────────────────────────────────────────

def test_policy_also_guards_traffic_to_the_server_itself(app_client, admin_headers, db):
    g = app_client.post("/api/groups", json={"name": "HostGrp"}, headers=admin_headers).json()
    app_client.post("/api/groups/rules", headers=admin_headers,
                    json={"group_id": g["id"], "target_network": "10.66.0.0/16", "action": "ALLOW"})
    script = nft_manager.build_ruleset(db)

    def chain(name):
        body = script.split(f"\tchain {name} {{\n", 1)[1].split("\n\t}", 1)[0].splitlines()
        return body[1:]  # without the `type filter hook ...` line

    assert "type filter hook input priority filter; policy accept;" in script
    assert chain("input") == chain("forward")
    assert any("reject" in line for line in chain("input"))

    _, counts = nft_manager._expected_state(db)
    assert counts["input"] == counts["forward"] == len(chain("forward"))


def test_emergency_lockdown_covers_the_input_hook(monkeypatch):
    seen = {}
    monkeypatch.setattr(nft_manager, "run_nft_file",
                        lambda script, label: seen.setdefault("script", script) and True)
    nft_manager.apply_emergency_lockdown()
    assert "hook input" in seen["script"] and "hook forward" in seen["script"]


# ── 3. kill of an offline device ──────────────────────────────────────────────

def test_kill_of_a_device_with_no_session_is_not_a_failure(monkeypatch):
    import backend.app.config as cfg
    monkeypatch.setattr(cfg.settings, "ENV_MODE", "PRODUCTION")
    monkeypatch.setattr(openvpn_manager, "_management_command",
                        lambda cmd, timeout=None: "ERROR: common name 'offline_dev' not found\r\n")
    assert openvpn_manager.disconnect_client("offline_dev") is True

    monkeypatch.setattr(openvpn_manager, "remove_ccd_file", lambda name: True)
    device_lifecycle._teardown_session("offline_dev", freed_ip="10.99.0.77")
    assert "10.99.0.77" not in ip_pool._quarantined()


def test_unreachable_management_still_quarantines(monkeypatch):
    import backend.app.config as cfg
    monkeypatch.setattr(cfg.settings, "ENV_MODE", "PRODUCTION")
    monkeypatch.setattr(openvpn_manager, "_management_command", lambda cmd, timeout=None: None)
    monkeypatch.setattr(openvpn_manager, "remove_ccd_file", lambda name: True)
    try:
        device_lifecycle._teardown_session("gone_dev", freed_ip="10.99.0.78")
        assert "10.99.0.78" in ip_pool._quarantined()
    finally:
        ip_pool._quarantine.pop("10.99.0.78", None)


# ── 4. DNS change ordering ────────────────────────────────────────────────────

def _stored_dns(db):
    db.expire_all()
    row = db.query(SystemSetting).filter(SystemSetting.key == "vpn_dns_servers").first()
    return row.value if row else ""


def test_dns_change_with_failed_file_write_changes_nothing(monkeypatch, app_client, admin_headers, db):
    from backend.app.routers import settings as settings_router
    app_client.put("/api/settings", headers=admin_headers, json={"vpn_dns_servers": "10.20.30.15"})

    rebuilds = []
    monkeypatch.setattr(settings_router, "write_push_routes_file", lambda routes, dns: False)
    monkeypatch.setattr(settings_router, "signal_sighup", lambda: True)
    monkeypatch.setattr(nft_manager, "rebuild_firewall", lambda d: rebuilds.append(1) or True)

    r = app_client.put("/api/settings", headers=admin_headers, json={"vpn_dns_servers": "10.20.30.99"})
    assert r.status_code == 502, r.text
    assert rebuilds == []  # nft never moved to the new servers
    assert _stored_dns(db) == "10.20.30.15"


def test_dns_change_with_failed_firewall_restores_the_file(monkeypatch, app_client, admin_headers, db):
    from backend.app.routers import settings as settings_router
    app_client.put("/api/settings", headers=admin_headers, json={"vpn_dns_servers": "10.20.30.15"})

    writes, sighups = [], []
    monkeypatch.setattr(settings_router, "write_push_routes_file",
                        lambda routes, dns: writes.append(dns) is None)
    monkeypatch.setattr(settings_router, "signal_sighup", lambda: sighups.append(1) or True)
    monkeypatch.setattr(nft_manager, "rebuild_firewall", lambda d: False)

    r = app_client.put("/api/settings", headers=admin_headers, json={"vpn_dns_servers": "10.20.30.99"})
    assert r.status_code == 502, r.text
    assert writes == [["10.20.30.99"], ["10.20.30.15"]]
    assert sighups == []
    assert _stored_dns(db) == "10.20.30.15"


# ── 5. SIGHUP reload confirmation ─────────────────────────────────────────────

def _sighup_with(monkeypatch, pids, timeout=0.6, settle=None):
    """pids: answers to successive `pid` calls (None = no answer), last repeats."""
    import backend.app.config as cfg
    monkeypatch.setattr(cfg.settings, "ENV_MODE", "PRODUCTION")
    monkeypatch.setattr(openvpn_manager, "_SIGHUP_RECOVERY_TIMEOUT", timeout)
    monkeypatch.setattr(openvpn_manager, "_SIGHUP_RECOVERY_POLL", 0.02)
    if settle is not None:
        monkeypatch.setattr(openvpn_manager, "_SIGHUP_SETTLE_SECONDS", settle)
    queue = list(pids)

    def fake(cmd, timeout=None):
        if cmd.startswith("signal"):
            return "SUCCESS: signal SIGHUP thrown"
        pid = queue.pop(0) if len(queue) > 1 else queue[0]
        return None if pid is None else f"SUCCESS: pid={pid}"

    monkeypatch.setattr(openvpn_manager, "_management_command", fake)
    return openvpn_manager.signal_sighup()


def test_old_process_answering_then_dying_is_a_failed_reload(monkeypatch):
    # before the signal, right after it (old process), then nothing
    assert _sighup_with(monkeypatch, [100, 100, None]) is False


def test_new_pid_is_a_successful_reload(monkeypatch):
    assert _sighup_with(monkeypatch, [100, 100, 200]) is True


def test_same_pid_past_the_settle_time_is_an_in_place_reload(monkeypatch):
    assert _sighup_with(monkeypatch, [100], timeout=1.0, settle=0.1) is True


# ── 6. single-use TOTP ────────────────────────────────────────────────────────

def test_totp_code_cannot_be_replayed_for_a_second_session(app_client, admin_headers):
    _make_admin(app_client, admin_headers, "otp_replay")
    secret = _enable_2fa_and_remember(app_client, "otp_replay")["secret"]
    used = pyotp.TOTP(secret).now()  # spent by the login inside the helper

    partial = _login(app_client, "otp_replay").json()["partial_token"]
    r = app_client.post("/api/admin/totp/verify-login",
                        json={"partial_token": partial, "totp_code": used})
    assert r.status_code == 401, r.text

    nxt = pyotp.TOTP(secret).at(time.time() + 30)
    r = app_client.post("/api/admin/totp/verify-login",
                        json={"partial_token": partial, "totp_code": nxt})
    assert r.status_code == 200, r.text


def test_totp_disable_rejects_a_spent_code(app_client, admin_headers):
    _make_admin(app_client, admin_headers, "otp_disable")
    remembered = _enable_2fa_and_remember(app_client, "otp_disable")
    spent = pyotp.TOTP(remembered["secret"]).now()
    r = app_client.post("/api/admin/totp/disable",
                        headers={"Authorization": f"Bearer {remembered['access']}"},
                        json={"totp_code": spent})
    assert r.status_code == 400, r.text


# ── 7. partial token and password change ──────────────────────────────────────

def test_partial_token_dies_with_a_password_change(app_client, admin_headers):
    _make_admin(app_client, admin_headers, "otp_partial")
    remembered = _enable_2fa_and_remember(app_client, "otp_partial")
    partial = _login(app_client, "otp_partial").json()["partial_token"]

    r = app_client.post("/api/admin/change-password",
                        headers={"Authorization": f"Bearer {remembered['access']}"},
                        json={"current_password": "pw12345678", "new_password": "pw87654321"})
    assert r.status_code == 200, r.text

    nxt = pyotp.TOTP(remembered["secret"]).at(time.time() + 30)
    r = app_client.post("/api/admin/totp/verify-login",
                        json={"partial_token": partial, "totp_code": nxt})
    assert r.status_code == 401, r.text
