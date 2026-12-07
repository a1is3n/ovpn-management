"""Regression guards for DNS settings touching the (now atomic) firewall."""

from backend.app.services import nft_manager


def test_dns_settings_reject_invalid_ip(app_client, admin_headers):
    r = app_client.put(
        "/api/settings",
        headers=admin_headers,
        json={"vpn_dns_servers": "1.1.1.1, not-an-ip"},
    )
    assert r.status_code == 400


def test_dns_firewall_failure_rolls_back_setting(monkeypatch, app_client, admin_headers):
    before = app_client.get("/api/settings", headers=admin_headers).json()["vpn_dns_servers"]

    monkeypatch.setattr(nft_manager, "rebuild_firewall", lambda db: False)

    r = app_client.put(
        "/api/settings",
        headers=admin_headers,
        json={"vpn_dns_servers": "9.9.9.9"},
    )
    assert r.status_code == 502

    after = app_client.get("/api/settings", headers=admin_headers).json()["vpn_dns_servers"]
    assert after == before


def test_dns_settings_are_normalized(app_client, admin_headers):
    r = app_client.put(
        "/api/settings",
        headers=admin_headers,
        json={"vpn_dns_servers": " 1.1.1.1 , 8.8.8.8 "},
    )
    assert r.status_code == 200, r.text

    settings = app_client.get("/api/settings", headers=admin_headers).json()
    assert settings["vpn_dns_servers"] == "1.1.1.1, 8.8.8.8"


def test_openvpn_client_settings_reject_injection_values(app_client, admin_headers):
    bad_payloads = [
        {"openvpn_endpoint": "203.0.113.10\nremote evil 443"},
        {"openvpn_endpoint": "https://vpn.example.com"},
        {"openvpn_port": "1194\npull-filter accept"},
        {"openvpn_port": "70000"},
        {"openvpn_proto": "udp\nremote evil 443"},
        {"openvpn_proto": "icmp"},
        {"portal_url": "https://panel.example.com\nBCC: attacker@example.com"},
        {"portal_url": "https://panel.example.com/path with spaces"},
        {"portal_url": "https://panel.example.com/\" onclick=\"alert(1)"},
        {"portal_url": "https://panel.example.com/<script>"},
        {"portal_url": "panel.example.com"},
        {"smtp_port": "not-a-port"},
        {"smtp_port": "0"},
        {"smtp_port": "65536"},
        {"smtp_port": "587\nBCC: attacker@example.com"},
    ]

    for payload in bad_payloads:
        r = app_client.put("/api/settings", headers=admin_headers, json=payload)
        assert r.status_code == 400, payload


def test_openvpn_client_settings_are_normalized(app_client, admin_headers):
    r = app_client.put(
        "/api/settings",
        headers=admin_headers,
        json={
            "openvpn_endpoint": " vpn.example.com ",
            "openvpn_port": " 443 ",
            "openvpn_proto": " TCP ",
            "portal_url": " https://panel.example.com/portal ",
            "smtp_port": " 465 ",
        },
    )
    assert r.status_code == 200, r.text

    settings = app_client.get("/api/settings", headers=admin_headers).json()
    assert settings["openvpn_endpoint"] == "vpn.example.com"
    assert settings["openvpn_port"] == "443"
    assert settings["openvpn_proto"] == "tcp"
    assert settings["portal_url"] == "https://panel.example.com/portal"
    assert settings["smtp_port"] == "465"


def test_stale_invalid_smtp_port_does_not_break_configuration_check(db):
    from backend.app.models import SystemSetting
    from backend.app.services import mail_service

    row = db.query(SystemSetting).filter(SystemSetting.key == "smtp_port").first()
    previous = row.value if row else None
    if row:
        row.value = "not-a-port"
    else:
        row = SystemSetting(key="smtp_port", value="not-a-port")
        db.add(row)
    db.commit()

    try:
        assert mail_service.is_smtp_configured(db) is False
    finally:
        if previous is None:
            db.delete(row)
        else:
            row.value = previous
        db.commit()


def _seed_server_crypto(db):
    """Seed CA cert + TLS-auth key so generate_ovpn_config can build a profile
    (it now refuses to emit a .ovpn when this material is missing — see C6)."""
    from backend.app.models import SystemSetting
    for key, value in (("openvpn_ca_cert", "-----BEGIN CERTIFICATE-----\nVEVTVA==\n-----END CERTIFICATE-----"),
                       ("openvpn_tls_auth_key", "-----BEGIN OpenVPN Static key V1-----\n0123456789abcdef\n-----END OpenVPN Static key V1-----")):
        row = db.query(SystemSetting).filter(SystemSetting.key == key).first()
        if row:
            row.value = value
        else:
            db.add(SystemSetting(key=key, value=value))
    db.commit()


def test_generate_ovpn_config_ignores_stale_invalid_client_settings(db):
    from backend.app.models import SystemSetting, VpnDevice, VpnUser
    from backend.app.services.client_config import generate_ovpn_config

    _seed_server_crypto(db)
    stale = {
        "openvpn_endpoint": "203.0.113.10\nremote evil 443",
        "openvpn_port": "1194\npull-filter accept",
        "openvpn_proto": "udp\nremote evil 443",
    }
    for key, value in stale.items():
        row = db.query(SystemSetting).filter(SystemSetting.key == key).first()
        if row:
            row.value = value
        else:
            db.add(SystemSetting(key=key, value=value))
    db.commit()

    config = generate_ovpn_config(
        VpnDevice(name="SafeDevice", device_username="safe_user"),
        VpnUser(email="safe@example.com"),
        db,
    )

    assert "remote VPN_SERVER_IP 1194" in config
    assert "proto udp" in config
    assert "remote evil" not in config
    assert "pull-filter" not in config


def test_stale_invalid_dns_setting_does_not_reach_nft_or_ovpn(db, monkeypatch):
    from backend.app.models import SystemSetting, VpnDevice, VpnUser
    from backend.app.services import openvpn_manager
    from backend.app.services.client_config import generate_ovpn_config

    _seed_server_crypto(db)
    row = db.query(SystemSetting).filter(SystemSetting.key == "vpn_dns_servers").first()
    previous = row.value if row else None
    if row:
        row.value = "1.1.1.1\npush route evil, 8.8.8.8"
    else:
        row = SystemSetting(key="vpn_dns_servers", value="1.1.1.1\npush route evil, 8.8.8.8")
        db.add(row)
    db.commit()

    try:
        ruleset = nft_manager.build_ruleset(db)
        config = generate_ovpn_config(
            VpnDevice(name="DnsSafe", device_username="dns_safe"),
            VpnUser(email="dns-safe@example.com"),
            db,
        )

        assert "push route evil" not in ruleset
        assert "push route evil" not in config
        assert "ip daddr 1.1.1.1 accept" in ruleset
        assert "ip daddr 8.8.8.8 accept" in ruleset
        # DNS is pushed, not baked into the profile — the injection surface
        # moved to push-routes.conf, so check it there.
        assert "dhcp-option DNS" not in config
        pushed = []
        monkeypatch.setattr(openvpn_manager, "write_push_routes_file",
                            lambda routes, dns: pushed.append((routes, dns)) is None or True)
        openvpn_manager.sync_push_routes_file(db)
        assert pushed == [(openvpn_manager.get_static_routes(db), ["1.1.1.1", "8.8.8.8"])]
    finally:
        if previous is None:
            db.delete(row)
        else:
            row.value = previous
        db.commit()


# ── G2: unconfigured endpoint is surfaced, not silently shipped ───────────────

def test_endpoint_configured_flag_and_ovpn_warning(db):
    """When no real endpoint is set the generated .ovpn keeps the placeholder but
    carries a visible warning, and endpoint_configured() reports False; setting a
    real endpoint clears both."""
    from backend.app.models import SystemSetting, VpnDevice, VpnUser
    from backend.app.services import openvpn_manager, client_config

    _seed_server_crypto(db)
    row = db.query(SystemSetting).filter(SystemSetting.key == "openvpn_endpoint").first()
    previous = row.value if row else None

    def _set_endpoint(value):
        existing = db.query(SystemSetting).filter(SystemSetting.key == "openvpn_endpoint").first()
        if value is None:
            if existing:
                db.delete(existing)
        elif existing:
            existing.value = value
        else:
            db.add(SystemSetting(key="openvpn_endpoint", value=value))
        db.commit()

    try:
        # Unconfigured → placeholder + warning header.
        _set_endpoint(None)
        assert client_config.endpoint_configured(db) is False
        cfg = client_config.generate_ovpn_config(
            VpnDevice(name="EpDev", device_username="ep_dev"),
            VpnUser(email="ep@test.com"), db,
        )
        assert "remote VPN_SERVER_IP" in cfg
        assert "UYARI" in cfg

        # Real endpoint → configured, no warning.
        _set_endpoint("203.0.113.10")
        assert client_config.endpoint_configured(db) is True
        cfg2 = client_config.generate_ovpn_config(
            VpnDevice(name="EpDev2", device_username="ep_dev2"),
            VpnUser(email="ep2@test.com"), db,
        )
        assert "remote 203.0.113.10" in cfg2
        assert "UYARI" not in cfg2
    finally:
        _set_endpoint(previous)


# ── B3: SIGHUP after a route change must not false-flag management degraded ────

def test_sighup_empty_reply_is_not_degraded(monkeypatch):
    """OpenVPN tears down the mgmt socket during reload, so an empty/truncated
    reply to `signal SIGHUP` is expected — signal_sighup must treat it as success
    and NOT mark management degraded. Only an explicit ERROR: line is a failure."""
    from backend.app.config import settings as cfg
    from backend.app.services import openvpn_manager, client_config

    monkeypatch.setattr(cfg, "ENV_MODE", "PRODUCTION")
    openvpn_manager.clear_management_degraded()

    # Socket closed before any SUCCESS line → empty response.
    monkeypatch.setattr(openvpn_manager, "_management_command", lambda *a, **k: "")
    assert openvpn_manager.signal_sighup() is True
    assert openvpn_manager.is_management_degraded() is False

    # Explicit rejection → failure + degraded.
    monkeypatch.setattr(openvpn_manager, "_management_command",
                        lambda *a, **k: "ERROR: command not understood\r\n")
    assert openvpn_manager.signal_sighup() is False
    assert openvpn_manager.is_management_degraded() is True
    openvpn_manager.clear_management_degraded()


def test_dns_change_is_pushed_to_every_client(monkeypatch, app_client, admin_headers):
    """Changing the DNS servers must reach already-installed profiles.

    It used to reach only the firewall and newly generated .ovpn files, so the
    clients already in the field kept asking the previous servers — which the same change
    had just stopped allowing through the firewall.
    """
    from backend.app.routers import settings as settings_router

    calls = {"write": [], "sighup": 0}
    monkeypatch.setattr(settings_router, "write_push_routes_file",
                        lambda routes, dns: calls["write"].append(dns) is None or True)
    monkeypatch.setattr(settings_router, "signal_sighup",
                        lambda: calls.__setitem__("sighup", calls["sighup"] + 1) or True)

    r = app_client.put("/api/settings", headers=admin_headers,
                       json={"vpn_dns_servers": "10.20.30.15, 10.20.30.16"})

    assert r.status_code == 200, r.text
    assert calls["write"] == [["10.20.30.15", "10.20.30.16"]]
    assert calls["sighup"] == 1


def test_unchanged_dns_does_not_reconnect_everyone(monkeypatch, app_client, admin_headers):
    """The settings form resubmits every field; a no-op save must not SIGHUP."""
    from backend.app.routers import settings as settings_router

    app_client.put("/api/settings", headers=admin_headers,
                   json={"vpn_dns_servers": "10.20.30.15, 10.20.30.16"})

    calls = {"sighup": 0}
    monkeypatch.setattr(settings_router, "write_push_routes_file", lambda routes, dns: True)
    monkeypatch.setattr(settings_router, "signal_sighup",
                        lambda: calls.__setitem__("sighup", calls["sighup"] + 1) or True)

    r = app_client.put("/api/settings", headers=admin_headers,
                       json={"vpn_dns_servers": "10.20.30.15, 10.20.30.16"})

    assert r.status_code == 200, r.text
    assert calls["sighup"] == 0


def test_push_file_carries_routes_then_dns(monkeypatch, tmp_path):
    """Both live in one file; routes first, then DNS, one push directive each."""
    import backend.app.config as cfg
    from backend.app.services import openvpn_manager

    path = tmp_path / "push-routes.conf"
    monkeypatch.setattr(cfg.settings, "ENV_MODE", "PRODUCTION")
    monkeypatch.setattr(cfg.settings, "OPENVPN_PUSH_ROUTES_FILE", str(path))

    assert openvpn_manager.write_push_routes_file(
        ["10.20.0.0 255.255.0.0"], ["10.20.30.15", "10.20.30.16"])

    assert path.read_text() == (
        'push "route 10.20.0.0 255.255.0.0"\n'
        'push "dhcp-option DNS 10.20.30.15"\n'
        'push "dhcp-option DNS 10.20.30.16"\n'
    )


def test_sighup_reports_failure_when_openvpn_does_not_come_back(monkeypatch):
    """Delivering the signal is not the same as surviving it.

    SIGHUP is not an in-place reload: OpenVPN re-reads its config after having
    dropped privileges, cannot open the root-owned keys, exits, and systemd
    restarts it. It normally returns within ~5s — but if it does not, the panel
    must say so instead of reporting a clean reload over a dead VPN.
    """
    import backend.app.config as cfg
    from backend.app.services import openvpn_manager

    monkeypatch.setattr(cfg.settings, "ENV_MODE", "PRODUCTION")
    monkeypatch.setattr(openvpn_manager, "_SIGHUP_RECOVERY_TIMEOUT", 0.3)
    monkeypatch.setattr(openvpn_manager, "_SIGHUP_RECOVERY_POLL", 0.1)
    # The signal lands; nothing answers afterwards.
    monkeypatch.setattr(openvpn_manager, "_management_command",
                        lambda cmd, timeout=None: "SUCCESS: signal SIGHUP thrown"
                        if cmd.startswith("signal") else None)

    assert openvpn_manager.signal_sighup() is False
    assert openvpn_manager._management_degraded


def test_sighup_succeeds_once_openvpn_answers_again(monkeypatch):
    import backend.app.config as cfg
    from backend.app.services import openvpn_manager

    monkeypatch.setattr(cfg.settings, "ENV_MODE", "PRODUCTION")
    monkeypatch.setattr(openvpn_manager, "_SIGHUP_RECOVERY_TIMEOUT", 2.0)
    monkeypatch.setattr(openvpn_manager, "_SIGHUP_RECOVERY_POLL", 0.05)
    state = {"down": 3}  # silent for the first few polls, as during the restart

    def fake(cmd, timeout=None):
        if cmd.startswith("signal"):
            return "SUCCESS: signal SIGHUP thrown"
        if state["down"] > 0:
            state["down"] -= 1
            return None
        return "SUCCESS: pid=123"

    monkeypatch.setattr(openvpn_manager, "_management_command", fake)

    assert openvpn_manager.signal_sighup() is True
    assert not openvpn_manager._management_degraded
