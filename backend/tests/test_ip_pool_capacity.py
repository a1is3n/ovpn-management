"""VPN IP pool capacity — exhaustion handling and the early warning.

An empty pool stops device creation dead. It used to surface as a bare 500
(`allocate_next_ip` raised ValueError and nobody caught it), and nothing warned
beforehand, so the first sign would have been an admin unable to add a device
with no explanation.
"""
import datetime
import itertools

import pytest

from backend.app.config import settings
from backend.app.services import ip_pool, stats_poller

_seq = itertools.count(1)
# The test DB is session-scoped and device rows persist across tests, so each
# test that fills a pool needs a subnet of its own — a shared one would already
# be full by the second test.
_net_seq = itertools.count(10)


@pytest.fixture
def tiny_pool(monkeypatch):
    """Shrink OPENVPN_SUBNET so the pool can actually be filled in a test.

    /30 → hosts .1 and .2; the first is the gateway, leaving exactly one
    assignable address.
    """
    subnet = f"10.99.{next(_net_seq)}.0/30"
    monkeypatch.setattr(settings, "OPENVPN_SUBNET", subnet)
    return subnet


def _user(app_client, admin_headers):
    r = app_client.post("/api/users", headers=admin_headers,
                        json={"email": f"pool-{next(_seq)}@test.com"})
    assert r.status_code == 201, r.text
    return r.json()


def _add_device(app_client, admin_headers, user_id, name):
    return app_client.post(f"/api/users/{user_id}/devices", headers=admin_headers,
                           json={"name": name})


def test_exhausted_pool_answers_409_with_an_actionable_message(app_client, admin_headers, tiny_pool):
    user = _user(app_client, admin_headers)
    assert _add_device(app_client, admin_headers, user["id"], "First").status_code == 201

    over = _add_device(app_client, admin_headers, user["id"], "NoAddressLeft")
    assert over.status_code == 409, over.text
    detail = over.json()["detail"]
    assert "havuzu doldu" in detail
    assert tiny_pool in detail
    # The message has to name the fix, because the obvious guess is wrong.
    assert "SİLEREK" in detail


def test_deactivating_a_device_does_not_free_its_ip(app_client, admin_headers, tiny_pool):
    """The reclaim trap: a passive device still owns its address.

    `allocate_next_ip` looks at every device row, with no is_active filter — so
    switching old profiles off buys no capacity. Only deletion does.
    """
    user = _user(app_client, admin_headers)
    created = _add_device(app_client, admin_headers, user["id"], "Parked")
    assert created.status_code == 201
    device_id = created.json()["id"]

    off = app_client.patch(f"/api/users/{user['id']}/devices/{device_id}/toggle",
                           headers=admin_headers)
    assert off.status_code == 200, off.text
    assert off.json()["is_active"] is False

    assert _add_device(app_client, admin_headers, user["id"], "StillBlocked").status_code == 409

    # Deleting it does free the address.
    assert app_client.delete(f"/api/users/{user['id']}/devices/{device_id}",
                             headers=admin_headers).status_code == 200
    assert _add_device(app_client, admin_headers, user["id"], "NowFits").status_code == 201


def test_pool_usage_counts_only_assignable_addresses(app_client, admin_headers, db, monkeypatch):
    # /29 → hosts .1–.6, gateway reserved → 5 assignable.
    subnet = f"10.99.{next(_net_seq)}.0/29"
    monkeypatch.setattr(settings, "OPENVPN_SUBNET", subnet)
    user = _user(app_client, admin_headers)
    for i in range(2):
        assert _add_device(app_client, admin_headers, user["id"], f"D{i}").status_code == 201

    usage = ip_pool.pool_usage(db)
    assert usage["subnet"] == subnet
    assert usage["total"] == 5
    assert usage["used"] == 2
    assert usage["free"] == 3
    assert usage["percent"] == 40.0
    assert usage["warn"] is False


def test_ip_pool_endpoint_reports_the_server_side_threshold(app_client, admin_headers):
    r = app_client.get("/api/connections/ip-pool", headers=admin_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert set(body) == {"subnet", "total", "used", "free", "percent",
                         "threshold_percent", "warn"}
    assert body["threshold_percent"] == settings.IP_POOL_ALERT_PERCENT
    assert body["used"] + body["free"] == body["total"]
    assert body["warn"] == (body["percent"] >= settings.IP_POOL_ALERT_PERCENT)


def test_ip_pool_endpoint_requires_auth(app_client):
    assert app_client.get("/api/connections/ip-pool").status_code == 401


@pytest.fixture
def pool_events(monkeypatch):
    captured = []
    monkeypatch.setattr(stats_poller, "log_event",
                        lambda event_type, severity="INFO", **kw: captured.append(
                            {"type": event_type, "severity": severity, **kw}))
    monkeypatch.setattr(stats_poller.syslog_feed, "send", lambda *a, **k: None)
    stats_poller._last_pool_alert = None
    yield captured
    stats_poller._last_pool_alert = None


def _usage(percent, **extra):
    base = {"subnet": "10.9.0.0/24", "total": 253, "used": int(253 * percent / 100),
            "percent": percent, "threshold_percent": settings.IP_POOL_ALERT_PERCENT,
            "warn": percent >= settings.IP_POOL_ALERT_PERCENT}
    base["free"] = base["total"] - base["used"]
    base.update(extra)
    return base


def test_warns_once_when_the_pool_passes_the_threshold(pool_events, monkeypatch):
    monkeypatch.setattr(ip_pool, "pool_usage", lambda db: _usage(85.0))
    stats_poller.check_ip_pool()
    stats_poller.check_ip_pool()  # same cooldown window — must stay quiet

    warnings = [e for e in pool_events if e["type"] == "IP_POOL_LOW"]
    assert len(warnings) == 1
    assert warnings[0]["severity"] == "WARNING"
    assert "10.9.0.0/24" in warnings[0]["details"]


def test_quiet_below_the_threshold(pool_events, monkeypatch):
    monkeypatch.setattr(ip_pool, "pool_usage", lambda db: _usage(50.0))
    stats_poller.check_ip_pool()
    assert [e for e in pool_events if e["type"] == "IP_POOL_LOW"] == []


def test_cooldown_expiry_warns_again(pool_events, monkeypatch):
    monkeypatch.setattr(ip_pool, "pool_usage", lambda db: _usage(90.0))
    stats_poller.check_ip_pool()
    stats_poller._last_pool_alert = (
        datetime.datetime.utcnow()
        - datetime.timedelta(hours=settings.IP_POOL_ALERT_COOLDOWN_HOURS + 1)
    )
    stats_poller.check_ip_pool()
    assert len([e for e in pool_events if e["type"] == "IP_POOL_LOW"]) == 2


def test_dropping_below_the_threshold_rearms_the_warning(pool_events, monkeypatch):
    """Freeing addresses and filling them again has to warn afresh — otherwise
    one warning a day silences the second time it matters."""
    monkeypatch.setattr(ip_pool, "pool_usage", lambda db: _usage(85.0))
    stats_poller.check_ip_pool()
    assert stats_poller._last_pool_alert is not None

    monkeypatch.setattr(ip_pool, "pool_usage", lambda db: _usage(40.0))
    stats_poller.check_ip_pool()
    assert stats_poller._last_pool_alert is None

    monkeypatch.setattr(ip_pool, "pool_usage", lambda db: _usage(85.0))
    stats_poller.check_ip_pool()
    assert len([e for e in pool_events if e["type"] == "IP_POOL_LOW"]) == 2


def test_pool_check_never_raises(pool_events, monkeypatch):
    """It runs inside the poller loop; a failure here must not kill polling."""
    def boom(db):
        raise RuntimeError("db gone")
    monkeypatch.setattr(ip_pool, "pool_usage", boom)
    stats_poller.check_ip_pool()  # swallowed
    assert [e for e in pool_events if e["type"] == "IP_POOL_LOW"] == []
