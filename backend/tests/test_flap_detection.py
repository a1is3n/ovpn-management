"""Reconnect-storm warning.

Loading one .ovpn profile onto two machines makes them kick each other every
couple of minutes, hundreds of times a day. OpenVPN says
nothing — the losing side is simply dropped — so the panel watches the pattern.
"""
import datetime

import pytest

from backend.app.config import settings
from backend.app.services import stats_poller


class _Dev:
    device_username = "fleet_site_a"
    name = "Site-A"

    class user:
        email = "fleet@example.com"


@pytest.fixture
def events(monkeypatch):
    captured = []
    monkeypatch.setattr(stats_poller, "log_event",
                        lambda event_type, severity="INFO", **kw: captured.append(
                            {"type": event_type, "severity": severity, **kw}))
    monkeypatch.setattr(stats_poller.syslog_feed, "send", lambda *a, **k: None)
    stats_poller._reconnects.clear()
    stats_poller._flap_alerted.clear()
    yield captured
    stats_poller._reconnects.clear()
    stats_poller._flap_alerted.clear()


def _reconnect_times(n, start, step_seconds):
    return [start + datetime.timedelta(seconds=i * step_seconds) for i in range(n)]


def test_warns_once_when_a_device_flaps(events):
    start = datetime.datetime(2026, 10, 14, 13, 0, 0)
    for moment in _reconnect_times(settings.RECONNECT_ALERT_COUNT, start, 120):
        stats_poller._note_reconnect(_Dev(), moment)

    warnings = [e for e in events if e["type"] == "VPN_FLAPPING"]
    assert len(warnings) == 1
    assert warnings[0]["severity"] == "WARNING"
    assert warnings[0]["device_name"] == "Site-A"
    assert "fleet_site_a" in warnings[0]["details"]


def test_quiet_below_the_threshold(events):
    start = datetime.datetime(2026, 10, 14, 13, 0, 0)
    for moment in _reconnect_times(settings.RECONNECT_ALERT_COUNT - 1, start, 120):
        stats_poller._note_reconnect(_Dev(), moment)
    assert [e for e in events if e["type"] == "VPN_FLAPPING"] == []


def test_normal_reconnects_spread_over_the_day_do_not_warn(events):
    start = datetime.datetime(2026, 10, 14, 9, 0, 0)
    # One reconnect per hour: a laptop that sleeps, not a profile collision.
    for moment in _reconnect_times(8, start, 3600):
        stats_poller._note_reconnect(_Dev(), moment)
    assert [e for e in events if e["type"] == "VPN_FLAPPING"] == []


def test_a_flapping_device_cannot_flood_the_log(events):
    start = datetime.datetime(2026, 10, 14, 13, 0, 0)
    # Two hours of flapping every two minutes.
    for moment in _reconnect_times(60, start, 120):
        stats_poller._note_reconnect(_Dev(), moment)

    warnings = [e for e in events if e["type"] == "VPN_FLAPPING"]
    # One per cooldown window, not one per reconnect.
    expected = 1 + (60 * 120) // (settings.RECONNECT_ALERT_COOLDOWN_MINUTES * 60)
    assert 1 <= len(warnings) <= expected


def test_state_is_dropped_with_the_device(events):
    start = datetime.datetime(2026, 10, 14, 13, 0, 0)
    for moment in _reconnect_times(settings.RECONNECT_ALERT_COUNT - 1, start, 120):
        stats_poller._note_reconnect(_Dev(), moment)
    stats_poller.clear_peer_state(_Dev.device_username)
    assert _Dev.device_username not in stats_poller._reconnects
