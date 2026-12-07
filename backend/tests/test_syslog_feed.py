"""VPN session events mirrored to syslog (for Graylog).

Fed from the panel's own connect/disconnect detection rather than OpenVPN
client-connect scripts, which would have needed a server restart. The sink must
be silent when unconfigured and must never break the poller.
"""
import datetime

import pytest

from backend.app.services import syslog_feed


class _Dev:
    def __init__(self):
        self.device_username = "jdoe_laptop"
        self.assigned_ip = "10.9.0.51"
        self.name = "Office Laptop"

        class _U:
            email = "jdoe@example.com"
        self.user = _U()


@pytest.fixture
def sent(monkeypatch):
    lines = []
    monkeypatch.setattr(syslog_feed, "_resolved", True)
    monkeypatch.setattr(syslog_feed, "_target", ("127.0.0.1", 514))

    class _Sock:
        def sendto(self, payload, target):
            lines.append(payload.decode())

    monkeypatch.setattr(syslog_feed, "_socket", _Sock())
    return lines


def test_connect_line_carries_the_fields_graylog_parses(sent):
    syslog_feed.session_connected(_Dev(), "88.1.2.3:51820")
    line = sent[-1]
    assert f"{syslog_feed.TAG} - - - ovpn BAGLANDI" in line  # RFC5424: app-name, then the message
    assert "cn=jdoe_laptop" in line
    assert "kullanici=jdoe@example.com" in line
    assert 'cihaz="Office Laptop"' in line  # spaces quoted → still key=value
    assert "vpn_ip=10.9.0.51" in line
    assert "gercek_ip=88.1.2.3" in line     # source port stripped
    assert line.startswith("<134>1 ")       # local0.info, RFC5424
    stamp = line.split(" ")[1]
    assert stamp.endswith("+00:00")         # timezone-aware: container is UTC, host is +03


def test_disconnect_line_carries_duration_and_traffic(sent):
    syslog_feed.session_disconnected(_Dev(), 3612, 1048576, 524288)
    line = sent[-1]
    assert "ovpn AYRILDI" in line
    assert "sure=3612" in line and "rx=1048576" in line and "tx=524288" in line


def test_unknown_duration_is_marked_not_zero(sent):
    syslog_feed.session_disconnected(_Dev(), None, 0, 0)
    assert "sure=-" in sent[-1]


def test_disabled_by_default(monkeypatch):
    monkeypatch.setattr(syslog_feed, "_resolved", False)
    monkeypatch.setattr(syslog_feed, "_target", None)
    monkeypatch.setattr(syslog_feed.settings, "SYSLOG_TARGET", "")
    calls = []
    monkeypatch.setattr(syslog_feed, "_socket", type("S", (), {"sendto": lambda *a: calls.append(a)})())
    syslog_feed.session_connected(_Dev(), "1.2.3.4:1")
    assert calls == []


def test_sink_failure_never_propagates(monkeypatch, sent):
    class _Broken:
        def sendto(self, *a):
            raise OSError("network unreachable")
    monkeypatch.setattr(syslog_feed, "_socket", _Broken())
    syslog_feed.session_connected(_Dev(), "1.2.3.4:1")  # must not raise


def test_session_duration_comes_from_the_session_key():
    from backend.app.services.stats_poller import _session_duration
    now = datetime.datetime(2026, 10, 15, 12, 0, 0)
    start = int(now.replace(tzinfo=datetime.timezone.utc).timestamp()) - 3600
    assert _session_duration(f"{start}|7|0", now) == 3600
    assert _session_duration("", now) is None
    assert _session_duration(None, now) is None
