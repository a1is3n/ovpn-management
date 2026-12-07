"""Daily usage rollups bucket by the LOCAL calendar day, not the UTC one.

Everything is stored in UTC, but `vpn_daily_usage.usage_date` drives the
"Bağlantı Özeti" day picker and the per-user daily table — both of which sit
next to timestamps the UI renders in local time. With UTC buckets, on this
UTC+3 host every session between 00:00 and 03:00 local was filed under the
previous day, so the same event showed one date in Logs and another in the
summary.
"""
import datetime


def _conn(dev, rx, tx, session="1780900000"):
    return {
        "device_username": dev.device_username,
        "real_address": "198.51.100.7:11791",
        "rx_bytes": rx,
        "tx_bytes": tx,
        "connected_since_t": session,
        "client_id": "1",
        "peer_id": "0",
    }


def test_report_date_uses_local_calendar_day(monkeypatch):
    from backend.app.config import settings
    from backend.app.services import stats_poller

    monkeypatch.setattr(settings, "REPORT_TIMEZONE", "Europe/Istanbul")

    # 22:30 UTC on the 26th is already 01:30 on the 27th in Istanbul (UTC+3).
    assert stats_poller.report_date(datetime.datetime(2026, 7, 26, 22, 30)) == datetime.date(2026, 7, 27)
    # 20:59 UTC is still 23:59 local — same day.
    assert stats_poller.report_date(datetime.datetime(2026, 7, 26, 20, 59)) == datetime.date(2026, 7, 26)
    # Midday is unambiguous either way.
    assert stats_poller.report_date(datetime.datetime(2026, 7, 26, 12, 0)) == datetime.date(2026, 7, 26)


def test_report_date_falls_back_to_utc_on_bad_timezone(monkeypatch):
    from backend.app.config import settings
    from backend.app.services import stats_poller

    monkeypatch.setattr(settings, "REPORT_TIMEZONE", "Not/AZone")
    assert stats_poller.report_date(datetime.datetime(2026, 7, 26, 22, 30)) == datetime.date(2026, 7, 26)


def test_late_night_session_lands_on_the_local_day(monkeypatch, app_client, admin_headers, db):
    from backend.app.config import settings
    from backend.app.models import VpnDevice, VpnDailyUsage
    from backend.app.services import stats_poller

    monkeypatch.setattr(settings, "REPORT_TIMEZONE", "Europe/Istanbul")

    u = app_client.post("/api/users", headers=admin_headers,
                        json={"email": "tz-rollup@test.com"}).json()
    app_client.post(f"/api/users/{u['id']}/devices", headers=admin_headers, json={"name": "TzDevice"})
    dev = db.query(VpnDevice).filter(VpnDevice.name == "TzDevice").first()
    dev.is_active = False  # keep the SIMULATION poller off these counters
    dev.lifetime_rx_bytes = 0
    dev.lifetime_tx_bytes = 0
    dev.last_rx_counter = 0
    dev.last_tx_counter = 0
    db.commit()

    stats_poller._peer_states.clear()
    stats_poller._peer_sessions.clear()

    # 21:10 and 23:40 UTC on the 26th → 00:10 and 02:40 local on the 27th.
    for rx, when in ((400, datetime.datetime(2026, 7, 26, 21, 10)),
                     (900, datetime.datetime(2026, 7, 26, 23, 40))):
        stats_poller._process_connections([_conn(dev, rx, rx // 2)], db, startup_scan=False,
                                          current_time=when, record_snapshot=False)
    db.commit()

    rows = db.query(VpnDailyUsage).filter(VpnDailyUsage.device_id == dev.id).all()
    assert [r.usage_date for r in rows] == [datetime.date(2026, 7, 27)]  # not 07-26
    assert rows[0].rx_bytes == 900  # both polls folded into the one local day

    stats_poller._peer_states.clear()
    stats_poller._peer_sessions.clear()
