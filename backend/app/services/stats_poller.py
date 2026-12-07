"""Background OpenVPN traffic monitoring poller.

Polls the OpenVPN management interface every few seconds for transitions,
and records TrafficSnapshot rows on a slower cadence.
"""
import os
import glob
import threading
import time
import datetime
from typing import Dict, Optional
from sqlalchemy.orm import joinedload
from zoneinfo import ZoneInfo
from backend.app.config import settings
from backend.app.database import SessionLocal, engine
from backend.app.services import openvpn_manager, nft_manager, syslog_feed, ip_pool
from backend.app.services.log_service import log_event
from backend.app.models import VpnDevice, TrafficSnapshot, VpnDailyUsage, SystemLog, TrustedDevice, AdminResetToken

# Snapshots feed exactly one consumer: the dashboard's 24h "active clients"
# chart. 30 days kept ~30x more rows than that needs (they were the single
# biggest table). A week still leaves room to reconstruct traffic after the
# fact — which the duplicate-session repair and the timezone re-bucket both
# needed — without carrying a month of rows into every nightly backup.
TRAFFIC_RETENTION_DAYS = int(os.getenv("TRAFFIC_RETENTION_DAYS", "7"))
SYSTEM_LOG_RETENTION_DAYS = 90
DAILY_USAGE_RETENTION_DAYS = 730
BACKUP_RETENTION_DAYS = 14
POLL_INTERVAL_SECONDS = 5
SNAPSHOT_INTERVAL_SECONDS = 30
DRIFT_CHECK_INTERVAL_SECONDS = 3600  # hourly nftables drift check
IP_POOL_CHECK_INTERVAL_SECONDS = 3600  # hourly VPN IP pool capacity check

_stop_event = threading.Event()
_poller_thread = None

# In-memory state: device_username → was_active (None = first poll)
_peer_states: Dict[str, Optional[bool]] = {}
_peer_sessions: Dict[str, str] = {}
# Reconnect timestamps per device + when we last warned about it (flap detection).
_reconnects: Dict[str, list] = {}
_flap_alerted: Dict[str, datetime.datetime] = {}
_completed_initial_poll: bool = False
_last_snapshot: Optional[datetime.datetime] = None
_last_cleanup: Optional[datetime.datetime] = None
_last_drift_check: Optional[datetime.datetime] = None
_last_pool_check: Optional[datetime.datetime] = None
_last_pool_alert: Optional[datetime.datetime] = None


def check_firewall_drift() -> None:
    """Hourly: flag if the live nftables table has drifted from DB-derived state.
    Read-only — sets the firewall drift banner; an admin repairs via reconcile."""
    try:
        db = SessionLocal()
        try:
            report = nft_manager.detect_drift(db)
            if report.get("drift"):
                print(f"[Poller] nftables DRIFT detected: {report.get('reason')}")
        finally:
            db.close()
    except Exception as e:
        print(f"[Poller] drift check error: {e}")


def check_ip_pool() -> None:
    """Hourly: warn while the VPN IP pool is close to full.

    An empty pool stops device creation outright, and nothing else in the panel
    looks ahead far enough to see it coming — so the warning has to arrive while
    there is still room to act. One warning per cooldown, and the cooldown
    resets once occupancy drops back below the threshold, so freeing addresses
    and filling them again warns afresh.
    """
    global _last_pool_alert
    try:
        db = SessionLocal()
        try:
            usage = ip_pool.pool_usage(db)
            if not usage["warn"]:
                _last_pool_alert = None  # back under the threshold — arm it again
                return
            now = datetime.datetime.utcnow()
            cooldown = datetime.timedelta(hours=settings.IP_POOL_ALERT_COOLDOWN_HOURS)
            if _last_pool_alert and now - _last_pool_alert < cooldown:
                return
            _last_pool_alert = now
            detail = (f"VPN IP havuzu doluyor: {usage['subnet']} içinde {usage['used']}/{usage['total']} "
                      f"adres atanmış (%{usage['percent']}), {usage['free']} boş. Havuz tükenirse yeni "
                      f"cihaz açılamaz. Kullanılmayan cihazları silmek yer açar — pasife almak IP'yi "
                      f"serbest bırakmaz; kalıcı çözüm OPENVPN_SUBNET'i genişletmektir.")
            log_event("IP_POOL_LOW", "WARNING", details=detail)
            syslog_feed.send(
                f"ovpn UYARI sebep=ip_havuzu_doluyor subnet={usage['subnet']} "
                f"kullanimda={usage['used']} toplam={usage['total']} bos={usage['free']}"
            )
            print(f"[Poller] IP pool at {usage['percent']}% ({usage['used']}/{usage['total']})")
        finally:
            db.close()
    except Exception as e:
        print(f"[Poller] ip pool check error: {e}")


def clear_peer_state(device_username: str) -> None:
    """Forget a device's in-memory tracking after an admin kick/teardown.

    last_rx/tx_counter is deliberately NOT zeroed here: the kill is best-effort,
    and if the session survives it the next poll rediscovers the device as
    first-seen — the persisted counter then yields the correct incremental delta
    instead of re-folding the whole session into lifetime (double count). If the
    kill did land, a later session starts below the stale counter and the
    reset-detection path (rx < last → delta = rx) counts it from zero anyway.
    (Only an organic disconnect observed by the poller zeros the counters.)
    """
    _peer_states.pop(device_username, None)
    _peer_sessions.pop(device_username, None)
    _reconnects.pop(device_username, None)
    _flap_alerted.pop(device_username, None)


def cleanup_old_snapshots() -> None:
    """Delete TrafficSnapshot records older than TRAFFIC_RETENTION_DAYS."""
    cutoff = datetime.datetime.utcnow() - datetime.timedelta(days=TRAFFIC_RETENTION_DAYS)
    try:
        db = SessionLocal()
        try:
            deleted = db.query(TrafficSnapshot).filter(TrafficSnapshot.recorded_at < cutoff).delete()
            db.commit()
            if deleted:
                print(f"[Poller] Cleaned up {deleted} old traffic snapshots (>{TRAFFIC_RETENTION_DAYS} days)")
        finally:
            db.close()
    except Exception as e:
        print(f"[Poller] Snapshot cleanup error: {e}")


def cleanup_old_logs() -> None:
    """Delete SystemLog records older than SYSTEM_LOG_RETENTION_DAYS."""
    cutoff = datetime.datetime.utcnow() - datetime.timedelta(days=SYSTEM_LOG_RETENTION_DAYS)
    try:
        db = SessionLocal()
        try:
            deleted = db.query(SystemLog).filter(SystemLog.timestamp < cutoff).delete()
            db.commit()
            if deleted:
                print(f"[Poller] Cleaned up {deleted} old system logs (>{SYSTEM_LOG_RETENTION_DAYS} days)")
        finally:
            db.close()
    except Exception as e:
        print(f"[Poller] System log cleanup error: {e}")


def cleanup_old_daily_usage() -> None:
    """Delete VpnDailyUsage records older than DAILY_USAGE_RETENTION_DAYS."""
    cutoff = datetime.datetime.utcnow().date() - datetime.timedelta(days=DAILY_USAGE_RETENTION_DAYS)
    try:
        db = SessionLocal()
        try:
            deleted = db.query(VpnDailyUsage).filter(VpnDailyUsage.usage_date < cutoff).delete()
            db.commit()
            if deleted:
                print(f"[Poller] Cleaned up {deleted} old daily usage rows (>{DAILY_USAGE_RETENTION_DAYS} days)")
        finally:
            db.close()
    except Exception as e:
        print(f"[Poller] Daily usage cleanup error: {e}")


def cleanup_expired_tokens() -> None:
    """Delete expired 2FA trust tokens and consumed/expired admin reset tokens.

    These only got pruned on a password change before, so they accumulated for
    every 'remember this device' login and every reset request. Expired rows are
    useless (auth checks already reject them) — drop them to keep the tables lean.
    """
    now = datetime.datetime.utcnow()
    try:
        db = SessionLocal()
        try:
            trusted = db.query(TrustedDevice).filter(TrustedDevice.expires_at < now).delete()
            # Reset tokens that are spent (used) or past expiry can never validate again.
            resets = db.query(AdminResetToken).filter(
                (AdminResetToken.expires_at < now) | (AdminResetToken.used_at != None)
            ).delete(synchronize_session=False)
            db.commit()
            if trusted or resets:
                print(f"[Poller] Cleaned up {trusted} expired trust tokens, {resets} stale reset tokens")
        finally:
            db.close()
    except Exception as e:
        print(f"[Poller] Token cleanup error: {e}")


def _sqlite_db_path() -> Optional[str]:
    """Return the on-disk path of the SQLite DB, or None for non-sqlite URLs."""
    url = settings.DATABASE_URL
    if not url.startswith("sqlite"):
        return None
    return url.replace("sqlite:////", "/").replace("sqlite:///", "")


def backup_database() -> None:
    """Snapshot the SQLite DB via `VACUUM INTO` and prune old backups.

    The entire access policy (users, devices, ACLs, admin creds) lives in this
    one file and had no backup. VACUUM INTO produces a consistent copy even while
    the DB is in use (no need to stop the poller). Backups land next to the DB in
    a `backups/` dir; copies older than BACKUP_RETENTION_DAYS are removed.
    """
    db_path = _sqlite_db_path()
    if not db_path or not os.path.isfile(db_path):
        return
    backup_dir = os.path.join(os.path.dirname(os.path.abspath(db_path)), "backups")
    try:
        # A backup is a full copy of the credential store (bcrypt hashes, TOTP
        # secrets, recovery codes), so keep it owner-only — the default 0755/0644
        # would expose it to anything else with a path into the data volume.
        os.makedirs(backup_dir, mode=0o700, exist_ok=True)
        os.chmod(backup_dir, 0o700)  # tighten a directory created before this
        stamp = datetime.datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        dest = os.path.join(backup_dir, f"ovpn_{stamp}.db")
        # Escape single quotes for the SQL string literal.
        safe_dest = dest.replace("'", "''")
        with engine.connect() as conn:
            conn.exec_driver_sql(f"VACUUM INTO '{safe_dest}'")
        os.chmod(dest, 0o600)
        print(f"[Poller] Database backup written: {dest}")

        cutoff = time.time() - BACKUP_RETENTION_DAYS * 86400
        for old in glob.glob(os.path.join(backup_dir, "ovpn_*.db")):
            try:
                if os.path.getmtime(old) < cutoff:
                    os.remove(old)
            except OSError:
                pass
    except Exception as e:
        print(f"[Poller] Database backup error: {e}")


def _report_tz() -> datetime.tzinfo:
    """Timezone the daily rollup buckets by. Falls back to UTC on a bad name."""
    try:
        return ZoneInfo(settings.REPORT_TIMEZONE)
    except Exception as e:
        print(f"[Poller] Invalid REPORT_TIMEZONE '{settings.REPORT_TIMEZONE}' ({e}) — using UTC")
        return datetime.timezone.utc


def report_date(moment: datetime.datetime) -> datetime.date:
    """Calendar date of a naive-UTC moment in the reporting timezone.

    vpn_daily_usage rows are keyed by this, so a session at 01:00 local counts
    toward the local day the admin picks in the UI — not the UTC day, which on a
    UTC+3 host is still the previous date until 03:00.
    """
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=datetime.timezone.utc)
    return moment.astimezone(_report_tz()).date()


def _format_bytes(b: int) -> str:
    if b < 1024:
        return f"{b} B"
    elif b < 1024 ** 2:
        return f"{b/1024:.1f} KB"
    elif b < 1024 ** 3:
        return f"{b/1024**2:.1f} MB"
    return f"{b/1024**3:.2f} GB"


def _session_key(conn: dict) -> str:
    connected_since_t = str(conn.get("connected_since_t") or "")
    client_id = str(conn.get("client_id") or "")
    peer_id = str(conn.get("peer_id") or "")
    if connected_since_t or client_id or peer_id:
        return f"{connected_since_t}|{client_id}|{peer_id}"
    return str(conn.get("connected_since") or "")


def _session_duration(session_key: str | None, now: datetime.datetime) -> int | None:
    """Seconds since the session started, from the key's connected_since_t."""
    head = (session_key or "").split("|")[0]
    if not head.isdigit():
        return None
    return max(0, int(now.replace(tzinfo=datetime.timezone.utc).timestamp()) - int(head))


def _note_reconnect(device, moment: datetime.datetime) -> None:
    """Warn when a device reconnects far too often.

    Almost always means the same .ovpn profile is loaded on two machines: the
    device_username may hold only one session, so each client kicks the other
    and they ping-pong every couple of minutes, hundreds of times a day.
    OpenVPN reports nothing — the losing side is
    just dropped — so the panel has to spot the pattern.

    One warning per device per cooldown, so a flapping device can't flood the
    very log that is supposed to make it visible.
    """
    window = datetime.timedelta(minutes=settings.RECONNECT_ALERT_WINDOW_MINUTES)
    recent = [t for t in _reconnects.get(device.device_username, []) if moment - t < window]
    recent.append(moment)
    _reconnects[device.device_username] = recent
    if len(recent) < settings.RECONNECT_ALERT_COUNT:
        return

    last = _flap_alerted.get(device.device_username)
    if last and moment - last < datetime.timedelta(minutes=settings.RECONNECT_ALERT_COOLDOWN_MINUTES):
        return
    _flap_alerted[device.device_username] = moment

    detail = (f"Sık yeniden bağlanma: {len(recent)} kez / "
              f"{settings.RECONNECT_ALERT_WINDOW_MINUTES} dakika. "
              f"Büyük olasılıkla aynı profil ({device.device_username}) birden fazla cihazda yüklü — "
              f"her bağlantı diğerini düşürür. Her cihaza kendi profilini verin.")
    log_event("VPN_FLAPPING", "WARNING",
              actor=device.user.email if device.user else None,
              device_name=device.name,
              details=detail)
    syslog_feed.send(
        f"ovpn UYARI cn={device.device_username} sebep=sik_yeniden_baglanma "
        f"adet={len(recent)} pencere_dk={settings.RECONNECT_ALERT_WINDOW_MINUTES}"
    )


def _persisted_session_key(db, device_id: int) -> str | None:
    """The last OpenVPN session this device was seen in, as recorded in the
    daily rollup (the newest row — a session may have started yesterday).

    In-memory _peer_sessions is empty after a panel restart; this is what lets
    the first sighting tell "same session, panel restarted" from "new session".
    """
    row = (db.query(VpnDailyUsage.last_session_key)
           .filter(VpnDailyUsage.device_id == device_id)
           .order_by(VpnDailyUsage.usage_date.desc(), VpnDailyUsage.id.desc())
           .first())
    return row[0] if row and row[0] else None


def _record_daily_usage(
    db,
    device: VpnDevice,
    current_time: datetime.datetime,
    session_key: str,
    delta_rx: int,
    delta_tx: int,
) -> None:
    """Fold a poll delta into the daily rollup for this user/device.

    `last_session_key` is persisted so app/container restarts do not inflate the
    per-day connection count when the same OpenVPN session is rediscovered.
    """
    if not device.user:
        return

    usage_date = report_date(current_time)
    usage = next(
        (
            obj for obj in db.new
            if isinstance(obj, VpnDailyUsage)
            and obj.usage_date == usage_date
            and obj.user_id == device.user_id
            and obj.device_id == device.id
        ),
        None,
    )
    if usage is None:
        usage = db.query(VpnDailyUsage).filter(
            VpnDailyUsage.usage_date == usage_date,
            VpnDailyUsage.user_id == device.user_id,
            VpnDailyUsage.device_id == device.id,
        ).first()
    if not usage:
        usage = VpnDailyUsage(
            usage_date=usage_date,
            user_id=device.user_id,
            user_email=device.user.email,
            device_id=device.id,
            device_name_snapshot=device.name,
            device_username=device.device_username,
            connection_count=0,
            rx_bytes=0,
            tx_bytes=0,
        )
        db.add(usage)

    stable_session_key = session_key or f"{usage_date}:{device.device_username}:unknown"
    if usage.last_session_key != stable_session_key:
        usage.connection_count = (usage.connection_count or 0) + 1
        usage.last_session_key = stable_session_key

    usage.user_email = device.user.email
    usage.device_name_snapshot = device.name
    usage.device_username = device.device_username
    usage.rx_bytes = (usage.rx_bytes or 0) + max(0, delta_rx)
    usage.tx_bytes = (usage.tx_bytes or 0) + max(0, delta_tx)
    usage.last_seen_at = current_time
    db.add(usage)


def _process_connections(
    connections: list[dict],
    db,
    startup_scan: bool,
    current_time: datetime.datetime | None = None,
    record_snapshot: bool = True,
) -> None:
    current_time = current_time or datetime.datetime.utcnow()

    # Startup bookkeeping: devices whose persisted counters say a session was
    # live when the panel last polled. Those not continuing below ended while
    # the panel was down (restart/reboot) — nobody was polling to see it.
    live_before: set[str] = set()
    continuing: set[str] = set()
    if startup_scan:
        live_before = {
            un for (un,) in db.query(VpnDevice.device_username).filter(
                (VpnDevice.last_rx_counter > 0) | (VpnDevice.last_tx_counter > 0)
            ).all()
        }

    # One batch query for every device this cycle touches (connected now, or
    # tracked as active and about to be marked disconnected) — the loop below
    # runs every POLL_INTERVAL_SECONDS, so per-device queries add up fast.
    active_now = {c["device_username"] for c in connections}
    lookup_usernames = active_now | {
        un for un, was_act in _peer_states.items() if was_act and un not in active_now
    }
    device_map: dict[str, VpnDevice] = {}
    if lookup_usernames:
        device_map = {
            d.device_username: d
            for d in db.query(VpnDevice)
            .filter(VpnDevice.device_username.in_(lookup_usernames))
            .options(joinedload(VpnDevice.user))  # device.user read per device below
            .all()
        }

    for conn in connections:
        device_username = conn["device_username"]
        rx = conn.get("rx_bytes", 0)
        tx = conn.get("tx_bytes", 0)
        is_active = True  # presence in management status = active

        was_active = _peer_states.get(device_username)
        session_key = _session_key(conn)
        previous_session = _peer_sessions.get(device_username)
        session_changed = bool(was_active and previous_session and session_key and previous_session != session_key)
        device = device_map.get(device_username)

        # First sighting since the panel started: compare with the persisted
        # session to tell a continuing session from a new one.
        fresh_session = False
        if was_active is None:
            _peer_states[device_username] = is_active
            _peer_sessions[device_username] = session_key
            prior_key = _persisted_session_key(db, device.id) if device and session_key else None
            same_session = prior_key is not None and prior_key == session_key
            fresh_session = prior_key is not None and prior_key != session_key
            if same_session and startup_scan:
                # Panel restart (deploy, docker update) mid-session: nothing
                # happened to the VPN — logging a "connect" here filled the
                # recent-connections feed with one fake event per client.
                continuing.add(device_username)
            elif device and device.user:
                seen_before = device.last_seen_at is not None
                unknown = prior_key is None and startup_scan and seen_before
                details = "Sistem başlangıcında bağlı bulundu" if unknown else "OpenVPN bağlantısı kuruldu"
                log_event("VPN_CONNECT", "INFO",
                          actor=device.user.email,
                          device_name=device.name,
                          ip_address=conn.get("real_address"),
                          details=details)
                if not unknown:  # panel restart'ında zaten süren oturum değil
                    syslog_feed.session_connected(device, conn.get("real_address"))
                    _note_reconnect(device, current_time)
        elif not was_active and is_active:
            # Offline → Online
            _peer_sessions[device_username] = session_key
            if device and device.user:
                log_event("VPN_CONNECT", "INFO",
                          actor=device.user.email,
                          device_name=device.name,
                          ip_address=conn.get("real_address"),
                          details="OpenVPN bağlantısı kuruldu")
                syslog_feed.session_connected(device, conn.get("real_address"))
                _note_reconnect(device, current_time)
            _peer_states[device_username] = True
        elif session_changed:
            # Still active in status, but OpenVPN replaced the session (fast reconnect).
            _peer_sessions[device_username] = session_key
            if device and device.user:
                rx_last = device.last_rx_counter or 0
                tx_last = device.last_tx_counter or 0
                log_event("VPN_DISCONNECT", "INFO",
                          actor=device.user.email,
                          device_name=device.name,
                          details=f"Önceki OpenVPN oturumu kapandı — İndirilen: {_format_bytes(rx_last)}, Yüklenen: {_format_bytes(tx_last)}")
                log_event("VPN_CONNECT", "INFO",
                          actor=device.user.email,
                          device_name=device.name,
                          ip_address=conn.get("real_address"),
                          details="OpenVPN bağlantısı kuruldu")
                syslog_feed.session_disconnected(
                    device, _session_duration(previous_session, current_time), rx_last, tx_last)
                syslog_feed.session_connected(device, conn.get("real_address"))
                _note_reconnect(device, current_time)

        # Incrementally fold traffic into durable lifetime totals.
        # delta = rx - last_counter, or rx itself when the counter
        # reset (new session / OpenVPN restart). Counters are
        # persisted per device so accounting survives panel restarts
        # without double counting, and no session is lost when
        # 24h traffic_snapshots are pruned.
        if device:
            last_rx = device.last_rx_counter or 0
            last_tx = device.last_tx_counter or 0
            # fresh_session: a new session first seen after the panel missed the
            # old one ending (e.g. reboot). The persisted counter belongs to the
            # OLD session, so `rx - last_rx` would drop last_rx bytes of this one
            # whenever it had already out-grown the old total.
            new_counter = session_changed or fresh_session
            delta_rx = rx if new_counter else (rx - last_rx if rx >= last_rx else rx)
            delta_tx = tx if new_counter else (tx - last_tx if tx >= last_tx else tx)
            device.lifetime_rx_bytes = (device.lifetime_rx_bytes or 0) + delta_rx
            device.lifetime_tx_bytes = (device.lifetime_tx_bytes or 0) + delta_tx
            device.last_rx_counter = rx
            device.last_tx_counter = tx
            device.last_seen_at = current_time
            _record_daily_usage(db, device, current_time, session_key, delta_rx, delta_tx)
            db.add(device)

        if record_snapshot:
            snapshot = TrafficSnapshot(
                device_username=device_username,
                rx_bytes=rx,
                tx_bytes=tx,
                is_active=True,
                recorded_at=current_time,
            )
            db.add(snapshot)

    if startup_scan:
        ended = sorted(live_before - continuing)
        gone = [un for un in ended if un not in active_now]
        if gone:
            # Their session is over; zero the counters like an observed
            # disconnect so the next session starts from a clean baseline.
            for d in db.query(VpnDevice).filter(VpnDevice.device_username.in_(gone)).all():
                d.last_rx_counter = 0
                d.last_tx_counter = 0
                db.add(d)
        details = f"Panel başlatıldı — {len(continuing)} VPN oturumu kesintisiz devam ediyor"
        if ended:
            shown = ", ".join(ended[:10]) + (f" (+{len(ended) - 10})" if len(ended) > 10 else "")
            details += f"; panel kapalıyken {len(ended)} oturum sona erdi: {shown}"
        log_event("SYSTEM_START", "WARNING" if ended else "INFO", details=details)

    # Detect disconnects: devices that WERE active but are no longer in status
    for dev_un, was_act in list(_peer_states.items()):
        if was_act and dev_un not in active_now:
            device = device_map.get(dev_un)
            if device and device.user:
                # Session total = last polled counter (already folded
                # into lifetime incrementally above).
                rx_last = device.last_rx_counter or 0
                tx_last = device.last_tx_counter or 0
                log_event("VPN_DISCONNECT", "INFO",
                          actor=device.user.email,
                          device_name=device.name,
                          details=f"Bağlantı kesildi — İndirilen: {_format_bytes(rx_last)}, Yüklenen: {_format_bytes(tx_last)}")
                syslog_feed.session_disconnected(
                    device, _session_duration(_peer_sessions.get(dev_un), current_time), rx_last, tx_last)
            if device:
                device.last_rx_counter = 0
                device.last_tx_counter = 0
                db.add(device)
            _peer_states[dev_un] = False
            _peer_sessions.pop(dev_un, None)


def poll_once() -> bool:
    """Run one poll cycle. Returns False when telemetry was unavailable."""
    global _completed_initial_poll, _last_snapshot
    db = SessionLocal()
    try:
        now = datetime.datetime.utcnow()
        record_snapshot = (
            _last_snapshot is None
            or (now - _last_snapshot).total_seconds() >= SNAPSHOT_INTERVAL_SECONDS
        )
        try:
            connections = openvpn_manager.get_active_connections(db)
        except openvpn_manager.ManagementUnavailableError as e:
            db.rollback()
            print(f"[Poller] Management unavailable; keeping previous connection state: {e}")
            return False

        _process_connections(
            connections,
            db,
            startup_scan=not _completed_initial_poll,
            current_time=now,
            record_snapshot=record_snapshot,
        )

        db.commit()
        _completed_initial_poll = True
        if record_snapshot:
            _last_snapshot = now
        return True
    except Exception as e:
        db.rollback()
        print(f"[Poller] DB error: {e}")
        return False
    finally:
        db.close()


def poll_stats_loop():
    global _last_cleanup, _last_drift_check, _last_pool_check
    print("[Poller] Starting OpenVPN traffic monitoring loop...")
    while not _stop_event.is_set():
        try:
            poll_once()
        except Exception as e:
            print(f"[Poller] Unexpected error: {e}")

        # Daily cleanup
        now = datetime.datetime.utcnow()
        if _last_cleanup is None or (now - _last_cleanup).total_seconds() > 86400:
            cleanup_old_snapshots()
            cleanup_old_logs()
            cleanup_old_daily_usage()
            cleanup_expired_tokens()
            backup_database()
            _last_cleanup = now

        # Hourly nftables drift check (no-op in SIMULATION).
        if _last_drift_check is None or (now - _last_drift_check).total_seconds() >= DRIFT_CHECK_INTERVAL_SECONDS:
            check_firewall_drift()
            _last_drift_check = now

        # Hourly VPN IP pool capacity check.
        if _last_pool_check is None or (now - _last_pool_check).total_seconds() >= IP_POOL_CHECK_INTERVAL_SECONDS:
            check_ip_pool()
            _last_pool_check = now

        for _ in range(POLL_INTERVAL_SECONDS):
            if _stop_event.is_set():
                break
            time.sleep(1)

    print("[Poller] OpenVPN traffic monitoring loop stopped.")


def start_poller():
    global _poller_thread, _completed_initial_poll, _last_snapshot
    if _poller_thread is not None and _poller_thread.is_alive():
        return
    _stop_event.clear()
    _completed_initial_poll = False
    _last_snapshot = None
    _peer_states.clear()
    _peer_sessions.clear()
    _poller_thread = threading.Thread(target=poll_stats_loop, daemon=True)
    _poller_thread.start()


def stop_poller():
    global _poller_thread
    if _poller_thread is None:
        return
    _stop_event.set()
    _poller_thread.join(timeout=5)
    _poller_thread = None
