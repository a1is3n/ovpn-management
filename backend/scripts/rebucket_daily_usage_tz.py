#!/usr/bin/env python3
"""One-off: re-bucket vpn_daily_usage from UTC calendar days to LOCAL days.

Run inside the app container (once, after deploying the REPORT_TIMEZONE change):
    docker exec ovpn-admin-portal python /app/backend/scripts/rebucket_daily_usage_tz.py

Why: usage_date used to be datetime.utcnow().date(), so on this UTC+3 host every
session between 00:00 and 03:00 local was filed under the PREVIOUS day. The
poller now buckets by REPORT_TIMEZONE; this moves the already-recorded history
to match, so old reports line up with the new ones.

What moves, per device: only the slice of a UTC day whose LOCAL date differs
(here: 21:00-24:00 UTC = 00:00-03:00 local the next day). Everything else is
left exactly as recorded — this is deliberately surgical, not a rebuild.
  - traffic         ← reconstructed from traffic_snapshots (cumulative counters,
                      reset detection, duplicate-timestamp dedupe: the method
                      validated byte-for-byte during the duplicate-session repair)
  - connection_count ← VPN_CONNECT rows in system_logs, matched by actor+device

Limits (reported at the end, not silently swallowed):
  - traffic_snapshots are retained 30 days, so days before the earliest snapshot
    keep their bytes as-is (2 connects on 13/15 June are the only known cases)
  - a VPN_CONNECT whose (actor, device_name) no longer maps to a live device
    cannot be attributed and is skipped

Idempotent: refuses to run twice (marker row in system_settings).
Single BEGIN IMMEDIATE transaction — applies fully or not at all.
"""
import os
import sys
import datetime
import sqlite3
from collections import defaultdict
from zoneinfo import ZoneInfo

MARKER_KEY = "daily_usage_tz_rebucket"
UTC = datetime.timezone.utc


def db_path() -> str:
    url = os.getenv("DATABASE_URL", "sqlite:////app/backend/data/ovpn_management.db")
    return url.replace("sqlite:////", "/").replace("sqlite:///", "")


def parse_ts(raw: str) -> datetime.datetime | None:
    try:
        return datetime.datetime.fromisoformat(str(raw).strip().replace("Z", ""))
    except (TypeError, ValueError):
        return None


def local_date(moment: datetime.datetime, tz) -> datetime.date:
    return moment.replace(tzinfo=UTC).astimezone(tz).date()


def main() -> None:
    tz_name = os.getenv("REPORT_TIMEZONE", "Europe/Istanbul")
    tz = ZoneInfo(tz_name)
    path = db_path()
    print(f"DB   : {path}")
    print(f"TZ   : {tz_name}\n")

    conn = sqlite3.connect(path, timeout=15)
    conn.execute("PRAGMA busy_timeout=15000")
    cur = conn.cursor()
    cur.execute("BEGIN IMMEDIATE")
    try:
        cur.execute("SELECT value FROM system_settings WHERE key = ?", (MARKER_KEY,))
        already = cur.fetchone()
        if already:
            print(f"ZATEN CALISMIS ({already[0]}) — tekrar calistirilmadi.")
            conn.rollback()
            return

        # ── device lookup ────────────────────────────────────────────────────
        by_username, by_email_name = {}, {}
        for did, dname, duser, uid, email in cur.execute(
            "SELECT d.id, d.name, d.device_username, u.id, u.email "
            "FROM vpn_devices d JOIN vpn_users u ON d.user_id = u.id"
        ):
            rec = {"device_id": did, "user_id": uid, "name": dname,
                   "device_username": duser, "email": email}
            by_username[duser] = rec
            by_email_name[(email, dname)] = rec

        # ── traffic slice from snapshots ─────────────────────────────────────
        # (device_id, from_date, to_date) → [rx, tx, connections]
        moves = defaultdict(lambda: [0, 0, 0])
        unknown_devices, prev, first_seen = set(), {}, set()
        snapshot_floor = None
        for duser, ts_raw, rx, tx in cur.execute(
            "SELECT device_username, recorded_at, MAX(rx_bytes), MAX(tx_bytes) "
            "FROM traffic_snapshots GROUP BY device_username, recorded_at "
            "ORDER BY device_username, recorded_at"
        ):
            ts = parse_ts(ts_raw)
            if ts is None:
                continue
            if snapshot_floor is None or ts < snapshot_floor:
                snapshot_floor = ts
            prx, ptx = prev.get(duser, (0, 0))
            prev[duser] = (rx, tx)
            if duser not in first_seen:
                # Baseline only: the retained window starts mid-session, so the
                # first sample's absolute counter is NOT traffic we observed.
                first_seen.add(duser)
                continue
            d_rx = rx - prx if rx >= prx else rx      # rx < prev → counter reset
            d_tx = tx - ptx if tx >= ptx else tx
            if not (d_rx or d_tx):
                continue
            utc_d, loc_d = ts.date(), local_date(ts, tz)
            if utc_d == loc_d:
                continue
            rec = by_username.get(duser)
            if not rec:
                unknown_devices.add(duser)
                continue
            slot = moves[(rec["device_id"], utc_d, loc_d)]
            slot[0] += d_rx
            slot[1] += d_tx

        # ── connection slice from logs ───────────────────────────────────────
        unmatched_logs, pre_snapshot_conns = set(), []
        for ts_raw, actor, dname in cur.execute(
            "SELECT timestamp, actor, device_name FROM system_logs WHERE event_type = 'VPN_CONNECT'"
        ):
            ts = parse_ts(ts_raw)
            if ts is None:
                continue
            utc_d, loc_d = ts.date(), local_date(ts, tz)
            if utc_d == loc_d:
                continue
            rec = by_email_name.get((actor, dname))
            if not rec:
                unmatched_logs.add((actor, dname))
                continue
            if snapshot_floor and ts < snapshot_floor:
                pre_snapshot_conns.append((str(utc_d), actor, dname))
                continue
            moves[(rec["device_id"], utc_d, loc_d)][2] += 1

        if not moves:
            print("Tasinacak veri yok.")
            conn.rollback()
            return

        # ── apply ────────────────────────────────────────────────────────────
        def row(day, device_id):
            cur.execute(
                "SELECT id, user_id, user_email, device_name_snapshot, device_username, "
                "connection_count, rx_bytes, tx_bytes, last_session_key, last_seen_at "
                "FROM vpn_daily_usage WHERE usage_date = ? AND device_id = ?",
                (str(day), device_id),
            )
            return cur.fetchone()

        moved_rx = moved_tx = moved_conn = 0
        created = deleted = kept_one = 0
        missing_src = []
        print(f"{'cihaz':<22} {'kaynak':>10} → {'hedef':>10} {'rx+tx':>12} {'baglanti':>9}")
        print("-" * 70)

        for (device_id, from_d, to_d), (rx, tx, conns) in sorted(
            moves.items(), key=lambda kv: (str(kv[0][1]), kv[0][0])
        ):
            src = row(from_d, device_id)
            if not src:
                missing_src.append((str(from_d), device_id))
                continue
            (src_id, user_id, email, dname, duser,
             src_conn, src_rx, src_tx, src_key, src_seen) = src

            rx = min(rx, src_rx)          # never move more than the row holds
            tx = min(tx, src_tx)
            conns = min(conns, src_conn)
            if not (rx or tx or conns):
                continue

            new_rx, new_tx, new_conn = src_rx - rx, src_tx - tx, src_conn - conns
            if (new_rx or new_tx) and new_conn == 0:
                # Bytes remain, so there WAS a session that day — don't leave a
                # row claiming zero connections.
                new_conn = 1
                conns -= 1
                kept_one += 1

            print(f"{duser:<22} {str(from_d):>10} → {str(to_d):>10} "
                  f"{(rx + tx) / 1e6:>10.1f} MB {conns:>9}")

            if new_rx or new_tx or new_conn:
                cur.execute(
                    "UPDATE vpn_daily_usage SET rx_bytes = ?, tx_bytes = ?, connection_count = ?, "
                    "updated_at = CURRENT_TIMESTAMP WHERE id = ?",
                    (new_rx, new_tx, new_conn, src_id),
                )
            else:
                cur.execute("DELETE FROM vpn_daily_usage WHERE id = ?", (src_id,))
                deleted += 1

            dst = row(to_d, device_id)
            if dst:
                cur.execute(
                    "UPDATE vpn_daily_usage SET rx_bytes = rx_bytes + ?, tx_bytes = tx_bytes + ?, "
                    "connection_count = connection_count + ?, updated_at = CURRENT_TIMESTAMP "
                    "WHERE id = ?",
                    (rx, tx, conns, dst[0]),
                )
            else:
                # No destination row existed, so no live session is tracked
                # against it — carrying the source's session key over keeps the
                # poller from counting a still-open session as a new connection.
                cur.execute(
                    "INSERT INTO vpn_daily_usage (usage_date, user_id, user_email, device_id, "
                    "device_name_snapshot, device_username, connection_count, rx_bytes, tx_bytes, "
                    "last_session_key, last_seen_at, created_at, updated_at) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)",
                    (str(to_d), user_id, email, device_id, dname, duser,
                     conns, rx, tx, src_key, src_seen),
                )
                created += 1

            moved_rx += rx
            moved_tx += tx
            moved_conn += conns

        cur.execute(
            "INSERT INTO system_settings (key, value) VALUES (?, ?)",
            (MARKER_KEY, f"{datetime.datetime.utcnow().isoformat()}Z tz={tz_name}"),
        )

        print("-" * 70)
        print(f"Tasinan trafik   : {(moved_rx + moved_tx) / 1e9:.3f} GB "
              f"(rx {moved_rx / 1e6:.1f} MB, tx {moved_tx / 1e6:.1f} MB)")
        print(f"Tasinan baglanti : {moved_conn}")
        print(f"Yeni satir       : {created}   Silinen bos satir: {deleted}   "
              f"1'e sabitlenen sayac: {kept_one}")
        if missing_src:
            print(f"UYARI kaynak satiri yok (atlandi): {missing_src}")
        if unknown_devices:
            print(f"UYARI silinmis cihaz snapshot'lari (atlandi): {sorted(unknown_devices)}")
        if unmatched_logs:
            print(f"UYARI eslesmeyen log (actor,cihaz) (atlandi): {sorted(unmatched_logs)}")
        if pre_snapshot_conns:
            print(f"UYARI snapshot oncesi, trafigi tasinamayan baglanti (atlandi): {pre_snapshot_conns}")

        cur.execute("SELECT count(*), sum(rx_bytes + tx_bytes), sum(connection_count) FROM vpn_daily_usage")
        print(f"\nSonuc tablosu: {cur.fetchone()}")

        conn.commit()
        print("\nTAMAMLANDI — commit edildi.")
    except Exception:
        conn.rollback()
        print("\nHATA — degisiklikler geri alindi.", file=sys.stderr)
        raise
    finally:
        conn.close()


if __name__ == "__main__":
    main()
