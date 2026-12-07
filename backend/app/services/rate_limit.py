import ipaddress
import time
import threading
from typing import Dict

MAX_FAILURES = 5
WINDOW_SECONDS = 900   # 15 min failure window
BLOCK_SECONDS = 300    # 5 min block after MAX_FAILURES


def _bucket(key: str) -> str:
    """Collapse an IPv6 address to its /64 — one subscriber holds the whole
    prefix, so counting per address let a client rotate through 2^64 of them
    and never reach the limit. IPv4 addresses and usernames pass through."""
    try:
        addr = ipaddress.ip_address(key)
    except ValueError:
        return key
    if addr.version == 6:
        return str(ipaddress.ip_network(f"{addr}/64", strict=False))
    return key


class _FailedLoginTracker:
    def __init__(self, max_failures: int = MAX_FAILURES,
                 window_seconds: int = WINDOW_SECONDS,
                 block_seconds: int = BLOCK_SECONDS):
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self.block_seconds = block_seconds
        self._lock = threading.Lock()
        self._store: Dict[str, dict] = {}
        self._last_sweep: float = 0.0

    def _sweep_expired(self, now: float) -> None:
        """Drop entries that are neither blocked nor inside their failure window.

        Without this the dict only shrinks on a successful login (reset), so a
        stream of distinct IPs would grow it unbounded. Runs at most once per
        window; caller must hold the lock.
        """
        if now - self._last_sweep < self.window_seconds:
            return
        self._last_sweep = now
        stale = [
            ip for ip, e in self._store.items()
            if now >= e["blocked_until"] and (now - e["window_start"]) > self.window_seconds
        ]
        for ip in stale:
            del self._store[ip]

    def _cleanup(self, ip: str, now: float) -> dict:
        self._sweep_expired(now)
        entry = self._store.get(ip)
        if not entry:
            entry = {"count": 0, "window_start": now, "blocked_until": 0.0}
            self._store[ip] = entry
        # Reset window if it expired and not blocked
        if now > entry["blocked_until"] and (now - entry["window_start"]) > self.window_seconds:
            entry["count"] = 0
            entry["window_start"] = now
        return entry

    def is_blocked(self, ip: str) -> bool:
        ip = _bucket(ip)
        with self._lock:
            entry = self._store.get(ip)
            if not entry:
                return False
            return time.time() < entry["blocked_until"]

    def record_failure(self, ip: str) -> bool:
        """Record a failed attempt. Returns True if IP is now blocked."""
        ip = _bucket(ip)
        with self._lock:
            now = time.time()
            entry = self._cleanup(ip, now)
            if now < entry["blocked_until"]:
                return True
            entry["count"] += 1
            if entry["count"] >= self.max_failures:
                entry["blocked_until"] = now + self.block_seconds
                entry["count"] = 0
                entry["window_start"] = now
                return True
            return False

    def reset(self, ip: str) -> None:
        """Clear failure counter on successful login."""
        ip = _bucket(ip)
        with self._lock:
            if ip in self._store:
                del self._store[ip]

    def remaining_seconds(self, ip: str) -> int:
        ip = _bucket(ip)
        with self._lock:
            entry = self._store.get(ip)
            if not entry:
                return 0
            remaining = entry["blocked_until"] - time.time()
            return max(0, int(remaining))


admin_login_tracker = _FailedLoginTracker()
portal_login_tracker = _FailedLoginTracker()
forgot_password_tracker = _FailedLoginTracker()

# Per-ACCOUNT counters for the admin login, keyed by username. The per-IP
# tracker above is cleared by any successful login from that address, so an
# attacker holding one low-privilege account could reset it between guesses at
# another account; these are cleared only by that account's own success.
#   password step: soft (10 wrong / 15 min -> 5 min); a browser holding the
#     account's trusted-device token is exempt, so the owner is not locked out
#     of their own machine by someone else's guessing.
#   TOTP step: hard (5 wrong / 15 min -> 15 min); only reachable with the
#     correct password, so a lock here means the password is already known.
# In memory like the rest: restarting the panel clears every lock.
admin_password_account_tracker = _FailedLoginTracker(max_failures=10, block_seconds=300)
admin_totp_account_tracker = _FailedLoginTracker(max_failures=5, block_seconds=900)
