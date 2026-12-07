"""Time helpers.

The codebase stores naive UTC datetimes (DB columns are tz-naive and compared
against `datetime.utcnow()`). `datetime.utcnow()` is deprecated from Python 3.12,
so new code should call `now_utc()` — it returns the SAME naive-UTC value via the
non-deprecated path, keeping every comparison consistent.
"""
import datetime


def now_utc() -> datetime.datetime:
    """Return the current UTC time as a naive datetime (tzinfo stripped)."""
    return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
