"""Shared helper for user-supplied search terms used in SQL LIKE filters."""


def like_term(search: str) -> str:
    """Wrap a search string for LIKE/ILIKE, neutralising its wildcards.

    Untreated, '_' matches any single character and '%' matches everything — so
    searching a device_username like 'asen_huawei' quietly matched unrelated
    rows, and a bare '%' returned the entire table. Callers must pass
    ``escape="\\\\"`` to ilike() for the escaping to take effect.
    """
    escaped = (search or "").strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"
