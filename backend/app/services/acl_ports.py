"""ACL destination-port helpers.

The ACL UI accepts a compact port expression:
  - "443"
  - "80,443"
  - "8000-8010"
  - "80,443,8000-8010"

This module is intentionally dependency-free so the API validator, nft renderer
and policy simulator all use exactly the same parser.
"""

from __future__ import annotations

MAX_PORT_TERMS = 64


def normalize_port_spec(value: str | int | None) -> str | None:
    """Return a canonical comma-separated port expression, or None for all ports."""
    if value is None:
        return None

    raw = str(value).strip()
    if raw == "":
        return None

    terms = raw.split(",")
    if len(terms) > MAX_PORT_TERMS:
        raise ValueError(f"En fazla {MAX_PORT_TERMS} port/aralık girilebilir")

    normalized: list[str] = []
    seen: set[str] = set()
    for term in terms:
        item = term.strip()
        if not item:
            raise ValueError("Port listesi boş öğe içeremez")

        if "-" in item:
            parts = item.split("-")
            if len(parts) != 2:
                raise ValueError("Port aralığı start-end formatında olmalı")
            start = _parse_port(parts[0].strip())
            end = _parse_port(parts[1].strip())
            if start > end:
                raise ValueError("Port aralığında başlangıç bitişten büyük olamaz")
            norm = f"{start}-{end}" if start != end else str(start)
        else:
            norm = str(_parse_port(item))

        if norm not in seen:
            seen.add(norm)
            normalized.append(norm)

    return ",".join(normalized)


def legacy_rule_port_spec(rule) -> str | None:
    """Return the effective port spec for an ACL row.

    New rows use ``port_spec``. Older rows may only have the legacy integer
    ``port`` column, so callers should resolve through this helper.
    """
    port_spec = getattr(rule, "port_spec", None)
    if port_spec:
        return normalize_port_spec(port_spec)
    port = getattr(rule, "port", None)
    if port is None:
        return None
    return normalize_port_spec(port)


def port_terms(port_spec: str | None) -> list[str]:
    """Return normalized nft dport terms from a port spec."""
    normalized = normalize_port_spec(port_spec)
    return normalized.split(",") if normalized else []


def contains_port(port_spec: str | None, port: int | None) -> bool:
    """True when ``port`` is covered by ``port_spec``."""
    if port is None:
        return False
    if not 1 <= port <= 65535:
        return False

    for term in port_terms(port_spec):
        if "-" in term:
            start_s, end_s = term.split("-", 1)
            if int(start_s) <= port <= int(end_s):
                return True
        elif int(term) == port:
            return True
    return False


def single_port_or_none(port_spec: str | None) -> int | None:
    """Return an int only when the spec is exactly one concrete port."""
    terms = port_terms(port_spec)
    if len(terms) == 1 and "-" not in terms[0]:
        return int(terms[0])
    return None


def _parse_port(raw: str) -> int:
    if not raw or not raw.isdigit():
        raise ValueError("Port sayısal olmalı")
    port = int(raw)
    if port < 1 or port > 65535:
        raise ValueError("Port 1-65535 aralığında olmalı")
    return port
