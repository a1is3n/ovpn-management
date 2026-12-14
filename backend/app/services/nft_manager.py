"""nftables ACL manager — ATOMIC ruleset model.

The whole `inet ovpn_filter` table is regenerated from DB state and applied in a
single `nft -f -` transaction. This makes every firewall change all-or-nothing:
a failed apply leaves the *previous* good ruleset intact (no half-state), and
membership/rules can never drift from the DB because they are always rederived.

Isolated from the WireGuard panel's "filter" table (NFT_TABLE env), so the two
panels coexist on one host without clobbering each other's forward chain.
"""
import re
import json
import subprocess
from sqlalchemy.orm import Session
from backend.app.config import settings
from backend.app.models import VpnDevice, VpnUser, Group, AclRule
from backend.app.services import openvpn_manager
from backend.app.services.acl_ports import legacy_rule_port_spec, port_terms

# nftables table this panel owns. Override via NFT_TABLE env var.
NFT_TABLE = settings.NFT_TABLE


# ─── Identifier helpers ─────────────────────────────────────────────────────────

def safe_group_name(name: str) -> str:
    """Map a human group name to a valid nftables identifier slug.

    nft set/chain identifiers accept only [A-Za-z0-9_]. Lowercase, then
    replace every other character (spaces, hyphens, '&', '/', and non-ASCII
    such as Turkish ş/ı/ç/ö/ü/ğ) with '_'.
    """
    return re.sub(r"[^a-z0-9_]", "_", name.lower()).strip("_") or "group"


def group_nft_name(name: str, group_id: int | None = None) -> str:
    """Return a collision-safe nftables identifier suffix for a group.

    Different human names can normalize to the same slug (Dev Ops, Dev-Ops,
    Dev/Ops). Prefixing with the database id keeps group ACL sets isolated.
    """
    slug = safe_group_name(name)
    return f"g{group_id}_{slug}" if group_id is not None else slug


def group_set_name(name: str, group_id: int | None = None) -> str:
    return f"group_{group_nft_name(name, group_id)}"


def group_chain_name(name: str, group_id: int | None = None) -> str:
    return f"chain_{group_set_name(name, group_id)}"


# ─── Audit log ──────────────────────────────────────────────────────────────────

# Populated in both SIMULATION and PRODUCTION modes; surfaced via /api/groups/firewall/logs.
NFT_COMMAND_LOG: list = []


def _log_nft(entry: str) -> None:
    NFT_COMMAND_LOG.append(entry)
    if len(NFT_COMMAND_LOG) > 100:
        NFT_COMMAND_LOG.pop(0)


def get_simulated_rules_log() -> list:
    """Return the nftables audit log (works in SIMULATION and PRODUCTION)."""
    return NFT_COMMAND_LOG


def get_current_ruleset_lines(db: Session) -> list[str]:
    """Return the active nftables table as displayable lines.

    In SIMULATION there is no kernel table, so render the ruleset from DB using
    the same builder that rebuild_firewall uses. In PRODUCTION read the actual
    host table so the UI shows what nftables is enforcing right now.
    """
    if settings.ENV_MODE == "SIMULATION":
        return build_ruleset(db).splitlines()
    try:
        result = subprocess.run(
            ["nft", "list", "table", "inet", NFT_TABLE],
            check=True,
            capture_output=True,
            text=True,
        )
        return result.stdout.splitlines()
    except subprocess.CalledProcessError as e:
        err = (e.stderr or e.stdout or "").strip()
        return [f"[ERR] nft list table inet {NFT_TABLE} → {err or 'komut başarısız'}"]
    except Exception as e:
        return [f"[ERR] nft list table inet {NFT_TABLE} → {e}"]


# ─── Firewall health (degraded) state ───────────────────────────────────────────

# Set when an apply fails; surfaced via /api/health and the admin UI banner.
_firewall_degraded: bool = False
_firewall_degraded_reason: str = ""
# Set by the periodic drift detector when the live kernel table no longer matches
# what build_ruleset(db) would produce (e.g. someone ran `nft` by hand). Tracked
# separately from apply failures but surfaced through the same firewall status, so
# a passing drift check never masks a real apply failure and vice-versa.
_drift_degraded: bool = False
_drift_degraded_reason: str = ""


def set_firewall_degraded(reason: str) -> None:
    global _firewall_degraded, _firewall_degraded_reason
    _firewall_degraded = True
    _firewall_degraded_reason = reason
    print(f"[Firewall] DEGRADED: {reason}")


def clear_firewall_degraded() -> None:
    """Clear both the apply-failure and drift flags.

    Called on every successful rebuild (which re-applies the DB ruleset, fixing
    any drift) and by tests between cases."""
    global _firewall_degraded, _firewall_degraded_reason
    if _firewall_degraded:
        print("[Firewall] degraded state cleared — firewall healthy")
    _firewall_degraded = False
    _firewall_degraded_reason = ""
    clear_drift_degraded()


def set_drift_degraded(reason: str) -> None:
    global _drift_degraded, _drift_degraded_reason
    _drift_degraded = True
    _drift_degraded_reason = reason
    print(f"[Firewall] DRIFT: {reason}")


def clear_drift_degraded() -> None:
    global _drift_degraded, _drift_degraded_reason
    if _drift_degraded:
        print("[Firewall] drift state cleared — host matches DB")
    _drift_degraded = False
    _drift_degraded_reason = ""


def firewall_status() -> dict:
    reasons = [r for r in (_firewall_degraded_reason, _drift_degraded_reason) if r]
    return {"degraded": _firewall_degraded or _drift_degraded, "reason": "; ".join(reasons)}


def is_firewall_degraded() -> bool:
    return _firewall_degraded or _drift_degraded


# ─── nft execution ──────────────────────────────────────────────────────────────

def run_nft_file(script: str, label: str = "ruleset") -> bool:
    """Apply a full nft ruleset atomically via `nft -f -`.

    nftables applies the whole script as one transaction: either every command
    succeeds or none do, so a syntax/runtime error never leaves a half-built
    firewall. In SIMULATION the script is only logged.
    """
    if settings.ENV_MODE == "SIMULATION":
        _log_nft(f"[SIM] nft -f - ({label})")
        print(f"[SIMULATION] nft -f - ({label}):\n{script}")
        return True
    try:
        subprocess.run(["nft", "-f", "-"], input=script.encode(), check=True, capture_output=True)
        _log_nft(f"[OK]  nft -f - ({label})")
        return True
    except subprocess.CalledProcessError as e:
        err = e.stderr.decode(errors="replace").strip() if e.stderr else ""
        _log_nft(f"[ERR] nft -f - ({label}) → {err}")
        print(f"nftables error ({label}): {err}")
        return False
    except Exception as e:
        _log_nft(f"[ERR] nft -f - ({label}) → {e}")
        print(f"nftables unexpected error ({label}): {e}")
        return False


# ─── Ruleset generation ─────────────────────────────────────────────────────────

def _get_dns_ips(db: Session) -> list:
    """Read validated DNS server IPs from settings with safe fallback."""
    return openvpn_manager.get_dns_servers(db)


def _active_group_ips(db: Session, group_id: int) -> list[str]:
    """Assigned IPs of active devices belonging to active users in this group."""
    devices = (
        db.query(VpnDevice)
        .join(VpnUser)
        .filter(
            (VpnUser.group_id == group_id) | VpnUser.groups.any(Group.id == group_id),
            VpnDevice.is_active == True,
            VpnUser.is_active == True,
        )
        .all()
    )
    return [d.assigned_ip for d in devices]


def _active_profile_member_ips(db: Session) -> list[str]:
    """Active device IPs for users that belong to at least one access profile."""
    devices = (
        db.query(VpnDevice)
        .join(VpnUser)
        .filter(
            (VpnUser.group_id != None) | VpnUser.groups.any(),
            VpnDevice.is_active == True,
            VpnUser.is_active == True,
        )
        .all()
    )
    return sorted({d.assigned_ip for d in devices})


def active_global_rules(db: Session) -> list[AclRule]:
    """Active global ACL rules (group_id IS NULL), sorted by priority.

    Shared by build_ruleset and the read-only policy simulator so both evaluate
    the exact same rule set in the same order — the simulator can't drift from
    what the kernel enforces.
    """
    return sorted(
        db.query(AclRule).filter(AclRule.group_id == None, AclRule.is_active == True).all(),
        key=lambda r: (r.priority, r.id or 0),
    )


def active_group_rules(db: Session, group_id: int) -> list[AclRule]:
    """Active ACL rules for a group, sorted by priority (shared with simulator)."""
    return sorted(
        db.query(AclRule).filter(AclRule.group_id == group_id, AclRule.is_active == True).all(),
        key=lambda r: (r.priority, r.id or 0),
    )


def active_profile_rules(db: Session) -> list[AclRule]:
    """All active group/profile-scoped ACL rules, globally sorted by priority."""
    return sorted(
        db.query(AclRule).filter(AclRule.group_id != None, AclRule.is_active == True).all(),
        key=lambda r: (r.priority, r.id or 0),
    )


def _rule_lines(indent: str, rule: AclRule, source_expr: str = "") -> list[str]:
    """Emit nft rule line(s) for an ACL rule (one per protocol when port-scoped)."""
    action = "accept" if rule.action.upper() == "ALLOW" else "reject"
    rule_ports = port_terms(legacy_rule_port_spec(rule))
    prefix = f"{source_expr} " if source_expr else ""
    if rule_ports:
        protocols = (
            [rule.protocol.lower()] if rule.protocol and rule.protocol.lower() in ("tcp", "udp")
            else ["tcp", "udp"]
        )
        return [
            f"{indent}{prefix}ip daddr {rule.target_network} {proto} dport {term} {action}"
            for proto in protocols
            for term in rule_ports
        ]
    return [f"{indent}{prefix}ip daddr {rule.target_network} {action}"]


# Base chains that carry the VPN policy: forwarded traffic and traffic to the
# server itself.
_POLICY_HOOKS = ("forward", "input")


def build_ruleset(db: Session) -> str:
    """Render the full `table inet <NFT_TABLE> { ... }` body from current DB state.

    Layout mirrors the previous command-by-command model:
      - one named set per group/profile (active member device IPs)
      - one all-profile-members set for global rules/DNS
      - chain_global: active global ALLOW/DENY rules + DNS accepts
      - forward and input base chains (identical): global chain, all profile
        rules with source-set predicates, then subnet reject
    """
    groups = db.query(Group).all()
    global_rules = active_global_rules(db)
    profile_rules = active_profile_rules(db)
    dns_ips = _get_dns_ips(db)

    L: list[str] = [f"table inet {NFT_TABLE} {{"]

    # Named sets — membership derived from DB (active devices of active users)
    for g in groups:
        ips = _active_group_ips(db, g.id)
        L.append(f"\tset {group_set_name(g.name, g.id)} {{")
        L.append("\t\ttype ipv4_addr")
        if ips:
            L.append(f"\t\telements = {{ {', '.join(ips)} }}")
        L.append("\t}")

    member_ips = _active_profile_member_ips(db)
    L.append("\tset active_profile_members {")
    L.append("\t\ttype ipv4_addr")
    if member_ips:
        L.append(f"\t\telements = {{ {', '.join(member_ips)} }}")
    L.append("\t}")

    # Global chain — evaluated first from every group chain
    L.append("\tchain chain_global {")
    for rule in global_rules:
        L.extend(_rule_lines("\t\t", rule))
    for dns in dns_ips:
        L.append(f"\t\tip daddr {dns} accept")
    L.append("\t}")

    group_map = {g.id: g for g in groups}

    # Forward base chain: global/shared rules first, then every profile rule.
    # A device may be in multiple profile sets, so rules are emitted with
    # `ip saddr @set` predicates instead of jumping into the first matching group
    # chain and accidentally rejecting before later profiles can allow traffic.
    policy = ["\t\tip saddr @active_profile_members jump chain_global"]
    for rule in profile_rules:
        group = group_map.get(rule.group_id)
        if group:
            policy.extend(_rule_lines("\t\t", rule, f"ip saddr @{group_set_name(group.name, group.id)}"))
    if settings.OPENVPN_SUBNET:
        # ungrouped / deleted device IPs → zero access
        policy.append(f"\t\tip saddr {settings.OPENVPN_SUBNET} reject")
    # The same policy on both hooks. Traffic to the VPN server's own addresses
    # (the tunnel gateway, the host's LAN IP — SSH and anything else bound to
    # 0.0.0.0) never crosses `forward`, so without an input chain a client with
    # no profile still reached the host itself. The host is treated as one
    # more destination: allowed exactly when an ACL rule allows its address.
    for hook in _POLICY_HOOKS:
        L.append(f"\tchain {hook} {{")
        L.append(f"\t\ttype filter hook {hook} priority filter; policy accept;")
        L.extend(policy)
        L.append("\t}")

    L.append("}")
    return "\n".join(L)


def _atomic_script(body: str) -> str:
    """Wrap a table body so the table is replaced atomically.

    `add` ensures the table exists (so `delete` never errors on first boot),
    `delete` clears it, then the body recreates it — all in one transaction.
    """
    return f"add table inet {NFT_TABLE}\ndelete table inet {NFT_TABLE}\n{body}\n"


# ─── Public entry points ────────────────────────────────────────────────────────

def rebuild_firewall(db: Session) -> bool:
    """Regenerate and atomically apply the entire firewall from DB state.

    The single entry point every mutation (and startup) calls. On success the
    degraded flag is cleared; on failure it is set and the previous good ruleset
    remains active (atomic apply). Returns True on success.
    """
    ok = run_nft_file(_atomic_script(build_ruleset(db)), "rebuild")
    if ok:
        clear_firewall_degraded()
    else:
        set_firewall_degraded("nftables ruleset uygulanamadı (rebuild başarısız) — kurallar güncellenmemiş olabilir")
    return ok


def apply_emergency_lockdown() -> bool:
    """Fail-closed fallback: reject all VPN-subnet forwarding.

    Used only when the startup rebuild fails — better to deny everyone than to
    leave stale rules from a previous run granting access. Keeps the degraded
    flag set so the UI/health endpoint still report the problem.
    """
    body = [f"table inet {NFT_TABLE} {{"]
    for hook in _POLICY_HOOKS:
        body.append(f"\tchain {hook} {{")
        body.append(f"\t\ttype filter hook {hook} priority filter; policy accept;")
        if settings.OPENVPN_SUBNET:
            body.append(f"\t\tip saddr {settings.OPENVPN_SUBNET} reject")
        body.append("\t}")
    body.append("}")
    ok = run_nft_file(_atomic_script("\n".join(body)), "emergency-lockdown")
    if ok:
        print("[Firewall] emergency lockdown applied — all VPN-subnet forwarding rejected")
    else:
        print("[Firewall] CRITICAL: emergency lockdown FAILED — host firewall state unknown")
    return ok


# ─── Drift detection ──────────────────────────────────────────────────────────
# An out-of-band `nft` change (manual flush, add/delete rule, edit a set) is
# invisible until the next mutation rebuilds the table. detect_drift() compares
# the LIVE kernel table against what build_ruleset(db) would produce and flags a
# drift so the admin banner + /api/health surface it. It is read-only and never
# patches the host — the admin repairs via reconcile (a full atomic rebuild).
#
# To stay false-positive-free across nft's formatting/handle differences, it
# compares only robustly-comparable, security-critical facts: each named set's
# membership and the per-chain rule count (both derived identically on both
# sides). A full semantic rule diff is intentionally out of scope — counts plus
# set membership catch flushes, deletions, additions and table loss.

def _coerce_elem(elem) -> str:
    """Render one `nft -j` set element to a comparable string."""
    if isinstance(elem, str):
        return elem
    if isinstance(elem, dict):
        if "prefix" in elem and isinstance(elem["prefix"], dict):
            p = elem["prefix"]
            return f"{p.get('addr')}/{p.get('len')}"
        if "val" in elem:
            return _coerce_elem(elem["val"])
    return str(elem)


def _live_ruleset_json() -> dict | None:
    """Parsed `nft -j list table inet <NFT_TABLE>`, or None if missing/unreadable.

    Split out so tests can inject a crafted payload without a real kernel table.
    """
    try:
        result = subprocess.run(
            ["nft", "-j", "list", "table", "inet", NFT_TABLE],
            check=True, capture_output=True, text=True,
        )
        return json.loads(result.stdout)
    except Exception as e:  # CalledProcessError (table gone), JSONDecodeError, OSError
        print(f"[Firewall] drift: cannot read live ruleset ({e})")
        return None


def _parse_live_state(payload: dict) -> tuple[dict, dict]:
    """Extract {set_name: {elements}} and {chain_name: rule_count} from nft -j JSON.

    Chain declarations are recorded too (count 0), so a manually added chain is
    visible to the drift check even before any rule lands in it."""
    live_sets: dict[str, set[str]] = {}
    live_counts: dict[str, int] = {}
    for item in payload.get("nftables", []):
        if "set" in item:
            s = item["set"]
            if s.get("table") != NFT_TABLE:
                continue
            live_sets[s["name"]] = {_coerce_elem(e) for e in (s.get("elem") or [])}
        elif "chain" in item:
            c = item["chain"]
            if c.get("table") != NFT_TABLE:
                continue
            live_counts.setdefault(c["name"], 0)
        elif "rule" in item:
            r = item["rule"]
            if r.get("table") != NFT_TABLE:
                continue
            chain = r.get("chain")
            live_counts[chain] = live_counts.get(chain, 0) + 1
    return live_sets, live_counts


def _expected_state(db: Session) -> tuple[dict, dict]:
    """Derive expected {set: {elements}} and {chain: rule_count} from the DB —
    using the SAME builders rebuild_firewall uses, so the counts match exactly
    what was last applied (including per-rule protocol/port-term expansion)."""
    groups = db.query(Group).all()
    expected_sets: dict[str, set[str]] = {}
    for g in groups:
        expected_sets[group_set_name(g.name, g.id)] = set(_active_group_ips(db, g.id))
    expected_sets["active_profile_members"] = set(_active_profile_member_ips(db))

    global_rules = active_global_rules(db)
    profile_rules = active_profile_rules(db)
    dns_ips = _get_dns_ips(db)
    group_map = {g.id: g for g in groups}

    global_count = sum(len(_rule_lines("", r)) for r in global_rules) + len(dns_ips)
    forward_count = 1  # ip saddr @active_profile_members jump chain_global
    for r in profile_rules:
        g = group_map.get(r.group_id)
        if g:
            forward_count += len(_rule_lines("", r, f"ip saddr @{group_set_name(g.name, g.id)}"))
    if settings.OPENVPN_SUBNET:
        forward_count += 1  # subnet catch-all reject

    counts = {"chain_global": global_count}
    counts.update({hook: forward_count for hook in _POLICY_HOOKS})
    return expected_sets, counts


def _evaluate_drift(db: Session, payload: dict | None) -> dict:
    """Pure drift evaluation against a (possibly None) live payload.

    Split from detect_drift so it can be tested with a crafted payload without a
    real kernel or flipping ENV_MODE (which the background poller also reads).
    """
    if payload is None:
        reason = f"nftables tablosu (inet {NFT_TABLE}) okunamadı — silinmiş veya bozulmuş olabilir"
        set_drift_degraded(reason)
        return {"checked": True, "drift": True, "reason": reason, "problems": [reason]}

    expected_sets, expected_counts = _expected_state(db)
    live_sets, live_counts = _parse_live_state(payload)

    problems: list[str] = []
    for name, ips in expected_sets.items():
        if name not in live_sets:
            problems.append(f"set eksik: {name}")
        elif live_sets[name] != ips:
            problems.append(f"set üyeliği farklı: {name}")
    for name in live_sets:
        if name not in expected_sets:
            problems.append(f"beklenmeyen set: {name}")
    for chain, count in expected_counts.items():
        if live_counts.get(chain, 0) != count:
            problems.append(f"{chain} kural sayısı farklı (beklenen {count}, canlı {live_counts.get(chain, 0)})")
    for chain in live_counts:
        if chain not in expected_counts:
            problems.append(f"beklenmeyen chain: {chain} ({live_counts[chain]} kural)")

    if problems:
        reason = "nftables host kuralları DB'den sapmış: " + "; ".join(problems[:5])
        set_drift_degraded(reason)
        return {"checked": True, "drift": True, "reason": reason, "problems": problems}

    clear_drift_degraded()
    return {"checked": True, "drift": False, "reason": "", "problems": []}


def detect_drift(db: Session) -> dict:
    """Compare the live kernel table to DB-expected state; flag drift if they differ.

    Returns {checked, drift, reason, problems}. Sets the drift-degraded flag on
    drift and clears it when healthy. No-op (checked=False) in SIMULATION, where
    there is no kernel table.
    """
    if settings.ENV_MODE == "SIMULATION":
        return {"checked": False, "drift": False, "reason": "", "problems": []}
    return _evaluate_drift(db, _live_ruleset_json())
