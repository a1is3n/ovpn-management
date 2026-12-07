"""Read-only ACL policy simulator — "can device X reach IP:port?".

Evaluates the SAME rule set the nftables firewall is built from
(`nft_manager.active_global_rules` / `active_group_rules` + DNS accepts), in the
SAME order as `nft_manager.build_ruleset`, without touching the host. The verdict
therefore matches what the kernel would actually do:

    forward chain: only active devices of active users are in a group set;
                   everything else hits the subnet catch-all reject (zero access)
    jump chain_global → active global rules (priority order) → DNS accepts
    → active group rules (priority order) → strict default reject

A device whose user is ungrouped, or which (or whose user) is inactive, is not a
member of any nft set, so the forward chain rejects its subnet traffic outright.
"""
import ipaddress

from sqlalchemy.orm import Session

from backend.app.models import VpnDevice
from backend.app.services import nft_manager, openvpn_manager
from backend.app.services.acl_ports import contains_port, legacy_rule_port_spec


def _ip_in(target_network: str, dest_ip: ipaddress.IPv4Address) -> bool:
    try:
        return dest_ip in ipaddress.ip_network(target_network, strict=False)
    except ValueError:
        return False


def _rule_matches(rule, dest_ip, port, proto) -> bool:
    """Does this ACL rule match the simulated packet? Mirrors nft_manager._rule_lines.

    A port-less rule (`ip daddr NET <action>`) matches every port/protocol to the
    network. A port-scoped rule expands to `tcp dport` / `udp dport` lines for
    every configured port/range, so it matches only when the queried port is
    covered and the queried protocol is one the rule covers (its own, or both
    when the rule leaves protocol blank).
    An unspecified query port does not match a port-scoped rule; an unspecified
    protocol with a specified port matches when either expanded protocol line
    would match.
    """
    if not _ip_in(rule.target_network, dest_ip):
        return False
    port_spec = legacy_rule_port_spec(rule)
    if port_spec is None:
        return True  # rule covers all ports/protocols to this network
    if not contains_port(port_spec, port):
        return False
    rule_protos = (
        [rule.protocol.lower()] if (rule.protocol and rule.protocol.lower() in ("tcp", "udp"))
        else ["tcp", "udp"]
    )
    if proto is None:
        return True  # unspecified proto matches at least one expanded dport line
    return proto.lower() in rule_protos


def _rule_repr(rule) -> dict:
    return {
        "id": rule.id,
        "scope": "global" if rule.group_id is None else "group",
        "target_network": rule.target_network,
        "action": rule.action.upper(),
        "port": rule.port,
        "port_spec": legacy_rule_port_spec(rule),
        "protocol": rule.protocol,
        "priority": rule.priority,
        "description": rule.description,
    }


def simulate(db: Session, device: VpnDevice, dest_ip_raw: str,
             port: int | None, proto: str | None) -> dict:
    """Return a decision dict for (device → dest_ip[:port/proto]).

    Raises ValueError on a malformed destination IP (router maps it to 400).
    """
    try:
        dest_ip = ipaddress.ip_address((dest_ip_raw or "").strip())
    except ValueError:
        raise ValueError("Geçerli bir IPv4 hedef adresi girin")
    if dest_ip.version != 4:
        raise ValueError("Yalnızca IPv4 hedefleri desteklenir")

    user = device.user
    groups = list(user.groups) if user else []
    if user and user.group and all(g.id != user.group.id for g in groups):
        groups.insert(0, user.group)
    group_ids = {g.id for g in groups}
    primary_group = groups[0] if groups else None
    trace: list[dict] = []

    base = {
        "device_id": device.id,
        "device_name": device.name,
        "device_username": device.device_username,
        "device_ip": device.assigned_ip,
        "user_email": user.email if user else None,
        "group_id": primary_group.id if primary_group else None,
        "group_name": ", ".join(g.name for g in groups) if groups else None,
        "dest_ip": str(dest_ip),
        "port": port,
        "protocol": proto,
    }

    def result(allowed: bool, decision: str, matched, reason: str) -> dict:
        return {**base, "allowed": allowed, "decision": decision,
                "matched_rule": matched, "reason": reason, "trace": trace}

    # Forward chain membership: only active devices of active users are in a set.
    if not device.is_active:
        return result(False, "REJECT", None,
                      "Cihaz pasif — firewall set'inde değil → subnet catch-all reddi (sıfır erişim)")
    if not user or not user.is_active:
        return result(False, "REJECT", None,
                      "Kullanıcı pasif — firewall set'inde değil → subnet catch-all reddi (sıfır erişim)")
    if not group_ids:
        return result(False, "REJECT", None,
                      "Kullanıcı gruba/erişim profiline ait değil — forward zinciri subnet'i reddeder (sıfır erişim)")

    # jump chain_global → active global rules (priority order)
    for rule in nft_manager.active_global_rules(db):
        matched = _rule_matches(rule, dest_ip, port, proto)
        trace.append({**_rule_repr(rule), "matched": matched})
        if matched:
            allow = rule.action.upper() == "ALLOW"
            return result(allow, "ACCEPT" if allow else "REJECT", _rule_repr(rule),
                          f"Global {rule.action.upper()} kuralı eşleşti (chain_global)")

    # DNS accepts — appended after global rules inside chain_global
    for dns in openvpn_manager.get_dns_servers(db):
        target = dns if "/" in str(dns) else f"{dns}/32"
        if _ip_in(target, dest_ip):
            entry = {"scope": "dns", "target_network": str(dns), "action": "ALLOW", "matched": True}
            trace.append(entry)
            return result(True, "ACCEPT",
                          {"scope": "dns", "target_network": str(dns), "action": "ALLOW"},
                          "DNS sunucusuna izin (chain_global DNS accept)")

    # profile-scoped rules across every assigned profile (global priority order)
    for rule in nft_manager.active_profile_rules(db):
        if rule.group_id not in group_ids:
            continue
        matched = _rule_matches(rule, dest_ip, port, proto)
        trace.append({**_rule_repr(rule), "matched": matched})
        if matched:
            allow = rule.action.upper() == "ALLOW"
            return result(allow, "ACCEPT" if allow else "REJECT", _rule_repr(rule),
                          f"Erişim profili {rule.action.upper()} kuralı eşleşti")

    # strict default deny: group chain's trailing reject, or the forward subnet
    # catch-all for a group that has no rules of its own — same REJECT either way.
    return result(False, "REJECT", None,
                  "Hiçbir kural eşleşmedi — varsayılan strict reddi (sıfır erişim)")
