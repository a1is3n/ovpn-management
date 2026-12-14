"""Tests for the two ACL operations features:

  1. ACL audit trail — every group/rule mutation lands in SystemLog with a
     structured before/after payload.
  2. Policy simulator — a read-only evaluator that mirrors the nftables ruleset
     (nft_manager.build_ruleset) order exactly, so its verdict matches the kernel.
"""
import itertools
import json

import pytest

from backend.app.models import VpnUser, VpnDevice, Group, AclRule, SystemLog
from backend.app.services import acl_simulator, nft_manager, openvpn_manager

_seq = itertools.count(1)


@pytest.fixture(autouse=True)
def _isolate(app_client, db):
    """app_client forces the session-scoped app to start (creates tables). Global
    ACL rules (group_id IS NULL) are shared state on the session DB, so clear them
    before each test; group-scoped rules stay isolated by their unique group."""
    db.query(AclRule).filter(AclRule.group_id == None).delete()
    db.commit()
    return app_client


# ── helpers ───────────────────────────────────────────────────────────────────

def _mk_group(db, name="SimGrp"):
    g = Group(name=name)
    db.add(g)
    db.commit()
    db.refresh(g)
    return g


def _mk_device(db, group=None, active=True, user_active=True, email=None):
    n = next(_seq)
    user = VpnUser(email=email or f"sim-{n}@test.com", passcode_hash="x",
                   is_active=user_active, group_id=group.id if group else None)
    db.add(user)
    db.commit()
    db.refresh(user)
    dev = VpnDevice(name="Dev", user_id=user.id,
                    device_username=f"sim_dev_{n}",
                    assigned_ip=f"10.9.{n // 200}.{n % 200 + 10}", is_active=active)
    db.add(dev)
    db.commit()
    db.refresh(dev)
    return dev


def _rule(db, *, group_id, net, action="ALLOW", priority=100, port=None, port_spec=None, proto=None):
    r = AclRule(group_id=group_id, target_network=net, action=action,
                priority=priority, port=port, port_spec=port_spec, protocol=proto, is_active=True)
    db.add(r)
    db.commit()
    return r


def _sim(db, dev, ip, port=None, proto=None):
    return acl_simulator.simulate(db, dev, ip, port, proto)


# ── simulator: membership / forward-chain semantics ───────────────────────────

def test_ungrouped_device_is_rejected(db):
    dev = _mk_device(db, group=None)
    out = _sim(db, dev, "10.20.0.5")
    assert out["allowed"] is False and out["decision"] == "REJECT"
    assert "grub" in out["reason"].lower()


def test_inactive_device_is_rejected(db):
    g = _mk_group(db, "InactGrp")
    _rule(db, group_id=g.id, net="10.20.0.0/24", action="ALLOW")
    dev = _mk_device(db, group=g, active=False)
    out = _sim(db, dev, "10.20.0.5")
    assert out["allowed"] is False and "pasif" in out["reason"].lower()


def test_inactive_user_is_rejected(db):
    g = _mk_group(db, "InactUserGrp")
    _rule(db, group_id=g.id, net="10.20.0.0/24", action="ALLOW")
    dev = _mk_device(db, group=g, user_active=False)
    out = _sim(db, dev, "10.20.0.5")
    assert out["allowed"] is False and out["decision"] == "REJECT"


# ── simulator: rule matching & precedence ─────────────────────────────────────

def test_global_allow_accepts(db):
    g = _mk_group(db, "GlobAllowGrp")
    _rule(db, group_id=None, net="10.20.0.0/24", action="ALLOW")
    dev = _mk_device(db, group=g)
    out = _sim(db, dev, "10.20.0.5")
    assert out["allowed"] is True and out["decision"] == "ACCEPT"
    assert out["matched_rule"]["scope"] == "global"


def test_group_allow_accepts(db):
    g = _mk_group(db, "GrpAllowGrp")
    _rule(db, group_id=g.id, net="10.50.0.0/16", action="ALLOW")
    dev = _mk_device(db, group=g)
    out = _sim(db, dev, "10.50.7.7")
    assert out["allowed"] is True
    assert out["matched_rule"]["scope"] == "group"


def test_multiple_access_profiles_are_additive(db):
    oracle = _mk_group(db, "OracleProfileSim")
    rdp = _mk_group(db, "RdpProfileSim")
    _rule(db, group_id=oracle.id, net="10.91.0.0/16", action="ALLOW")
    _rule(db, group_id=rdp.id, net="10.92.0.0/16", action="ALLOW")
    dev = _mk_device(db, group=oracle)
    dev.user.groups.append(rdp)
    db.commit()

    assert _sim(db, dev, "10.91.1.5")["allowed"] is True
    assert _sim(db, dev, "10.92.1.5")["allowed"] is True
    assert _sim(db, dev, "10.93.1.5")["allowed"] is False


def test_no_match_defaults_to_reject(db):
    g = _mk_group(db, "DefaultDenyGrp")
    _rule(db, group_id=g.id, net="10.50.0.0/16", action="ALLOW")
    dev = _mk_device(db, group=g)
    out = _sim(db, dev, "172.16.0.1")
    assert out["allowed"] is False
    assert out["matched_rule"] is None
    assert "strict" in out["reason"].lower()


def test_global_evaluated_before_group(db):
    """chain_global is jumped first, so a global DENY beats a group ALLOW."""
    g = _mk_group(db, "GlobBeatsGrp")
    _rule(db, group_id=None, net="10.20.0.5/32", action="DENY", priority=10)
    _rule(db, group_id=g.id, net="10.20.0.0/24", action="ALLOW", priority=10)
    dev = _mk_device(db, group=g)
    out = _sim(db, dev, "10.20.0.5")
    assert out["allowed"] is False
    assert out["matched_rule"]["scope"] == "global" and out["matched_rule"]["action"] == "DENY"


def test_priority_first_match_wins(db):
    """Within a chain, the lower-priority (earlier) rule decides — nft first-match."""
    g = _mk_group(db, "PrioGrp")
    # ALLOW /24 at priority 10 fires before the more-specific DENY /32 at 20
    _rule(db, group_id=None, net="10.20.0.0/24", action="ALLOW", priority=10)
    _rule(db, group_id=None, net="10.20.0.5/32", action="DENY", priority=20)
    dev = _mk_device(db, group=g)
    out = _sim(db, dev, "10.20.0.5")
    assert out["allowed"] is True and out["matched_rule"]["action"] == "ALLOW"


def test_same_priority_rules_use_creation_order(db):
    """Same-priority rules are deterministic: lower DB id renders/evaluates first."""
    g = _mk_group(db, "TiePrioGrp")
    first = _rule(db, group_id=None, net="10.44.0.0/24", action="ALLOW", priority=10)
    second = _rule(db, group_id=None, net="10.44.0.5/32", action="DENY", priority=10)
    dev = _mk_device(db, group=g)
    out = _sim(db, dev, "10.44.0.5")
    assert first.id < second.id
    assert out["allowed"] is True
    assert out["matched_rule"]["id"] == first.id


# ── simulator: port / protocol scoping ────────────────────────────────────────

def test_port_scoped_rule_matches_only_that_port(db):
    g = _mk_group(db, "PortGrp")
    _rule(db, group_id=g.id, net="10.60.0.0/24", action="ALLOW", port=443, proto="tcp")
    dev = _mk_device(db, group=g)
    assert _sim(db, dev, "10.60.0.5", 443, "tcp")["allowed"] is True
    assert _sim(db, dev, "10.60.0.5", 22, "tcp")["allowed"] is False     # wrong port
    assert _sim(db, dev, "10.60.0.5", 443, "udp")["allowed"] is False    # wrong proto


def test_mixed_port_spec_matches_list_and_ranges(db):
    g = _mk_group(db, "MixedPortGrp")
    _rule(db, group_id=g.id, net="10.62.0.0/24", action="ALLOW",
          port_spec="80,443,8000-8010", proto="tcp")
    dev = _mk_device(db, group=g)

    assert _sim(db, dev, "10.62.0.5", 80, "tcp")["allowed"] is True
    assert _sim(db, dev, "10.62.0.5", 443, "tcp")["allowed"] is True
    matched = _sim(db, dev, "10.62.0.5", 8005, "tcp")
    assert matched["allowed"] is True
    assert matched["matched_rule"]["port_spec"] == "80,443,8000-8010"

    assert _sim(db, dev, "10.62.0.5", 7999, "tcp")["allowed"] is False
    assert _sim(db, dev, "10.62.0.5", 443, "udp")["allowed"] is False


def test_mixed_port_spec_renders_to_nft_terms(db):
    g = _mk_group(db, "NftMixedPortGrp")
    _rule(db, group_id=g.id, net="10.63.0.0/24", action="ALLOW",
          port_spec="80,443,8000-8010", proto="tcp")

    script = nft_manager.build_ruleset(db)
    assert "ip daddr 10.63.0.0/24 tcp dport 80 accept" in script
    assert "ip daddr 10.63.0.0/24 tcp dport 443 accept" in script
    assert "ip daddr 10.63.0.0/24 tcp dport 8000-8010 accept" in script


def test_portless_rule_matches_any_port(db):
    g = _mk_group(db, "AnyPortGrp")
    _rule(db, group_id=g.id, net="10.61.0.0/24", action="ALLOW")
    dev = _mk_device(db, group=g)
    assert _sim(db, dev, "10.61.0.9", 22, "tcp")["allowed"] is True
    assert _sim(db, dev, "10.61.0.9", 53, "udp")["allowed"] is True


# ── simulator: DNS accepts ────────────────────────────────────────────────────

def test_dns_server_is_accepted(db):
    g = _mk_group(db, "DnsGrp")
    dev = _mk_device(db, group=g)
    dns_ips = openvpn_manager.get_dns_servers(db)
    assert dns_ips, "expected default DNS servers configured"
    assert _sim(db, dev, dns_ips[0])["allowed"] is True
    assert _sim(db, dev, dns_ips[0])["matched_rule"]["scope"] == "dns"
    # a non-DNS, unmatched destination still rejects
    assert _sim(db, dev, "203.0.113.200")["allowed"] is False


# ── simulator: API endpoint ───────────────────────────────────────────────────

def test_simulate_endpoint(app_client, admin_headers, db):
    g = _mk_group(db, "ApiSimGrp")
    _rule(db, group_id=g.id, net="10.70.0.0/24", action="ALLOW")
    dev = _mk_device(db, group=g)

    r = app_client.post("/api/groups/simulate", headers=admin_headers,
                        json={"device_id": dev.id, "dest_ip": "10.70.0.5", "port": 443, "protocol": "tcp"})
    assert r.status_code == 200, r.text
    assert r.json()["allowed"] is True

    bad = app_client.post("/api/groups/simulate", headers=admin_headers,
                          json={"device_id": dev.id, "dest_ip": "not-an-ip"})
    assert bad.status_code == 400
    missing = app_client.post("/api/groups/simulate", headers=admin_headers,
                              json={"device_id": 999999, "dest_ip": "10.0.0.1"})
    assert missing.status_code == 404


def test_acl_rule_api_accepts_port_spec_formats(app_client, admin_headers):
    g = app_client.post("/api/groups", headers=admin_headers,
                        json={"name": "PortSpecApiGrp"}).json()

    single = app_client.post("/api/groups/rules", headers=admin_headers,
                             json={"group_id": g["id"], "target_network": "10.71.0.0/24",
                                   "action": "ALLOW", "port_spec": " 443 ", "protocol": " tcp "})
    assert single.status_code == 201, single.text
    assert single.json()["port"] == 443
    assert single.json()["port_spec"] == "443"
    assert single.json()["protocol"] == "tcp"

    mixed = app_client.post("/api/groups/rules", headers=admin_headers,
                            json={"group_id": g["id"], "target_network": "10.72.0.0/24",
                                  "action": "ALLOW", "port_spec": "80, 443, 8000-8010"})
    assert mixed.status_code == 201, mixed.text
    assert mixed.json()["port"] is None
    assert mixed.json()["port_spec"] == "80,443,8000-8010"


@pytest.mark.parametrize("port_spec", ["0", "65536", "90-80", "80,,443", "abc", "80-90-100"])
def test_acl_rule_api_rejects_bad_port_spec(app_client, admin_headers, port_spec):
    g = app_client.post("/api/groups", headers=admin_headers,
                        json={"name": f"BadPortSpec{port_spec}".replace(",", "c").replace("-", "d")}).json()
    r = app_client.post("/api/groups/rules", headers=admin_headers,
                        json={"group_id": g["id"], "target_network": "10.73.0.0/24",
                              "action": "ALLOW", "port_spec": port_spec})
    assert r.status_code == 400


def test_acl_rule_update_can_move_between_profiles_and_global(app_client, admin_headers):
    src = app_client.post("/api/groups", headers=admin_headers,
                          json={"name": "MoveRuleSrc"}).json()
    dst = app_client.post("/api/groups", headers=admin_headers,
                          json={"name": "MoveRuleDst"}).json()
    created = app_client.post(
        "/api/groups/rules",
        headers=admin_headers,
        json={"group_id": src["id"], "target_network": "10.74.0.0/24", "action": "ALLOW"},
    )
    assert created.status_code == 201, created.text
    rid = created.json()["id"]

    moved = app_client.patch(
        f"/api/groups/rules/{rid}",
        headers=admin_headers,
        json={"group_id": dst["id"], "target_network": "10.74.0.0/24", "action": "DENY"},
    )
    assert moved.status_code == 200, moved.text
    assert moved.json()["group_id"] == dst["id"]
    assert moved.json()["action"] == "DENY"

    globalized = app_client.patch(
        f"/api/groups/rules/{rid}",
        headers=admin_headers,
        json={"group_id": None, "target_network": "10.74.0.0/24", "action": "ALLOW"},
    )
    assert globalized.status_code == 200, globalized.text
    assert globalized.json()["group_id"] is None


def test_rule_partial_update_preserves_unsent_fields(app_client, admin_headers):
    """PATCH applies only the sent fields. Editing the target network must NOT
    silently re-enable a disabled rule (B1) or relocate it to global scope (B2);
    priority/port/protocol survive too."""
    g = app_client.post("/api/groups", headers=admin_headers,
                        json={"name": "PartialEdit"}).json()
    created = app_client.post("/api/groups/rules", headers=admin_headers, json={
        "group_id": g["id"], "target_network": "10.90.0.0/24", "action": "ALLOW",
        "priority": 42, "port_spec": "443", "protocol": "tcp",
    })
    assert created.status_code == 201, created.text
    rid = created.json()["id"]

    # Disable via the dedicated toggle endpoint.
    tr = app_client.patch(f"/api/groups/rules/{rid}/toggle", headers=admin_headers)
    assert tr.status_code == 200 and tr.json()["is_active"] is False

    # Edit only the destination network.
    up = app_client.patch(f"/api/groups/rules/{rid}", headers=admin_headers,
                          json={"target_network": "10.90.5.0/24"})
    assert up.status_code == 200, up.text
    body = up.json()
    assert body["target_network"] == "10.90.5.0/24"
    assert body["is_active"] is False        # B1: not re-enabled
    assert body["group_id"] == g["id"]        # B2: not moved to global
    assert body["priority"] == 42
    assert body["port_spec"] == "443"
    assert body["protocol"] == "tcp"


def test_rule_full_edit_keeps_disabled_state(app_client, admin_headers):
    """Mirrors the frontend edit modal, which now sends the rule's real is_active
    in a full body — editing a disabled rule must keep it disabled."""
    g = app_client.post("/api/groups", headers=admin_headers,
                        json={"name": "FullEdit"}).json()
    rid = app_client.post("/api/groups/rules", headers=admin_headers, json={
        "group_id": g["id"], "target_network": "10.91.0.0/24", "action": "ALLOW",
    }).json()["id"]
    app_client.patch(f"/api/groups/rules/{rid}/toggle", headers=admin_headers)  # disable

    up = app_client.patch(f"/api/groups/rules/{rid}", headers=admin_headers, json={
        "group_id": g["id"], "target_network": "10.91.0.0/24", "action": "DENY",
        "priority": 100, "port_spec": None, "protocol": None, "is_active": False,
    })
    assert up.status_code == 200, up.text
    assert up.json()["is_active"] is False
    assert up.json()["action"] == "DENY"


def test_rule_partial_update_can_clear_ports(app_client, admin_headers):
    """Explicitly sending port_spec: null clears a previously port-scoped rule."""
    g = app_client.post("/api/groups", headers=admin_headers,
                        json={"name": "ClearPorts"}).json()
    rid = app_client.post("/api/groups/rules", headers=admin_headers, json={
        "group_id": g["id"], "target_network": "10.92.0.0/24", "action": "ALLOW",
        "port_spec": "443", "protocol": "tcp",
    }).json()["id"]

    up = app_client.patch(f"/api/groups/rules/{rid}", headers=admin_headers,
                          json={"port_spec": None, "protocol": None})
    assert up.status_code == 200, up.text
    body = up.json()
    assert body["port_spec"] is None
    assert body["port"] is None
    assert body["protocol"] is None


def test_acl_rule_update_rejects_missing_target_profile(app_client, admin_headers):
    g = app_client.post("/api/groups", headers=admin_headers,
                        json={"name": "MissingMoveSrc"}).json()
    created = app_client.post(
        "/api/groups/rules",
        headers=admin_headers,
        json={"group_id": g["id"], "target_network": "10.75.0.0/24", "action": "ALLOW"},
    )
    assert created.status_code == 201, created.text

    moved = app_client.patch(
        f"/api/groups/rules/{created.json()['id']}",
        headers=admin_headers,
        json={"group_id": 999999, "target_network": "10.75.0.0/24", "action": "ALLOW"},
    )
    assert moved.status_code == 404


# ── ACL rollback (C2) ──────────────────────────────────────────────────────────

def _last_log(db, event_type):
    db.expire_all()
    return (db.query(SystemLog)
            .filter(SystemLog.event_type == event_type)
            .order_by(SystemLog.id.desc()).first())


def test_rollback_update_reverts_rule(app_client, admin_headers, db):
    g = app_client.post("/api/groups", headers=admin_headers, json={"name": "RbUpd"}).json()
    rid = app_client.post("/api/groups/rules", headers=admin_headers, json={
        "group_id": g["id"], "target_network": "10.100.0.0/24", "action": "ALLOW", "priority": 100,
    }).json()["id"]
    app_client.patch(f"/api/groups/rules/{rid}", headers=admin_headers, json={
        "target_network": "10.100.5.0/24", "action": "DENY", "priority": 10,
    })

    log = _last_log(db, "ACL_RULE_UPDATE")
    r = app_client.post("/api/groups/rules/restore", headers=admin_headers, json={"log_id": log.id})
    assert r.status_code == 200, r.text
    rule = r.json()["rule"]
    assert rule["target_network"] == "10.100.0.0/24"
    assert rule["action"] == "ALLOW"
    assert rule["priority"] == 100
    assert rule["id"] == rid  # restored in place


def test_rollback_toggle_restores_active_state(app_client, admin_headers, db):
    g = app_client.post("/api/groups", headers=admin_headers, json={"name": "RbTog"}).json()
    rid = app_client.post("/api/groups/rules", headers=admin_headers, json={
        "group_id": g["id"], "target_network": "10.101.0.0/24", "action": "ALLOW",
    }).json()["id"]
    tr = app_client.patch(f"/api/groups/rules/{rid}/toggle", headers=admin_headers)
    assert tr.json()["is_active"] is False

    log = _last_log(db, "ACL_RULE_TOGGLE")
    r = app_client.post("/api/groups/rules/restore", headers=admin_headers, json={"log_id": log.id})
    assert r.status_code == 200, r.text
    assert r.json()["rule"]["is_active"] is True


def test_rollback_delete_recreates_rule(app_client, admin_headers, db):
    g = app_client.post("/api/groups", headers=admin_headers, json={"name": "RbDel"}).json()
    rid = app_client.post("/api/groups/rules", headers=admin_headers, json={
        "group_id": g["id"], "target_network": "10.102.0.0/24", "action": "DENY", "priority": 7,
    }).json()["id"]
    dr = app_client.request("DELETE", f"/api/groups/rules/{rid}", headers=admin_headers)
    assert dr.status_code == 200

    log = _last_log(db, "ACL_RULE_DELETE")
    r = app_client.post("/api/groups/rules/restore", headers=admin_headers, json={"log_id": log.id})
    assert r.status_code == 200, r.text
    assert r.json()["action"] == "restored"
    assert r.json()["rule"]["target_network"] == "10.102.0.0/24"
    assert r.json()["rule"]["action"] == "DENY"
    assert r.json()["rule"]["priority"] == 7


def test_rollback_create_removes_rule(app_client, admin_headers, db):
    g = app_client.post("/api/groups", headers=admin_headers, json={"name": "RbCre"}).json()
    created = app_client.post("/api/groups/rules", headers=admin_headers, json={
        "group_id": g["id"], "target_network": "10.103.0.0/24", "action": "ALLOW",
    })
    assert created.status_code == 201, created.text

    log = _last_log(db, "ACL_RULE_CREATE")
    r = app_client.post("/api/groups/rules/restore", headers=admin_headers, json={"log_id": log.id})
    assert r.status_code == 200, r.text
    assert r.json()["action"] == "deleted"

    # The rule is gone; a second undo of the same create is a no-op 409.
    again = app_client.post("/api/groups/rules/restore", headers=admin_headers, json={"log_id": log.id})
    assert again.status_code == 409


def test_rollback_refused_when_group_deleted(app_client, admin_headers, db):
    g = app_client.post("/api/groups", headers=admin_headers, json={"name": "RbGone"}).json()
    rid = app_client.post("/api/groups/rules", headers=admin_headers, json={
        "group_id": g["id"], "target_network": "10.104.0.0/24", "action": "ALLOW",
    }).json()["id"]
    app_client.request("DELETE", f"/api/groups/rules/{rid}", headers=admin_headers)
    log = _last_log(db, "ACL_RULE_DELETE")
    # Drop the whole group, then try to restore the rule into it.
    app_client.request("DELETE", f"/api/groups/{g['id']}", headers=admin_headers)

    r = app_client.post("/api/groups/rules/restore", headers=admin_headers, json={"log_id": log.id})
    assert r.status_code == 400
    assert "profil" in r.json()["detail"].lower()


def test_rollback_rejects_non_rule_log(app_client, admin_headers, db):
    # A restore event itself must not be restorable, nor a 404 log id.
    g = app_client.post("/api/groups", headers=admin_headers, json={"name": "RbReject"}).json()
    rid = app_client.post("/api/groups/rules", headers=admin_headers, json={
        "group_id": g["id"], "target_network": "10.105.0.0/24", "action": "ALLOW",
    }).json()["id"]
    app_client.request("DELETE", f"/api/groups/rules/{rid}", headers=admin_headers)
    del_log = _last_log(db, "ACL_RULE_DELETE")
    app_client.post("/api/groups/rules/restore", headers=admin_headers, json={"log_id": del_log.id})

    restore_log = _last_log(db, "ACL_RULE_RESTORE")
    r = app_client.post("/api/groups/rules/restore", headers=admin_headers, json={"log_id": restore_log.id})
    assert r.status_code == 400

    missing = app_client.post("/api/groups/rules/restore", headers=admin_headers, json={"log_id": 99999999})
    assert missing.status_code == 404


def test_firewall_ruleset_endpoint_returns_rendered_table(app_client, admin_headers):
    r = app_client.get("/api/groups/firewall/ruleset", headers=admin_headers)
    assert r.status_code == 200, r.text
    lines = r.json()
    assert any(line.startswith("table inet ovpn_filter") for line in lines)
    assert any("chain forward" in line for line in lines)


# ── audit trail ───────────────────────────────────────────────────────────────

def test_group_and_rule_mutations_are_audited(app_client, admin_headers, db):
    def _last(event_type):
        return (db.query(SystemLog)
                .filter(SystemLog.event_type == event_type)
                .order_by(SystemLog.id.desc()).first())

    gr = app_client.post("/api/groups", headers=admin_headers,
                         json={"name": "AuditGrp"})
    assert gr.status_code == 201, gr.text
    gid = gr.json()["id"]

    db.expire_all()
    log = _last("ACL_GROUP_CREATE")
    assert log is not None and log.actor == "admin"
    assert json.loads(log.details)["after"]["name"] == "AuditGrp"

    up = app_client.patch(f"/api/groups/{gid}", headers=admin_headers,
                          json={"name": "AuditGrpRenamed", "description": "after"})
    assert up.status_code == 200, up.text

    db.expire_all()
    ulog = _last("ACL_GROUP_UPDATE")
    details = json.loads(ulog.details)
    assert details["before"]["name"] == "AuditGrp"
    assert details["after"]["name"] == "AuditGrpRenamed"

    rr = app_client.post("/api/groups/rules", headers=admin_headers,
                         json={"group_id": gid, "target_network": "10.80.0.0/24", "action": "ALLOW"})
    assert rr.status_code == 201, rr.text
    rid = rr.json()["id"]

    db.expire_all()
    clog = _last("ACL_RULE_CREATE")
    assert clog is not None
    create_details = json.loads(clog.details)
    assert create_details["after"]["target_network"] == "10.80.0.0/24"
    assert create_details["after"]["group_name"] == "AuditGrpRenamed"

    ur = app_client.patch(f"/api/groups/rules/{rid}", headers=admin_headers,
                          json={"group_id": gid, "target_network": "10.80.0.5/32",
                                "action": "DENY", "priority": 50})
    assert ur.status_code == 200, ur.text

    db.expire_all()
    rulog = _last("ACL_RULE_UPDATE")
    details = json.loads(rulog.details)
    assert details["before"]["action"] == "ALLOW"
    assert details["after"]["action"] == "DENY"
    assert details["after"]["target_network"] == "10.80.0.5/32"

    tr = app_client.patch(f"/api/groups/rules/{rid}/toggle", headers=admin_headers)
    assert tr.status_code == 200, tr.text

    db.expire_all()
    tlog = _last("ACL_RULE_TOGGLE")
    details = json.loads(tlog.details)
    assert details["before"]["is_active"] is True
    assert details["after"]["is_active"] is False

    dr = app_client.request("DELETE", f"/api/groups/rules/{rid}", headers=admin_headers)
    assert dr.status_code == 200, dr.text

    db.expire_all()
    dlog = _last("ACL_RULE_DELETE")
    assert dlog is not None and dlog.severity == "WARNING"
    assert json.loads(dlog.details)["before"]["id"] == rid

    dg = app_client.request("DELETE", f"/api/groups/{gid}", headers=admin_headers)
    assert dg.status_code == 200, dg.text

    db.expire_all()
    glog = _last("ACL_GROUP_DELETE")
    assert glog is not None and glog.severity == "WARNING"
    assert json.loads(glog.details)["before"]["name"] == "AuditGrpRenamed"
