"""Tests for the periodic nftables drift detector (C3).

We exercise the pure evaluator nft_manager._evaluate_drift(db, payload) with a
crafted nft -j payload, so no real kernel is needed and the background poller's
ENV_MODE is never touched. The 'no drift' case builds the fake payload from the
SAME _expected_state(db) the evaluator derives, proving the parse↔build round-trip.
"""
import itertools

import pytest

from backend.app.config import settings as cfg
from backend.app.models import VpnUser, VpnDevice, Group, AclRule
from backend.app.services import nft_manager

_seq = itertools.count(1)


def _mk_group(db, name):
    g = Group(name=name)
    db.add(g)
    db.commit()
    db.refresh(g)
    return g


def _mk_device(db, group, ip):
    n = next(_seq)
    u = VpnUser(email=f"drift-{n}@t.com", passcode_hash="x", is_active=True, group_id=group.id)
    db.add(u)
    db.commit()
    db.refresh(u)
    d = VpnDevice(name="D", user_id=u.id, device_username=f"drift_dev_{n}",
                  assigned_ip=ip, is_active=True)
    db.add(d)
    db.commit()
    db.refresh(d)
    return d


def _fake_nft_json(expected_sets, expected_counts, table="ovpn_filter"):
    """Synthesize an nft -j payload for the given sets/chain counts."""
    items = [{"metainfo": {}}, {"table": {"family": "inet", "name": table}}]
    for name, ips in expected_sets.items():
        items.append({"set": {"family": "inet", "table": table, "name": name,
                              "type": "ipv4_addr", "elem": sorted(ips)}})
    for chain, count in expected_counts.items():
        items.append({"chain": {"family": "inet", "table": table, "name": chain}})
        for _ in range(count):
            items.append({"rule": {"family": "inet", "table": table, "chain": chain, "expr": []}})
    return {"nftables": items}


@pytest.fixture(autouse=True)
def _isolate(app_client, db):
    # app_client creates tables; clear shared global rules so chain_global counts
    # are deterministic across the session DB.
    db.query(AclRule).filter(AclRule.group_id == None).delete()
    db.commit()
    nft_manager.clear_firewall_degraded()
    yield
    nft_manager.clear_firewall_degraded()


def test_no_drift_when_live_matches_db(db):
    g = _mk_group(db, "DriftMatch")
    _mk_device(db, g, "10.9.5.10")
    db.add(AclRule(group_id=g.id, target_network="10.50.0.0/16", action="ALLOW", is_active=True))
    db.commit()

    sets, counts = nft_manager._expected_state(db)
    report = nft_manager._evaluate_drift(db, _fake_nft_json(sets, counts))

    assert report["checked"] is True
    assert report["drift"] is False
    assert nft_manager.is_firewall_degraded() is False


def test_drift_when_set_membership_differs(db):
    g = _mk_group(db, "DriftSet")
    _mk_device(db, g, "10.9.6.10")
    db.commit()

    sets, counts = nft_manager._expected_state(db)
    # A device IP was removed from its group set out of band.
    tampered = {name: (set() if name.startswith("group_") else ips) for name, ips in sets.items()}
    report = nft_manager._evaluate_drift(db, _fake_nft_json(tampered, counts))

    assert report["drift"] is True
    assert any("set" in p for p in report["problems"])
    assert nft_manager.is_firewall_degraded() is True


def test_drift_when_rule_count_differs(db):
    g = _mk_group(db, "DriftCount")
    _mk_device(db, g, "10.9.7.10")
    db.add(AclRule(group_id=g.id, target_network="10.60.0.0/16", action="ALLOW", is_active=True))
    db.commit()

    sets, counts = nft_manager._expected_state(db)
    counts["forward"] = counts["forward"] + 1  # an extra rule appeared out of band
    report = nft_manager._evaluate_drift(db, _fake_nft_json(sets, counts))

    assert report["drift"] is True
    assert any("forward" in p for p in report["problems"])
    assert nft_manager.is_firewall_degraded() is True


def test_drift_when_table_missing(db):
    report = nft_manager._evaluate_drift(db, None)
    assert report["drift"] is True
    assert nft_manager.is_firewall_degraded() is True


def test_healthy_check_clears_prior_drift_flag(db):
    g = _mk_group(db, "DriftHeal")
    _mk_device(db, g, "10.9.8.10")
    db.commit()

    nft_manager.set_drift_degraded("eski sapma")
    assert nft_manager.is_firewall_degraded() is True

    sets, counts = nft_manager._expected_state(db)
    report = nft_manager._evaluate_drift(db, _fake_nft_json(sets, counts))
    assert report["drift"] is False
    assert nft_manager.is_firewall_degraded() is False


def test_detect_drift_is_noop_in_simulation(db):
    # Default test env is SIMULATION → detect_drift must not touch the host.
    assert cfg.ENV_MODE == "SIMULATION"
    report = nft_manager.detect_drift(db)
    assert report["checked"] is False
    assert report["drift"] is False


def test_drift_surfaces_in_firewall_status(db):
    report = nft_manager._evaluate_drift(db, None)
    assert report["drift"] is True
    status = nft_manager.firewall_status()
    assert status["degraded"] is True
    assert "okunamadı" in status["reason"] or "sapmış" in status["reason"]
