"""ACL rule description (0021): optional, panel-only "why this rule exists" text.

It must round-trip through create/PATCH/restore, be bounded like other free
text, surface in the simulator's matched rule, and never reach the nft ruleset.
"""
import json

from backend.app.models import SystemLog, VpnUser, VpnDevice
from backend.app.services import nft_manager


def _last_log(db, event_type):
    db.expire_all()
    return (db.query(SystemLog)
            .filter(SystemLog.event_type == event_type)
            .order_by(SystemLog.id.desc()).first())


def _mk_rule(app_client, admin_headers, group_name, **extra):
    g = app_client.post("/api/groups", headers=admin_headers, json={"name": group_name}).json()
    r = app_client.post("/api/groups/rules", headers=admin_headers, json={
        "group_id": g["id"], "target_network": "10.120.0.0/24", "action": "ALLOW", **extra,
    })
    assert r.status_code == 201, r.text
    return g, r.json()


def test_description_is_optional_and_trimmed(app_client, admin_headers):
    _, plain = _mk_rule(app_client, admin_headers, "DescNone")
    assert plain["description"] is None

    _, rule = _mk_rule(app_client, admin_headers, "DescTrim", description="  ERP sunucusu — muhasebe  ")
    assert rule["description"] == "ERP sunucusu — muhasebe"


def test_description_is_bounded(app_client, admin_headers):
    g = app_client.post("/api/groups", headers=admin_headers, json={"name": "DescBound"}).json()
    base = {"group_id": g["id"], "target_network": "10.121.0.0/24", "action": "ALLOW"}
    assert app_client.post("/api/groups/rules", headers=admin_headers,
                           json={**base, "description": "x" * 256}).status_code == 422
    assert app_client.post("/api/groups/rules", headers=admin_headers,
                           json={**base, "description": "a\x07b"}).status_code == 422


def test_patch_preserves_description_unless_sent(app_client, admin_headers):
    _, rule = _mk_rule(app_client, admin_headers, "DescPatch", description="NVR kameralar")
    rid = rule["id"]

    r = app_client.patch(f"/api/groups/rules/{rid}", headers=admin_headers, json={"priority": 50})
    assert r.status_code == 200, r.text
    assert r.json()["description"] == "NVR kameralar"  # unsent → kept

    r = app_client.patch(f"/api/groups/rules/{rid}", headers=admin_headers, json={"description": "NVR — geçici"})
    assert r.json()["description"] == "NVR — geçici"

    r = app_client.patch(f"/api/groups/rules/{rid}", headers=admin_headers, json={"description": ""})
    assert r.json()["description"] is None  # explicit empty → cleared


def test_restore_brings_description_back_and_tolerates_old_snapshots(app_client, admin_headers, db):
    _, rule = _mk_rule(app_client, admin_headers, "DescRestore", description="eski açıklama")
    rid = rule["id"]
    app_client.patch(f"/api/groups/rules/{rid}", headers=admin_headers, json={"description": "yeni açıklama"})

    log = _last_log(db, "ACL_RULE_UPDATE")
    assert json.loads(log.details)["before"]["description"] == "eski açıklama"
    r = app_client.post("/api/groups/rules/restore", headers=admin_headers, json={"log_id": log.id})
    assert r.status_code == 200, r.text
    assert r.json()["rule"]["description"] == "eski açıklama"

    # A snapshot logged before 0021 has no description key: restoring it must not
    # wipe the description the rule has today.
    details = json.loads(log.details)
    del details["before"]["description"]
    log.details = json.dumps(details)
    db.commit()
    r = app_client.post("/api/groups/rules/restore", headers=admin_headers, json={"log_id": log.id})
    assert r.status_code == 200, r.text
    assert r.json()["rule"]["description"] == "eski açıklama"


def test_description_shows_in_simulator_but_not_in_nft(app_client, admin_headers, db):
    marker = "desc-marker-not-for-nft"
    g, _ = _mk_rule(app_client, admin_headers, "DescSim", description=marker)

    user = VpnUser(email="desc-sim@test.com", passcode_hash="x", is_active=True, group_id=g["id"])
    db.add(user)
    db.commit()
    dev = VpnDevice(name="Dev", user_id=user.id, device_username="desc_sim_dev",
                    assigned_ip="10.9.3.201", is_active=True)
    db.add(dev)
    db.commit()

    r = app_client.post("/api/groups/simulate", headers=admin_headers,
                        json={"device_id": dev.id, "dest_ip": "10.120.0.5"})
    assert r.status_code == 200, r.text
    assert r.json()["allowed"] is True
    assert r.json()["matched_rule"]["description"] == marker

    assert marker not in nft_manager.build_ruleset(db)
