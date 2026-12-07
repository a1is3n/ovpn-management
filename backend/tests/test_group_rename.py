"""Group rename/delete (F2) on the atomic firewall model: name/description
update works, and a failed firewall rebuild rolls the DB back (the previous good
ruleset stays intact, so both end up consistent at the old state)."""

from backend.app.services import nft_manager


def test_rename_group(app_client, admin_headers):
    g = app_client.post("/api/groups", json={"name": "Renameable"}, headers=admin_headers).json()
    # add a rule so the rebuild path has rules to re-apply
    app_client.post("/api/groups/rules", headers=admin_headers,
                   json={"group_id": g["id"], "target_network": "10.70.0.0/16", "action": "ALLOW"})

    r = app_client.patch(f"/api/groups/{g['id']}", headers=admin_headers,
                        json={"name": "Renamed", "description": "yeni açıklama"})
    assert r.status_code == 200, r.text
    assert r.json()["name"] == "Renamed"
    assert r.json()["description"] == "yeni açıklama"

    # Reflected in the list
    names = {grp["name"] for grp in app_client.get("/api/groups", headers=admin_headers).json()}
    assert "Renamed" in names and "Renameable" not in names


def test_rename_to_duplicate_rejected(app_client, admin_headers):
    app_client.post("/api/groups", json={"name": "GrpA"}, headers=admin_headers)
    gb = app_client.post("/api/groups", json={"name": "GrpB"}, headers=admin_headers).json()
    r = app_client.patch(f"/api/groups/{gb['id']}", headers=admin_headers, json={"name": "GrpA"})
    assert r.status_code == 400


def test_description_only_update(app_client, admin_headers):
    g = app_client.post("/api/groups", json={"name": "DescGrp"}, headers=admin_headers).json()
    r = app_client.patch(f"/api/groups/{g['id']}", headers=admin_headers, json={"description": "sadece açıklama"})
    assert r.status_code == 200
    assert r.json()["name"] == "DescGrp"  # unchanged
    assert r.json()["description"] == "sadece açıklama"


def test_rename_firewall_failure_rolls_back_db(monkeypatch, app_client, admin_headers):
    g = app_client.post("/api/groups", json={"name": "RollbackRename"}, headers=admin_headers).json()

    monkeypatch.setattr(nft_manager, "rebuild_firewall", lambda db: False)
    r = app_client.patch(f"/api/groups/{g['id']}", headers=admin_headers, json={"name": "ShouldNotPersist"})
    assert r.status_code == 502

    names = {grp["name"] for grp in app_client.get("/api/groups", headers=admin_headers).json()}
    assert "RollbackRename" in names
    assert "ShouldNotPersist" not in names


def test_delete_group_firewall_failure_rolls_back_db(monkeypatch, app_client, admin_headers):
    g = app_client.post("/api/groups", json={"name": "DeleteRollback"}, headers=admin_headers).json()

    monkeypatch.setattr(nft_manager, "rebuild_firewall", lambda db: False)
    r = app_client.delete(f"/api/groups/{g['id']}", headers=admin_headers)
    assert r.status_code == 502

    names = {grp["name"] for grp in app_client.get("/api/groups", headers=admin_headers).json()}
    assert "DeleteRollback" in names
