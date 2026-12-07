import ipaddress
import json
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session
from backend.app.database import get_db
from backend.app.auth import get_current_admin, get_current_master_admin
from backend.app.models import AdminUser, Group, AclRule, VpnDevice, SystemLog
from backend.app.schemas import (
    GroupOut, GroupCreate, GroupUpdate, AclRuleOut, AclRuleCreate, AclRuleUpdate,
    AclRuleRestoreRequest, AclSimulationRequest, AclSimulationOut,
)
from backend.app.services import nft_manager, acl_simulator
from backend.app.services.acl_ports import legacy_rule_port_spec, normalize_port_spec, single_port_or_none
from backend.app.services.device_lifecycle import commit_with_firewall
from backend.app.services.log_service import log_event, get_client_ip

router = APIRouter(prefix="/api/groups", tags=["groups"])


# ─── ACL audit trail ─────────────────────────────────────────────────────────
# Every group/ACL mutation is written to SystemLog *after* it is applied, with a
# structured before/after payload. This is the audit substrate (and the basis for
# a future rollback): the snapshots carry every field needed to recreate a rule.

def _rule_snapshot(rule: AclRule) -> dict:
    return {
        "id": rule.id,
        "group_id": rule.group_id,
        "group_name": rule.group.name if rule.group else None,
        "target_network": rule.target_network,
        "action": rule.action,
        "priority": rule.priority,
        "port": rule.port,
        "port_spec": legacy_rule_port_spec(rule),
        "protocol": rule.protocol,
        "is_active": rule.is_active,
        "description": rule.description,
        # Identity check for restores: ids alone aren't proof a row is the same
        # rule (rows created before 0022 could have their id reused).
        "created_at": str(rule.created_at) if rule.created_at else None,
    }


def _group_snapshot(group: Group) -> dict:
    return {"id": group.id, "name": group.name, "description": group.description}


def _audit(event_type: str, admin: AdminUser, request: Request,
           detail: dict, severity: str = "INFO", target: Optional[str] = None) -> None:
    """Record an applied ACL/group change. Best-effort (log_event never raises)."""
    log_event(
        event_type,
        severity=severity,
        actor=getattr(admin, "username", None),
        device_name=target,
        ip_address=get_client_ip(request),
        details=json.dumps(detail, ensure_ascii=False, default=str),
    )


@router.get("", response_model=List[GroupOut])
async def list_groups(
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_admin)
):
    return db.query(Group).all()


@router.post("", response_model=GroupOut, status_code=201)
async def create_group(
    group_in: GroupCreate,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_master_admin)
):
    if db.query(Group).filter(Group.name == group_in.name).first():
        raise HTTPException(status_code=400, detail="Group name already exists")

    group = Group(name=group_in.name, description=group_in.description)
    db.add(group)
    db.flush()
    db.refresh(group)

    commit_with_firewall(db)
    _audit("ACL_GROUP_CREATE", admin, request, {"after": _group_snapshot(group)}, target=group.name)
    return group


@router.patch("/{group_id}", response_model=GroupOut)
async def update_group(
    group_id: int,
    group_in: GroupUpdate,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_master_admin),
):
    """Rename a group / edit its description.

    The atomic rebuild regenerates the whole table from current group names, so
    a rename's old set/chain simply cease to exist after the delete+recreate —
    no orphan cleanup needed. Split-tunnel routes are managed from Settings and
    per-user custom_routes, so a profile rename only affects nftables labels.
    """
    group = db.query(Group).filter(Group.id == group_id).first()
    if not group:
        raise HTTPException(status_code=404, detail="Group not found")

    before = _group_snapshot(group)
    new_name = group_in.name.strip() if group_in.name is not None else None
    if new_name is not None and new_name != group.name:
        if not new_name:
            raise HTTPException(status_code=400, detail="Group name cannot be empty")
        if db.query(Group).filter(Group.name == new_name, Group.id != group_id).first():
            raise HTTPException(status_code=400, detail="Group name already exists")
        group.name = new_name

    if group_in.description is not None:
        group.description = group_in.description.strip() or None

    db.flush()
    db.refresh(group)

    commit_with_firewall(db)
    _audit("ACL_GROUP_UPDATE", admin, request,
           {"before": before, "after": _group_snapshot(group)}, target=group.name)
    return group


@router.delete("/{group_id}")
async def delete_group(
    group_id: int,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_master_admin)
):
    group = db.query(Group).filter(Group.id == group_id).first()
    if not group:
        raise HTTPException(status_code=404, detail="Group not found")

    group_name = group.name
    before = _group_snapshot(group)
    before["rules"] = [_rule_snapshot(r) for r in group.acl_rules]

    affected_users = []
    seen_user_ids = set()
    for user in list(group.users) + list(group.profile_users):
        if user.id not in seen_user_ids:
            seen_user_ids.add(user.id)
            affected_users.append(user)
    for user in affected_users:
        if user.group_id == group.id:
            remaining = [g for g in user.groups if g.id != group.id]
            user.group_id = remaining[0].id if remaining else None

    db.delete(group)
    db.flush()

    # Atomic rebuild drops the group's set/chain automatically (rederived from DB).
    commit_with_firewall(db)

    _audit("ACL_GROUP_DELETE", admin, request, {"before": before},
           severity="WARNING", target=group_name)

    return {
        "status": "success",
        "message": f"Group '{group_name}' deleted. Users are now ungrouped.",
        "ccd_degraded": False,
    }


# ─── Global rules ────────────────────────────────────────────────────────────

@router.get("/rules/global", response_model=List[AclRuleOut])
async def list_global_rules(
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_admin)
):
    """Return all global ACL rules (group_id IS NULL), ordered by priority."""
    return (
        db.query(AclRule)
        .filter(AclRule.group_id == None)
        .order_by(AclRule.priority)
        .all()
    )


# ─── ACL rule CRUD ───────────────────────────────────────────────────────────

def _validate_network(raw: str) -> str:
    """Validate a target network/IP and return the canonical IPv4 prefix.

    nft rules use `ip daddr` (IPv4 only). An invalid network would make the
    ruleset fail to apply (whole rebuild rejected) while the UI still shows the
    rule as active. Fail fast with a 400, and normalize host-bit input
    (e.g. 10.0.0.5/8 → 10.0.0.0/8, 192.168.1.10 → 192.168.1.10/32) so nft
    always receives a parseable prefix.
    """
    raw = (raw or "").strip()
    try:
        parsed = ipaddress.ip_network(raw, strict=False)
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid target network/IP: '{raw}' (e.g. 10.20.0.0/16 or 192.168.1.10)",
        )
    if parsed.version != 4:
        raise HTTPException(status_code=400, detail="Only IPv4 target networks are supported")
    return str(parsed)


def _validate_action(action: str) -> str:
    a = (action or "").strip().upper()
    if a not in ("ALLOW", "DENY"):
        raise HTTPException(status_code=400, detail="Action must be ALLOW or DENY")
    return a


def _normalize_ports(port_spec, port, protocol) -> tuple[int | None, str | None, str | None]:
    """Normalize legacy ``port`` or new ``port_spec`` + protocol into DB fields.

    Shared by create and (partial) update so both paths validate identically.
    """
    raw_spec = port_spec if port_spec and str(port_spec).strip() else port
    try:
        spec = normalize_port_spec(raw_spec)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    proto = protocol.strip().lower() if protocol else None
    if proto and proto not in ("tcp", "udp"):
        raise HTTPException(status_code=400, detail="Protocol must be tcp, udp, or empty")
    if spec is None:
        proto = None

    return single_port_or_none(spec), spec, proto



@router.post("/rules", response_model=AclRuleOut, status_code=201)
async def create_acl_rule(
    rule_in: AclRuleCreate,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_master_admin)
):
    if rule_in.group_id is not None:
        if not db.query(Group).filter(Group.id == rule_in.group_id).first():
            raise HTTPException(status_code=404, detail="Group not found")

    target_network = _validate_network(rule_in.target_network)
    action = _validate_action(rule_in.action)
    legacy_port, port_spec, normalized_protocol = _normalize_ports(
        rule_in.port_spec, rule_in.port, rule_in.protocol
    )

    rule = AclRule(
        group_id=rule_in.group_id,
        target_network=target_network,
        action=action,
        priority=rule_in.priority,
        port=legacy_port,
        port_spec=port_spec,
        protocol=normalized_protocol,
        is_active=rule_in.is_active,
        description=rule_in.description,
    )
    db.add(rule)
    db.flush()
    db.refresh(rule)

    commit_with_firewall(db)
    _audit("ACL_RULE_CREATE", admin, request, {"after": _rule_snapshot(rule)})
    return rule


@router.patch("/rules/{rule_id}", response_model=AclRuleOut)
async def update_acl_rule(
    rule_id: int,
    rule_in: AclRuleUpdate,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_master_admin)
):
    """Partial update: apply only the fields actually sent.

    Unsent fields are preserved (true PATCH semantics) — so changing a rule's
    port can't silently re-enable a disabled rule or move a profile rule to
    global scope. ``is_active`` is still owned by /toggle but is honoured here
    when explicitly provided.
    """
    rule = db.query(AclRule).filter(AclRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="ACL rule not found")

    provided = rule_in.model_dump(exclude_unset=True)
    before = _rule_snapshot(rule)

    if "group_id" in provided:
        gid = provided["group_id"]
        if gid is not None and not db.query(Group).filter(Group.id == gid).first():
            raise HTTPException(status_code=404, detail="Group not found")
        rule.group_id = gid
    if "target_network" in provided:
        rule.target_network = _validate_network(provided["target_network"])
    if "action" in provided:
        rule.action = _validate_action(provided["action"])
    if "priority" in provided and provided["priority"] is not None:
        rule.priority = provided["priority"]
    # port / port_spec / protocol are interdependent — recompute together when any
    # is touched. An explicit port_spec is authoritative (so sending port_spec=null
    # clears the scope); the legacy `port` is only a fallback for old clients/rows.
    if any(k in provided for k in ("port", "port_spec", "protocol")):
        if "port_spec" in provided:
            eff_spec = provided["port_spec"]
            eff_port = provided.get("port")
        elif "port" in provided:
            eff_spec = None
            eff_port = provided["port"]
        else:  # only protocol changed → keep the existing port scope
            eff_spec = rule.port_spec
            eff_port = rule.port
        eff_proto = provided["protocol"] if "protocol" in provided else rule.protocol
        rule.port, rule.port_spec, rule.protocol = _normalize_ports(eff_spec, eff_port, eff_proto)
    if "is_active" in provided and provided["is_active"] is not None:
        rule.is_active = provided["is_active"]
    if "description" in provided:
        rule.description = provided["description"]
    db.flush()
    db.refresh(rule)

    commit_with_firewall(db)
    _audit("ACL_RULE_UPDATE", admin, request,
           {"before": before, "after": _rule_snapshot(rule)})
    return rule


@router.patch("/rules/{rule_id}/toggle", response_model=AclRuleOut)
async def toggle_acl_rule(
    rule_id: int,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_master_admin)
):
    """Flip is_active on an ACL rule and atomically rebuild the firewall."""
    rule = db.query(AclRule).filter(AclRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="ACL rule not found")

    before = _rule_snapshot(rule)
    rule.is_active = not rule.is_active
    db.flush()
    db.refresh(rule)

    commit_with_firewall(db)
    _audit("ACL_RULE_TOGGLE", admin, request,
           {"before": before, "after": _rule_snapshot(rule)},
           severity="INFO" if rule.is_active else "WARNING")
    return rule


@router.delete("/rules/{rule_id}")
async def delete_acl_rule(
    rule_id: int,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_master_admin)
):
    rule = db.query(AclRule).filter(AclRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="ACL rule not found")

    before = _rule_snapshot(rule)

    db.delete(rule)
    db.flush()

    commit_with_firewall(db)
    _audit("ACL_RULE_DELETE", admin, request, {"before": before}, severity="WARNING")
    return {"status": "success", "message": "ACL rule deleted"}


# ─── ACL rollback (C2) ───────────────────────────────────────────────────────

def _same_rule_exists(db: Session, snap: dict) -> bool:
    return db.query(AclRule).filter(
        AclRule.group_id == snap.get("group_id"),
        AclRule.target_network == snap.get("target_network"),
        AclRule.action == (snap.get("action") or "ALLOW").upper(),
        AclRule.port_spec == snap.get("port_spec"),
        AclRule.protocol == snap.get("protocol"),
    ).first() is not None


def _apply_rule_snapshot(db: Session, snap: dict, *, recreate: bool = False) -> AclRule:
    """Recreate or in-place restore an AclRule from an audit before/after snapshot.

    Reuses the same validators as create/update so a restored rule can never apply
    an invalid network/port. If the snapshot's group was since deleted, the restore
    is refused (400) rather than silently dropping the rule to global scope.
    """
    gid = snap.get("group_id")
    if gid is not None and not db.query(Group).filter(Group.id == gid).first():
        raise HTTPException(
            status_code=400,
            detail=f"Kural geri alınamadı: ait olduğu erişim profili (id={gid}) artık yok",
        )
    rule = None
    if recreate:
        # Undoing a DELETE always inserts a new row. Editing "the row with the
        # old id" in place overwrote whatever rule had since been given that id
        # (acl_rules had no AUTOINCREMENT before 0022: a rule deleted as id 3
        # would have replaced today's unrelated rule 3).
        if _same_rule_exists(db, snap):
            raise HTTPException(status_code=409, detail="Kural geri alınamadı: aynı kural zaten mevcut")
    elif snap.get("id"):
        rule = db.query(AclRule).filter(AclRule.id == snap["id"]).first()
        if rule is not None and snap.get("created_at") and str(rule.created_at) != snap["created_at"]:
            raise HTTPException(
                status_code=409,
                detail=f"Kural geri alınamadı: id={snap['id']} artık başka bir kurala ait (kural silinip id yeniden kullanılmış)",
            )
    if rule is None:
        rule = AclRule()
        db.add(rule)
    rule.group_id = gid
    rule.target_network = _validate_network(snap.get("target_network") or "")
    rule.action = _validate_action(snap.get("action") or "ALLOW")
    rule.priority = snap.get("priority", 100)
    rule.port, rule.port_spec, rule.protocol = _normalize_ports(
        snap.get("port_spec"), snap.get("port"), snap.get("protocol")
    )
    rule.is_active = snap.get("is_active", True)
    # Snapshots logged before 0021 have no description key — keep the current
    # text rather than wiping it on an in-place restore.
    if "description" in snap:
        rule.description = snap["description"]
    return rule


@router.post("/rules/restore")
async def restore_acl_rule(
    payload: AclRuleRestoreRequest,
    request: Request,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_master_admin),
):
    """One-click undo of an ACL rule change from its audit log entry.

    - ACL_RULE_CREATE → remove the rule that was created.
    - ACL_RULE_UPDATE / TOGGLE / DELETE → restore the rule's pre-change `before`
      snapshot (recreating it if it was deleted, or editing it back in place).

    The restore is itself audited (ACL_RULE_RESTORE) and goes through the same
    atomic firewall rebuild, so the kernel and DB stay consistent.
    """
    log = db.query(SystemLog).filter(SystemLog.id == payload.log_id).first()
    if not log:
        raise HTTPException(status_code=404, detail="Günlük kaydı bulunamadı")
    if not (log.event_type or "").startswith("ACL_RULE_") or log.event_type == "ACL_RULE_RESTORE":
        raise HTTPException(status_code=400, detail="Yalnızca ACL kural değişiklikleri geri alınabilir")
    try:
        details = json.loads(log.details or "{}")
    except (ValueError, TypeError):
        raise HTTPException(status_code=400, detail="Günlük kaydı çözümlenemedi (geçersiz içerik)")

    before = details.get("before")
    after = details.get("after")

    if log.event_type == "ACL_RULE_CREATE":
        rid = (after or {}).get("id")
        rule = db.query(AclRule).filter(AclRule.id == rid).first() if rid else None
        if not rule:
            raise HTTPException(status_code=409, detail="Oluşturma geri alınamadı: kural zaten mevcut değil")
        # SQLite may reuse a deleted row's id, and the rule may have been edited
        # since this log entry — deleting by id alone could remove the wrong (or
        # a meaningfully changed) rule. Refuse unless it still matches the snapshot.
        if rule.target_network != (after or {}).get("target_network"):
            raise HTTPException(
                status_code=409,
                detail=f"Oluşturma geri alınamadı: id={rid} kuralı kayıttakiyle eşleşmiyor "
                       f"(kural sonradan değişmiş veya id yeniden kullanılmış) — gerekiyorsa kuralı elle silin",
            )
        removed_net = rule.target_network
        db.delete(rule)
        db.flush()
        commit_with_firewall(db)
        _audit("ACL_RULE_RESTORE", admin, request,
               {"undo": "ACL_RULE_CREATE", "restored_from_log": log.id, "removed": after},
               severity="WARNING")
        return {"status": "success", "action": "deleted",
                "message": f"Kural oluşturma geri alındı ({removed_net} kaldırıldı)"}

    if not before:
        raise HTTPException(status_code=400, detail="Bu kayıtta geri alınacak önceki durum (before) yok")

    rule = _apply_rule_snapshot(db, before, recreate=(log.event_type == "ACL_RULE_DELETE"))
    db.flush()
    db.refresh(rule)
    commit_with_firewall(db)
    _audit("ACL_RULE_RESTORE", admin, request,
           {"undo": log.event_type, "restored_from_log": log.id, "restored": _rule_snapshot(rule)},
           severity="WARNING")
    return {"status": "success", "action": "restored",
            "rule": _rule_snapshot(rule), "message": "Kural önceki haline döndürüldü"}


@router.get("/firewall/logs", response_model=List[str])
async def get_firewall_logs(admin: AdminUser = Depends(get_current_admin)):
    return nft_manager.get_simulated_rules_log()


@router.get("/firewall/ruleset", response_model=List[str])
async def get_firewall_ruleset(
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_admin),
):
    return nft_manager.get_current_ruleset_lines(db)


# ─── Policy simulator ────────────────────────────────────────────────────────

@router.post("/simulate", response_model=AclSimulationOut)
async def simulate_policy(
    payload: AclSimulationRequest,
    db: Session = Depends(get_db),
    admin: AdminUser = Depends(get_current_admin),
):
    """Read-only: would this device reach dest_ip[:port/proto]?

    Evaluates the same rule set the firewall is built from, in the same order,
    without touching the host — so the verdict matches what the kernel enforces.
    """
    device = db.query(VpnDevice).filter(VpnDevice.id == payload.device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    try:
        return acl_simulator.simulate(db, device, payload.dest_ip, payload.port, payload.protocol)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
