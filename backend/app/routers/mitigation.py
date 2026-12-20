from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import PlainTextResponse
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import MitigationAction, MitigationRule, SecurityAlert, User
from app.schemas import (
    CiscoACLGenerateRequest,
    MitigationActionStatusUpdate,
    MitigationRuleCreate,
    MitigationRuleOut,
    MitigationRuleUpdate,
)
from app.security import get_current_user
from app.services.severity_service import classify_severity, generate_cisco_ios_acl

router = APIRouter(prefix="/api/mitigation", tags=["Mitigation Centre"])


def _serialize_action(a: MitigationAction) -> dict:
    return {
        "id": a.id,
        "alert_id": a.alert_id,
        "alert_code": a.alert_code,
        "attack_category": a.attack_category,
        "src_ip": a.src_ip,
        "dst_ip": a.dst_ip,
        "dst_port": a.dst_port,
        "protocol": a.protocol,
        "acl_number": a.acl_number,
        "scope": a.scope,
        "router_interface": a.router_interface,
        "acl_direction": a.acl_direction,
        "recommended_response": a.recommended_response,
        "acl_config_text": a.acl_config_text,
        "rollback_text": a.rollback_text,
        "status": a.status,
        "outcome_notes": a.outcome_notes,
        "created_by": a.created_by,
        "applied_at": a.applied_at.isoformat() if a.applied_at else None,
        "created_at": a.created_at.isoformat(),
    }


@router.get("/rules")
def list_rules(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    rules = db.query(MitigationRule).order_by(MitigationRule.priority.desc(), MitigationRule.id.desc()).all()
    actions = (
        db.query(MitigationAction)
        .filter(or_(MitigationAction.owner_id == current_user.id, MitigationAction.owner_id.is_(None)))
        .order_by(MitigationAction.created_at.desc())
        .all()
    )
    return {
        "rules": [MitigationRuleOut.model_validate(r).model_dump() for r in rules],
        "stats": {
            "total": len(rules),
            "active": sum(1 for r in rules if r.status == "active"),
            "auto_triggered": sum(1 for r in rules if r.auto_triggered),
            "total_hits": sum(r.hit_count for r in rules),
            "acl_generated": len(actions),
            "acl_manually_applied": sum(1 for a in actions if a.status in ("manually_applied", "verified")),
        },
        "simulation_notice": (
            "Safety Notice: NetSentinel AI does NOT automatically modify live network devices. "
            "OpenFlow policies are simulated, and Cisco IOS ACLs must be manually applied and verified in Cisco Packet Tracer."
        ),
    }


@router.post("/rules", response_model=MitigationRuleOut, status_code=status.HTTP_201_CREATED)
def create_rule(
    payload: MitigationRuleCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    rule = MitigationRule(
        rule_name=payload.rule_name.strip(),
        action=payload.action,
        target_ip=payload.target_ip.strip(),
        target_port=payload.target_port,
        protocol=payload.protocol,
        switch_name=payload.switch_name.strip(),
        priority=payload.priority,
        status="active",
        auto_triggered=False,
        hit_count=0,
        reason=payload.reason or f"Simulated rule created by {current_user.email}",
        is_demo=False,
    )
    db.add(rule)
    db.commit()
    db.refresh(rule)
    return MitigationRuleOut.model_validate(rule)


@router.patch("/rules/{rule_id}", response_model=MitigationRuleOut)
def update_rule_status(
    rule_id: int,
    payload: MitigationRuleUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    rule = db.query(MitigationRule).filter(MitigationRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Mitigation rule not found.")
    rule.status = payload.status
    db.commit()
    db.refresh(rule)
    return MitigationRuleOut.model_validate(rule)


@router.delete("/rules/{rule_id}")
def delete_rule(
    rule_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    rule = db.query(MitigationRule).filter(MitigationRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Mitigation rule not found.")
    db.delete(rule)
    db.commit()
    return {"deleted": True, "id": rule_id}


# ---------- Cisco IOS ACL Generator & Mitigation History ----------
@router.post("/acl/generate", status_code=status.HTTP_201_CREATED)
def generate_acl_endpoint(
    payload: CiscoACLGenerateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    alert_code = None
    category = payload.attack_category
    src_ip = payload.src_ip
    dst_ip = payload.dst_ip
    dst_port = payload.dst_port
    protocol = payload.protocol

    if payload.alert_id is not None:
        alert = db.query(SecurityAlert).filter(SecurityAlert.id == payload.alert_id).first()
        if not alert:
            raise HTTPException(status_code=404, detail="Referenced alert not found.")
        if alert.owner_id is not None and alert.owner_id != current_user.id:
            raise HTTPException(status_code=403, detail="You do not have access to the referenced alert.")
        alert_code = alert.alert_code or f"NS-ALT-{alert.id:05d}"
        category = alert.attack_category
        src_ip = alert.src_ip
        dst_ip = dst_ip or alert.dst_ip
        dst_port = dst_port or alert.dst_port
        if protocol == "ip" and alert.protocol:
            protocol = alert.protocol

    try:
        acl = generate_cisco_ios_acl(
            acl_number=payload.acl_number,
            src_ip=src_ip,
            dst_ip=dst_ip,
            protocol=protocol,
            dst_port=dst_port,
            scope=payload.scope,
            router_interface=payload.router_interface,
            acl_direction=payload.acl_direction,
            add_log=payload.add_log,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid IPv4 address for ACL generation: {exc}")

    _, rec_response = classify_severity(db, category)

    action_record = None
    if payload.save_to_history:
        rec = MitigationAction(
            alert_id=payload.alert_id,
            alert_code=alert_code,
            attack_category=category,
            src_ip=src_ip.strip(),
            dst_ip=dst_ip.strip() if dst_ip else None,
            dst_port=dst_port,
            protocol=protocol,
            acl_number=payload.acl_number,
            scope=payload.scope,
            router_interface=acl["router_interface"],
            acl_direction=acl["acl_direction"],
            recommended_response=rec_response,
            acl_config_text=acl["full_config_text"],
            rollback_text=acl["rollback_text"],
            status="generated",
            created_by=current_user.email,
            owner_id=current_user.id,
        )
        db.add(rec)
        db.commit()
        db.refresh(rec)
        action_record = _serialize_action(rec)

    return {
        **acl,
        "attack_category": category,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "alert_code": alert_code,
        "recommended_response": rec_response,
        "history_record": action_record,
    }


@router.get("/acl/history")
def list_acl_history(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    from sqlalchemy import or_
    items = (
        db.query(MitigationAction)
        .filter(or_(MitigationAction.owner_id == current_user.id, MitigationAction.owner_id.is_(None)))
        .order_by(MitigationAction.created_at.desc())
        .all()
    )
    return {"history": [_serialize_action(a) for a in items]}


@router.patch("/acl/{action_id}/status")
def update_acl_action_status(
    action_id: int,
    payload: MitigationActionStatusUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    rec = db.query(MitigationAction).filter(MitigationAction.id == action_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Mitigation history record not found.")
    if rec.owner_id is not None and rec.owner_id != current_user.id:
        raise HTTPException(status_code=403, detail="You do not have access to this mitigation record.")

    rec.status = payload.status
    if payload.outcome_notes is not None:
        rec.outcome_notes = payload.outcome_notes
    if payload.status in ("manually_applied", "verified") and not rec.applied_at:
        rec.applied_at = datetime.now(timezone.utc)

    # Optionally update linked alert status when verified
    if rec.alert_id and payload.status == "verified":
        alert = db.query(SecurityAlert).filter(SecurityAlert.id == rec.alert_id).first()
        if alert:
            alert.status = "resolved"

    db.commit()
    db.refresh(rec)
    return _serialize_action(rec)


@router.get("/acl/{action_id}/download")
def download_acl_config(
    action_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    rec = db.query(MitigationAction).filter(MitigationAction.id == action_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Mitigation history record not found.")
    if rec.owner_id is not None and rec.owner_id != current_user.id:
        raise HTTPException(status_code=403, detail="You do not have access to this mitigation record.")

    acl_meta = generate_cisco_ios_acl(
        acl_number=rec.acl_number,
        src_ip=rec.src_ip,
        dst_ip=rec.dst_ip,
        protocol=rec.protocol,
        dst_port=rec.dst_port,
        scope=rec.scope,
        router_interface=rec.router_interface,
        acl_direction=rec.acl_direction,
    )

    content = [
        "! ================================================================",
        "! NetSentinel AI — Generated Cisco IOS ACL Configuration",
        "! IMPORTANT: Manual deployment only. Test in Cisco Packet Tracer.",
        f"! Alert Ref: {rec.alert_code or 'Manual Entry'} | Category: {rec.attack_category}",
        f"! Source IP: {rec.src_ip} | Destination IP: {rec.dst_ip or 'any'}",
        f"! Status: {rec.status} | Generated By: {rec.created_by}",
        "! ================================================================",
        "",
        rec.acl_config_text,
        "",
        "! ---------------- ROLLBACK COMMANDS ----------------",
        rec.rollback_text or acl_meta["rollback_text"],
        "",
        "! -------- CISCO PACKET TRACER TESTING STEPS --------",
        *[f"! {step}" for step in acl_meta["testing_guide"]],
        "",
    ]
    filename = f"netsentinel_acl_{rec.acl_number}_{rec.src_ip.replace('.', '_')}.txt"
    return PlainTextResponse(
        content="\n".join(content),
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@router.delete("/acl/{action_id}")
def delete_acl_history(
    action_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    rec = db.query(MitigationAction).filter(MitigationAction.id == action_id).first()
    if not rec:
        raise HTTPException(status_code=404, detail="Mitigation history record not found.")
    if rec.owner_id is not None and rec.owner_id != current_user.id:
        raise HTTPException(status_code=403, detail="You do not have access to this mitigation record.")
    db.delete(rec)
    db.commit()
    return {"deleted": True, "id": action_id}
