import csv
import io
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import MitigationRule, SecurityAlert, User
from app.schemas import AlertOut, AlertStatusUpdate, SeverityRulesUpdate
from app.security import get_current_user
from app.services.severity_service import get_severity_rules, save_severity_rules

router = APIRouter(prefix="/api/alerts", tags=["Alerts Centre"])

STATUS_NORMALIZE = {
    "open": "new",
    "acknowledged": "investigating",
    "mitigated": "resolved",
}


def _serialize_alert(a: SecurityAlert) -> dict:
    data = AlertOut.model_validate(a).model_dump()
    if not data.get("alert_code"):
        data["alert_code"] = f"NS-ALT-{a.id:05d}"
    data["normalized_status"] = STATUS_NORMALIZE.get(a.status, a.status)
    return data


@router.get("/severity-rules")
def read_severity_rules(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return get_severity_rules(db)


@router.put("/severity-rules")
def update_severity_rules(
    payload: SeverityRulesUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    updated = save_severity_rules(db, payload.model_dump(exclude_unset=True))
    return {"saved": True, "rules": updated}


@router.get("/export/csv")
def export_alerts_csv(
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = db.query(SecurityAlert).filter(
        or_(SecurityAlert.owner_id == current_user.id, SecurityAlert.owner_id.is_(None))
    )
    if severity and severity != "all":
        query = query.filter(SecurityAlert.severity == severity)
    if status and status != "all":
        query = query.filter(SecurityAlert.status == status)

    rows = query.order_by(SecurityAlert.timestamp.desc()).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "alert_code",
            "timestamp",
            "src_ip",
            "dst_ip",
            "src_port",
            "dst_port",
            "protocol",
            "attack_category",
            "severity",
            "confidence",
            "status",
            "description",
            "investigation_notes",
            "is_demo",
        ]
    )
    for a in rows:
        writer.writerow(
            [
                a.alert_code or f"NS-ALT-{a.id:05d}",
                a.timestamp.isoformat(),
                a.src_ip,
                a.dst_ip,
                a.src_port or "",
                a.dst_port or "",
                a.protocol or "",
                a.attack_category,
                a.severity,
                a.confidence if a.confidence is not None else "",
                STATUS_NORMALIZE.get(a.status, a.status),
                a.description,
                a.investigation_notes or "",
                a.is_demo,
            ]
        )
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=netsentinel_alerts_export.csv"},
    )


@router.get("")
def list_alerts(
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    attack_category: str | None = Query(default=None),
    search: str | None = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = db.query(SecurityAlert).filter(
        or_(SecurityAlert.owner_id == current_user.id, SecurityAlert.owner_id.is_(None))
    )
    if severity and severity != "all":
        query = query.filter(SecurityAlert.severity == severity)
    if status and status != "all":
        if status == "new":
            query = query.filter(SecurityAlert.status.in_(["new", "open"]))
        elif status == "investigating":
            query = query.filter(SecurityAlert.status.in_(["investigating", "acknowledged"]))
        elif status == "resolved":
            query = query.filter(SecurityAlert.status.in_(["resolved", "mitigated"]))
        else:
            query = query.filter(SecurityAlert.status == status)
    if attack_category and attack_category != "all":
        query = query.filter(SecurityAlert.attack_category.ilike(f"%{attack_category.strip()}%"))
    if search and search.strip():
        pat = f"%{search.strip()}%"
        query = query.filter(
            (SecurityAlert.title.ilike(pat))
            | (SecurityAlert.description.ilike(pat))
            | (SecurityAlert.src_ip.ilike(pat))
            | (SecurityAlert.dst_ip.ilike(pat))
            | (SecurityAlert.alert_code.ilike(pat))
            | (SecurityAlert.attack_category.ilike(pat))
        )

    alerts = query.order_by(SecurityAlert.timestamp.desc()).all()
    all_alerts = (
        db.query(SecurityAlert)
        .filter(or_(SecurityAlert.owner_id == current_user.id, SecurityAlert.owner_id.is_(None)))
        .all()
    )
    counts = {
        "total": len(all_alerts),
        "critical": sum(1 for a in all_alerts if a.severity == "critical"),
        "high": sum(1 for a in all_alerts if a.severity == "high"),
        "medium": sum(1 for a in all_alerts if a.severity == "medium"),
        "low": sum(1 for a in all_alerts if a.severity == "low"),
        "new": sum(1 for a in all_alerts if a.status in ("new", "open")),
        "investigating": sum(1 for a in all_alerts if a.status in ("investigating", "acknowledged")),
        "resolved": sum(1 for a in all_alerts if a.status in ("resolved", "mitigated")),
        "false_positive": sum(1 for a in all_alerts if a.status == "false_positive"),
    }
    categories = sorted(set(a.attack_category for a in all_alerts))
    return {
        "alerts": [_serialize_alert(a) for a in alerts],
        "counts": counts,
        "categories": categories,
    }


@router.get("/{alert_id}")
def get_alert_detail(
    alert_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    alert = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")
    if alert.owner_id is not None and alert.owner_id != current_user.id:
        raise HTTPException(status_code=403, detail="You do not have access to this alert.")
    return _serialize_alert(alert)


@router.patch("/{alert_id}")
def update_alert_status(
    alert_id: int,
    payload: AlertStatusUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    alert = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")
    if alert.owner_id is not None and alert.owner_id != current_user.id:
        raise HTTPException(status_code=403, detail="You do not have access to this alert.")
    if payload.status is not None:
        alert.status = payload.status
    if payload.investigation_notes is not None:
        alert.investigation_notes = payload.investigation_notes
    db.commit()
    db.refresh(alert)
    return _serialize_alert(alert)


@router.post("/{alert_id}/mitigate")
def mitigate_alert(
    alert_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Creates a simulated OpenFlow policy ledger entry (does NOT touch live network hardware)."""
    alert = db.query(SecurityAlert).filter(SecurityAlert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found.")
    if alert.owner_id is not None and alert.owner_id != current_user.id:
        raise HTTPException(status_code=403, detail="You do not have access to this alert.")

    action = "DROP" if alert.severity in ("critical", "high") else "RATE_LIMIT"
    rule = MitigationRule(
        rule_name=f"Simulated Policy for {alert.alert_code or f'Alert #{alert.id}'}: {alert.attack_category}",
        action=action,
        target_ip=alert.src_ip,
        target_port=alert.dst_port,
        protocol=alert.protocol or "ANY",
        switch_name=alert.affected_device,
        priority=950 if alert.severity == "critical" else 780,
        status="active",
        auto_triggered=False,
        hit_count=0,
        reason=f"Simulated policy queued by {current_user.email} (no live hardware modified)",
        is_demo=False,
    )
    db.add(rule)
    alert.status = "investigating"
    db.commit()
    db.refresh(rule)
    return {
        "simulated_policy_created": True,
        "alert_id": alert.id,
        "rule_id": rule.id,
        "action": rule.action,
        "target_ip": rule.target_ip,
        "safety_note": "Simulated entry only — no live network device was modified.",
    }
