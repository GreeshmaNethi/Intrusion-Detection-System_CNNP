from collections import Counter
import csv
import io
import json
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import Response, StreamingResponse
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import (
    GeneratedReport,
    MitigationAction,
    MitigationRule,
    MLModelRun,
    PredictionRecord,
    SecurityAlert,
    TrafficRecord,
    User,
)
from app.schemas import ReportCreateRequest
from app.security import get_current_user
from app.services.report_service import build_security_report_pdf

router = APIRouter(prefix="/api/reports", tags=["Reports"])


def _parse_iso(val: str | None) -> datetime | None:
    if not val:
        return None
    try:
        dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _collect_report_bundle(
    db: Session,
    user: User,
    *,
    date_from: str | None = None,
    date_to: str | None = None,
    attack_category: str | None = None,
) -> dict:
    dt_from = _parse_iso(f"{date_from}T00:00:00Z") if date_from and len(date_from) == 10 else _parse_iso(date_from)
    dt_to = _parse_iso(f"{date_to}T23:59:59Z") if date_to and len(date_to) == 10 else _parse_iso(date_to)

    traffic = db.query(TrafficRecord).all()
    preds = (
        db.query(PredictionRecord)
        .filter(or_(PredictionRecord.owner_id == user.id, PredictionRecord.owner_id.is_(None)))
        .all()
    )
    alerts = (
        db.query(SecurityAlert)
        .filter(or_(SecurityAlert.owner_id == user.id, SecurityAlert.owner_id.is_(None)))
        .order_by(SecurityAlert.timestamp.desc())
        .all()
    )
    rules = db.query(MitigationRule).all()
    acl_actions = (
        db.query(MitigationAction)
        .filter(or_(MitigationAction.owner_id == user.id, MitigationAction.owner_id.is_(None)))
        .order_by(MitigationAction.created_at.desc())
        .all()
    )
    model = db.query(MLModelRun).filter(MLModelRun.is_active.is_(True)).first()

    def _in_range(ts: datetime) -> bool:
        t = ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
        if dt_from and t < dt_from:
            return False
        if dt_to and t > dt_to:
            return False
        return True

    cat_filter = attack_category.strip().lower() if attack_category and attack_category != "all" else None

    f_traffic = [
        t for t in traffic
        if _in_range(t.timestamp) and (not cat_filter or cat_filter in t.attack_category.lower())
    ]
    f_preds = [
        p for p in preds
        if _in_range(p.created_at) and (not cat_filter or cat_filter in p.attack_category.lower())
    ]
    f_alerts = [
        a for a in alerts
        if _in_range(a.timestamp) and (not cat_filter or cat_filter in a.attack_category.lower())
    ]
    f_acls = [
        m for m in acl_actions
        if _in_range(m.created_at) and (not cat_filter or cat_filter in m.attack_category.lower())
    ]

    total_flows = len(f_traffic) + len(f_preds)
    mal_count = sum(1 for t in f_traffic if t.is_malicious) + sum(1 for p in f_preds if p.is_malicious)
    norm_count = total_flows - mal_count

    cat_counts = Counter(
        [t.attack_category for t in f_traffic if t.is_malicious]
        + [p.attack_category for p in f_preds if p.is_malicious]
    )

    open_alerts = sum(1 for a in f_alerts if a.status in ("open", "new", "investigating", "acknowledged"))
    active_rules = sum(1 for r in rules if r.status == "active")

    metrics = {
        "total_flows": total_flows,
        "normal_flows": norm_count,
        "malicious_flows": mal_count,
        "threat_rate_pct": round((mal_count / max(total_flows, 1)) * 100, 1),
        "total_alerts": len(f_alerts),
        "open_alerts": open_alerts,
        "active_rules": active_rules,
        "acl_actions_total": len(f_acls),
        "model_accuracy": model.accuracy if model else 0.0,
        "model_f1": model.f1_score if model else 0.0,
    }

    return {
        "metrics": metrics,
        "attack_distribution": [{"category": k, "count": v} for k, v in cat_counts.most_common()],
        "model_metrics": {
            "model_name": model.model_name if model else "None",
            "algorithm": model.algorithm if model else "None",
            "version": model.version if model else "",
            "dataset_name": model.dataset_name if model else "N/A",
            "data_source": model.data_source if model else "N/A",
            "accuracy": model.accuracy if model else 0.0,
            "precision_score": model.precision_score if model else 0.0,
            "recall_score": model.recall_score if model else 0.0,
            "f1_score": model.f1_score if model else 0.0,
        },
        "alert_history": [
            {
                "alert_code": a.alert_code or f"NS-ALT-{a.id:05d}",
                "severity": a.severity,
                "attack_category": a.attack_category,
                "src_ip": a.src_ip,
                "dst_ip": a.dst_ip,
                "status": a.status,
                "timestamp": a.timestamp.isoformat(),
            }
            for a in f_alerts[:25]
        ],
        "mitigation_history": [
            {
                "acl_number": m.acl_number,
                "attack_category": m.attack_category,
                "src_ip": m.src_ip,
                "dst_ip": m.dst_ip,
                "status": m.status,
                "outcome_notes": m.outcome_notes,
            }
            for m in f_acls[:25]
        ],
        "filters": {
            "date_from": date_from,
            "date_to": date_to,
            "attack_category": attack_category or "All",
        },
    }


def _serialize_report(r: GeneratedReport) -> dict:
    return {
        "id": r.id,
        "title": r.title,
        "report_type": r.report_type,
        "summary_text": r.summary_text,
        "metrics": json.loads(r.metrics_json),
        "filters": json.loads(r.filters_json) if r.filters_json else {},
        "created_by": r.created_by,
        "created_at": r.created_at.isoformat(),
    }


@router.get("")
def list_reports(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    reports = (
        db.query(GeneratedReport)
        .filter(or_(GeneratedReport.owner_id == current_user.id, GeneratedReport.owner_id.is_(None)))
        .order_by(GeneratedReport.created_at.desc())
        .all()
    )
    return {"reports": [_serialize_report(r) for r in reports]}


@router.post("/generate", status_code=status.HTTP_201_CREATED)
def generate_report(
    payload: ReportCreateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    bundle = _collect_report_bundle(
        db,
        current_user,
        date_from=payload.date_from,
        date_to=payload.date_to,
        attack_category=payload.attack_category,
    )
    metrics = bundle["metrics"]

    summary = (
        f"Report ({payload.report_type.replace('_', ' ').title()}) built from database telemetry: "
        f"{metrics['total_flows']} total records analyzed ({metrics['normal_flows']} normal, "
        f"{metrics['malicious_flows']} malicious, {metrics['threat_rate_pct']}% threat rate), "
        f"{metrics['total_alerts']} alerts ({metrics['open_alerts']} open/investigating), and "
        f"{metrics['acl_actions_total']} Cisco IOS ACL mitigation records. "
        f"Active ML classifier accuracy: {metrics['model_accuracy'] * 100:.2f}%."
    )

    report = GeneratedReport(
        title=payload.title.strip(),
        report_type=payload.report_type,
        summary_text=summary,
        metrics_json=json.dumps(metrics),
        filters_json=json.dumps(bundle["filters"]),
        owner_id=current_user.id,
        created_by=current_user.email,
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return _serialize_report(report)


@router.get("/{report_id}/pdf")
def download_report_pdf(
    report_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    report = db.query(GeneratedReport).filter(GeneratedReport.id == report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="Report not found.")
    if report.owner_id is not None and report.owner_id != current_user.id:
        raise HTTPException(status_code=403, detail="You do not have access to this report.")

    saved_filters = json.loads(report.filters_json) if report.filters_json else {}
    bundle = _collect_report_bundle(
        db,
        current_user,
        date_from=saved_filters.get("date_from"),
        date_to=saved_filters.get("date_to"),
        attack_category=saved_filters.get("attack_category"),
    )

    pdf_bytes = build_security_report_pdf(
        {
            "title": report.title,
            "report_type": report.report_type,
            "summary_text": report.summary_text,
            "created_by": report.created_by,
            **bundle,
        }
    )
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=netsentinel_report_{report.id}.pdf"},
    )


@router.get("/export/live-pdf")
def export_live_pdf(
    date_from: str | None = Query(default=None),
    date_to: str | None = Query(default=None),
    attack_category: str | None = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    bundle = _collect_report_bundle(
        db, current_user, date_from=date_from, date_to=date_to, attack_category=attack_category
    )
    m = bundle["metrics"]
    pdf_bytes = build_security_report_pdf(
        {
            "title": "Live NetSentinel AI Security Audit",
            "report_type": "live_snapshot",
            "summary_text": (
                f"Live database snapshot: {m['total_flows']} records ({m['normal_flows']} normal, "
                f"{m['malicious_flows']} malicious), {m['total_alerts']} alerts, "
                f"{m['acl_actions_total']} Cisco ACL mitigation actions."
            ),
            "created_by": current_user.email,
            **bundle,
        }
    )
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=netsentinel_live_report.pdf"},
    )


@router.get("/export/traffic-csv")
def export_traffic_csv(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    rows = db.query(TrafficRecord).order_by(TrafficRecord.timestamp.desc()).limit(500).all()
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        [
            "id",
            "timestamp",
            "src_ip",
            "dst_ip",
            "src_port",
            "dst_port",
            "protocol",
            "packet_count",
            "byte_count",
            "duration_sec",
            "label",
            "attack_category",
            "confidence",
            "switch_id",
            "is_demo",
        ]
    )
    for r in rows:
        writer.writerow(
            [
                r.id,
                r.timestamp.isoformat(),
                r.src_ip,
                r.dst_ip,
                r.src_port,
                r.dst_port,
                r.protocol,
                r.packet_count,
                r.byte_count,
                r.duration_sec,
                r.label,
                r.attack_category,
                r.confidence,
                r.switch_id,
                r.is_demo,
            ]
        )
    buffer.seek(0)
    return StreamingResponse(
        iter([buffer.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=netsentinel_traffic_report.csv"},
    )


@router.delete("/{report_id}")
def delete_report(
    report_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    report = db.query(GeneratedReport).filter(GeneratedReport.id == report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="Report not found.")
    if report.owner_id is not None and report.owner_id != current_user.id:
        raise HTTPException(status_code=403, detail="You do not own this report.")
    db.delete(report)
    db.commit()
    return {"deleted": True, "id": report_id}
