from collections import Counter, defaultdict
from datetime import datetime, timezone
from fastapi import APIRouter, Depends
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.database import ACTIVE_DB_ENGINE, get_db
from app.models import (
    MitigationAction,
    MitigationRule,
    MLModelRun,
    NetworkDevice,
    PredictionRecord,
    SecurityAlert,
    TrafficRecord,
    User,
)
from app.security import get_current_user

router = APIRouter(prefix="/api/dashboard", tags=["Dashboard"])


@router.get("/summary")
def get_dashboard_summary(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    traffic = db.query(TrafficRecord).order_by(TrafficRecord.timestamp.desc()).all()
    preds = (
        db.query(PredictionRecord)
        .filter(or_(PredictionRecord.owner_id == current_user.id, PredictionRecord.owner_id.is_(None)))
        .order_by(PredictionRecord.created_at.desc())
        .all()
    )
    alerts = (
        db.query(SecurityAlert)
        .filter(or_(SecurityAlert.owner_id == current_user.id, SecurityAlert.owner_id.is_(None)))
        .order_by(SecurityAlert.timestamp.desc())
        .all()
    )
    devices = (
        db.query(NetworkDevice)
        .filter(or_(NetworkDevice.owner_id == current_user.id, NetworkDevice.owner_id.is_(None)))
        .all()
    )
    rules = db.query(MitigationRule).all()
    acl_actions = (
        db.query(MitigationAction)
        .filter(or_(MitigationAction.owner_id == current_user.id, MitigationAction.owner_id.is_(None)))
        .all()
    )
    active_model = db.query(MLModelRun).filter(MLModelRun.is_active.is_(True)).first()

    total_traffic = len(traffic) + len(preds)
    malicious_count = sum(1 for r in traffic if r.is_malicious) + sum(1 for p in preds if p.is_malicious)
    normal_count = total_traffic - malicious_count
    threat_percentage = round((malicious_count / total_traffic) * 100, 1) if total_traffic else 0.0

    # Alert severity breakdown
    severity_counts = Counter(a.severity for a in alerts)
    alert_breakdown = {
        "critical": severity_counts.get("critical", 0),
        "high": severity_counts.get("high", 0),
        "medium": severity_counts.get("medium", 0),
        "low": severity_counts.get("low", 0),
        "open": sum(1 for a in alerts if a.status in ("open", "new")),
        "investigating": sum(1 for a in alerts if a.status in ("investigating", "acknowledged")),
        "mitigated": sum(1 for a in alerts if a.status in ("mitigated", "resolved")),
        "false_positive": sum(1 for a in alerts if a.status == "false_positive"),
        "total": len(alerts),
    }

    # Attack category distribution (malicious traffic + malicious predictions)
    cat_counts = Counter(
        [r.attack_category for r in traffic if r.is_malicious]
        + [p.attack_category for p in preds if p.is_malicious]
    )
    attack_distribution = [
        {"category": cat, "count": count}
        for cat, count in cat_counts.most_common()
    ]

    # Traffic classification summary
    traffic_classification = [
        {"name": "Normal Traffic", "value": normal_count},
        {"name": "Malicious Traffic", "value": malicious_count},
    ]

    # Detection activity over time (grouped into 2-hour buckets across the day)
    buckets: dict[str, dict[str, int]] = defaultdict(lambda: {"normal": 0, "malicious": 0})
    for rec in traffic:
        ts = rec.timestamp
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        hour_bucket = (ts.hour // 2) * 2
        label = f"{hour_bucket:02d}:00"
        if rec.is_malicious:
            buckets[label]["malicious"] += 1
        else:
            buckets[label]["normal"] += 1

    timeline = [
        {"time": f"{h:02d}:00", "normal": buckets[f"{h:02d}:00"]["normal"], "malicious": buckets[f"{h:02d}:00"]["malicious"]}
        for h in range(0, 24, 2)
    ]

    # Network health overview
    device_status = Counter(d.status for d in devices)
    total_devices = len(devices)
    online_devices = device_status.get("online", 0)
    health_score = round(
        ((online_devices + 0.6 * device_status.get("warning", 0)) / max(total_devices, 1)) * 100,
        1,
    )
    avg_cpu = round(sum(d.cpu_usage for d in devices) / max(total_devices, 1), 1)
    total_throughput = round(sum(d.throughput_mbps for d in devices), 1)

    # Recent security events
    recent_events = [
        {
            "id": a.id,
            "alert_code": a.alert_code or f"NS-ALT-{a.id:05d}",
            "timestamp": a.timestamp.isoformat(),
            "title": a.title,
            "severity": a.severity,
            "status": a.status,
            "attack_category": a.attack_category,
            "src_ip": a.src_ip,
            "dst_ip": a.dst_ip,
            "affected_device": a.affected_device,
            "confidence": a.confidence,
        }
        for a in alerts[:6]
    ]

    return {
        "kpis": {
            "total_traffic": total_traffic,
            "normal_traffic": normal_count,
            "malicious_traffic": malicious_count,
            "threat_percentage": threat_percentage,
            "active_mitigations": sum(1 for r in rules if r.status == "active"),
            "predictions_count": len(preds),
            "acl_actions_count": len(acl_actions),
        },
        "alerts": alert_breakdown,
        "traffic_classification": traffic_classification,
        "attack_distribution": attack_distribution,
        "activity_timeline": timeline,
        "recent_events": recent_events,
        "network_health": {
            "health_score": health_score,
            "total_devices": total_devices,
            "online": online_devices,
            "warning": device_status.get("warning", 0),
            "offline": device_status.get("offline", 0),
            "quarantined": device_status.get("quarantined", 0),
            "avg_cpu": avg_cpu,
            "total_throughput_mbps": total_throughput,
        },
        "active_model": {
            "name": active_model.model_name if active_model else "Not trained",
            "algorithm": active_model.algorithm if active_model else "none",
            "accuracy": active_model.accuracy if active_model else 0.0,
            "f1_score": active_model.f1_score if active_model else 0.0,
        },
        "meta": {
            "db_engine": ACTIVE_DB_ENGINE,
            "contains_demo_data": any(r.is_demo for r in traffic),
            "generated_at": datetime.now(timezone.utc).isoformat(),
        },
    }
