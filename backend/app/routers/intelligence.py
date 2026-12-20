from collections import Counter, defaultdict
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import PredictionRecord, SecurityAlert, ThreatIntelIndicator, TrafficRecord, User
from app.schemas import ThreatIntelCreate, ThreatIntelOut, ThreatIntelUpdate
from app.security import get_current_user

router = APIRouter(prefix="/api/intelligence", tags=["Threat Intelligence"])


def _parse_iso_date(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


@router.get("/analytics")
def get_threat_analytics(
    date_from: str | None = Query(default=None),
    date_to: str | None = Query(default=None),
    attack_type: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    src_ip: str | None = Query(default=None),
    dst_ip: str | None = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Aggregate real threat monitoring analytics from alerts, predictions, and traffic records."""
    dt_from = _parse_iso_date(date_from)
    dt_to = _parse_iso_date(date_to)

    alerts = (
        db.query(SecurityAlert)
        .filter(or_(SecurityAlert.owner_id == current_user.id, SecurityAlert.owner_id.is_(None)))
        .all()
    )
    traffic = db.query(TrafficRecord).filter(TrafficRecord.is_malicious.is_(True)).all()
    preds = (
        db.query(PredictionRecord)
        .filter(PredictionRecord.is_malicious.is_(True))
        .filter(or_(PredictionRecord.owner_id == current_user.id, PredictionRecord.owner_id.is_(None)))
        .all()
    )

    events = []
    # Combine alerts (authoritative with severity) + traffic flows + predictions
    for a in alerts:
        ts = a.timestamp if a.timestamp.tzinfo else a.timestamp.replace(tzinfo=timezone.utc)
        events.append(
            {
                "timestamp": ts,
                "category": a.attack_category,
                "severity": a.severity,
                "src_ip": a.src_ip,
                "dst_ip": a.dst_ip,
                "protocol": a.protocol or "UNKNOWN",
                "dst_port": a.dst_port,
                "source": "alert",
                "is_demo": a.is_demo,
            }
        )
    for t in traffic:
        ts = t.timestamp if t.timestamp.tzinfo else t.timestamp.replace(tzinfo=timezone.utc)
        events.append(
            {
                "timestamp": ts,
                "category": t.attack_category,
                "severity": "high" if t.attack_category in ("DDoS Flood", "DDoS", "SQL Injection", "Web Attacks") else "medium",
                "src_ip": t.src_ip,
                "dst_ip": t.dst_ip,
                "protocol": t.protocol or "UNKNOWN",
                "dst_port": t.dst_port,
                "source": "traffic",
                "is_demo": t.is_demo,
            }
        )
    for p in preds:
        ts = p.created_at if p.created_at.tzinfo else p.created_at.replace(tzinfo=timezone.utc)
        events.append(
            {
                "timestamp": ts,
                "category": p.attack_category,
                "severity": "high" if p.is_malicious else "low",
                "src_ip": p.src_ip or "unknown",
                "dst_ip": p.dst_ip or "unknown",
                "protocol": p.protocol or "UNKNOWN",
                "dst_port": p.dst_port,
                "source": "prediction",
                "is_demo": p.data_origin == "sample_demo",
            }
        )

    # Apply filters
    def _matches(ev):
        if dt_from and ev["timestamp"] < dt_from:
            return False
        if dt_to and ev["timestamp"] > dt_to:
            return False
        if attack_type and attack_type != "all" and attack_type.lower() not in ev["category"].lower():
            return False
        if severity and severity != "all" and ev["severity"] != severity:
            return False
        if src_ip and src_ip.strip() and src_ip.strip() not in ev["src_ip"]:
            return False
        if dst_ip and dst_ip.strip() and dst_ip.strip() not in ev["dst_ip"]:
            return False
        return True

    filtered = [ev for ev in events if _matches(ev)]

    cat_counts = Counter(e["category"] for e in filtered)
    src_counts = Counter(e["src_ip"] for e in filtered if e["src_ip"] and e["src_ip"] != "unknown")
    dst_counts = Counter(e["dst_ip"] for e in filtered if e["dst_ip"] and e["dst_ip"] != "unknown")
    proto_counts = Counter(e["protocol"] for e in filtered if e["protocol"] and e["protocol"] != "UNKNOWN")
    port_counts = Counter(str(e["dst_port"]) for e in filtered if e["dst_port"] is not None)
    sev_counts = Counter(e["severity"] for e in filtered)

    trend_buckets = defaultdict(int)
    for e in filtered:
        day_key = e["timestamp"].strftime("%Y-%m-%d %H:00")
        trend_buckets[day_key] += 1
    trends = [{"time": k[-5:] if len(trend_buckets) <= 24 else k[5:16], "detections": v, "full_time": k} for k, v in sorted(trend_buckets.items())][-16:]

    available_categories = sorted(set(e["category"] for e in events))

    return {
        "total_events": len(filtered),
        "unique_attack_types": len(cat_counts),
        "unique_src_ips": len(src_counts),
        "unique_dst_ips": len(dst_counts),
        "attack_distribution": [{"category": k, "count": v} for k, v in cat_counts.most_common(12)],
        "top_attack_types": [{"category": k, "count": v} for k, v in cat_counts.most_common(5)],
        "source_ip_stats": [{"ip": k, "count": v} for k, v in src_counts.most_common(8)],
        "destination_ip_stats": [{"ip": k, "count": v} for k, v in dst_counts.most_common(8)],
        "protocol_distribution": [{"protocol": k, "count": v} for k, v in proto_counts.most_common(8)],
        "targeted_ports": [{"port": f"Port {k}", "raw_port": int(k), "count": v} for k, v in port_counts.most_common(8)],
        "severity_distribution": [
            {"severity": s.title(), "key": s, "count": sev_counts.get(s, 0)}
            for s in ["critical", "high", "medium", "low"]
        ],
        "detection_trends": trends,
        "available_categories": available_categories,
        "contains_demo_data": any(e["is_demo"] for e in filtered),
    }


@router.get("")
def list_indicators(
    severity: str | None = Query(default=None),
    indicator_type: str | None = Query(default=None),
    search: str | None = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = db.query(ThreatIntelIndicator)
    if severity and severity != "all":
        query = query.filter(ThreatIntelIndicator.severity == severity)
    if indicator_type and indicator_type != "all":
        query = query.filter(ThreatIntelIndicator.indicator_type == indicator_type)
    if search:
        pat = f"%{search.strip()}%"
        query = query.filter(
            (ThreatIntelIndicator.indicator_value.ilike(pat))
            | (ThreatIntelIndicator.threat_type.ilike(pat))
            | (ThreatIntelIndicator.tags.ilike(pat))
        )

    items = query.order_by(ThreatIntelIndicator.first_seen.desc()).all()
    return {
        "indicators": [ThreatIntelOut.model_validate(i).model_dump() for i in items],
        "contains_demo_data": any(i.is_demo for i in items),
    }


@router.post("", response_model=ThreatIntelOut, status_code=status.HTTP_201_CREATED)
def create_indicator(
    payload: ThreatIntelCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    exists = (
        db.query(ThreatIntelIndicator)
        .filter(ThreatIntelIndicator.indicator_value == payload.indicator_value.strip())
        .first()
    )
    if exists:
        raise HTTPException(status_code=409, detail="Indicator already exists in threat feed.")

    ioc = ThreatIntelIndicator(
        indicator_value=payload.indicator_value.strip(),
        indicator_type=payload.indicator_type,
        threat_type=payload.threat_type.strip(),
        severity=payload.severity,
        confidence=payload.confidence,
        source=payload.source.strip(),
        description=payload.description.strip(),
        tags=payload.tags.strip() if payload.tags else None,
        status="active",
        is_demo=False,
    )
    db.add(ioc)
    db.commit()
    db.refresh(ioc)
    return ThreatIntelOut.model_validate(ioc)


@router.patch("/{indicator_id}", response_model=ThreatIntelOut)
def update_indicator(
    indicator_id: int,
    payload: ThreatIntelUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    ioc = db.query(ThreatIntelIndicator).filter(ThreatIntelIndicator.id == indicator_id).first()
    if not ioc:
        raise HTTPException(status_code=404, detail="Indicator not found.")
    ioc.status = payload.status
    db.commit()
    db.refresh(ioc)
    return ThreatIntelOut.model_validate(ioc)


@router.delete("/{indicator_id}")
def delete_indicator(
    indicator_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    ioc = db.query(ThreatIntelIndicator).filter(ThreatIntelIndicator.id == indicator_id).first()
    if not ioc:
        raise HTTPException(status_code=404, detail="Indicator not found.")
    db.delete(ioc)
    db.commit()
    return {"deleted": True, "id": indicator_id}
