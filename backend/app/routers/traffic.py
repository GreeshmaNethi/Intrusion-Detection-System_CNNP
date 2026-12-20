from collections import Counter
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import TrafficRecord, User
from app.schemas import TrafficRecordOut
from app.security import get_current_user

router = APIRouter(prefix="/api/traffic", tags=["Traffic Analysis"])


@router.get("")
def list_traffic(
    label: str | None = Query(default=None),
    protocol: str | None = Query(default=None),
    search: str | None = Query(default=None),
    limit: int = Query(default=100, ge=10, le=500),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = db.query(TrafficRecord)
    if label and label in ("Normal", "Malicious"):
        query = query.filter(TrafficRecord.label == label)
    if protocol and protocol.upper() != "ALL":
        query = query.filter(TrafficRecord.protocol == protocol.upper())
    if search:
        pattern = f"%{search.strip()}%"
        query = query.filter(
            (TrafficRecord.src_ip.ilike(pattern))
            | (TrafficRecord.dst_ip.ilike(pattern))
            | (TrafficRecord.attack_category.ilike(pattern))
            | (TrafficRecord.switch_id.ilike(pattern))
        )

    records = query.order_by(TrafficRecord.timestamp.desc()).limit(limit).all()

    all_records = db.query(TrafficRecord).all()
    proto_counts = Counter(r.protocol for r in all_records)
    switch_counts = Counter(r.switch_id for r in all_records)
    top_talkers = Counter(r.src_ip for r in all_records).most_common(6)

    return {
        "records": [TrafficRecordOut.model_validate(r).model_dump() for r in records],
        "stats": {
            "total": len(all_records),
            "filtered": len(records),
            "avg_packet_size": round(
                sum(r.avg_packet_size for r in all_records) / max(len(all_records), 1), 1
            ),
            "total_bytes": sum(r.byte_count for r in all_records),
            "protocol_distribution": [
                {"protocol": k, "count": v} for k, v in proto_counts.most_common()
            ],
            "switch_distribution": [
                {"switch_id": k, "count": v} for k, v in switch_counts.most_common()
            ],
            "top_sources": [{"ip": ip, "flows": cnt} for ip, cnt in top_talkers],
        },
        "contains_demo_data": any(r.is_demo for r in all_records),
    }
