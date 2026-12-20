import json
import os
import pandas as pd
from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import (
    MitigationRule,
    MLModelRun,
    PredictionBatch,
    PredictionRecord,
    SecurityAlert,
    TrafficRecord,
    User,
)
from app.schemas import FlowPredictionRequest, PredictionVerificationUpdate
from app.security import get_current_user
from app.services.dataset_service import (
    read_csv_sample,
    safe_dataset_path,
    save_uploaded_csv_stream,
)
from app.services.ml_service import (
    load_trusted_model_bundle,
    predict_dataframe,
    predict_flow,
)
from app.services.severity_service import classify_severity

router = APIRouter(prefix="/api/detection", tags=["AI Threat Detection"])


def _next_alert_code(db: Session) -> str:
    last = db.query(SecurityAlert.id).order_by(SecurityAlert.id.desc()).first()
    next_num = (last[0] if last else 0) + 1
    return f"NS-ALT-{next_num:05d}"


def _get_active_model_run(db: Session) -> MLModelRun | None:
    return db.query(MLModelRun).filter(MLModelRun.is_active.is_(True)).first()


def _serialize_prediction(p: PredictionRecord) -> dict:
    return {
        "id": p.id,
        "batch_id": p.batch_id,
        "model_run_id": p.model_run_id,
        "model_name": p.model_name,
        "predicted_label": p.predicted_label,
        "attack_category": p.attack_category,
        "is_malicious": p.is_malicious,
        "confidence": p.confidence,
        "probability_supported": p.probability_supported,
        "class_probabilities": json.loads(p.class_probabilities_json) if p.class_probabilities_json else None,
        "src_ip": p.src_ip,
        "dst_ip": p.dst_ip,
        "src_port": p.src_port,
        "dst_port": p.dst_port,
        "protocol": p.protocol,
        "verification_status": p.verification_status,
        "data_origin": p.data_origin,
        "created_at": p.created_at.isoformat(),
    }


@router.post("/analyze")
def analyze_flow(
    payload: FlowPredictionRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    active_run = _get_active_model_run(db)
    artifact = active_run.artifact_filename if active_run else None
    checksum = active_run.model_checksum if active_run else None

    result = predict_flow(
        protocol=payload.protocol,
        packet_count=payload.packet_count,
        byte_count=payload.byte_count,
        duration_sec=payload.duration_sec,
        flag_syn_count=payload.flag_syn_count,
        dst_port=payload.dst_port,
        artifact_filename=artifact,
        expected_checksum=checksum,
    )

    conf = result["confidence"] if result["confidence"] is not None else 0.0

    # Persist analyzed flow record into TrafficRecord
    record = TrafficRecord(
        src_ip=payload.src_ip,
        dst_ip=payload.dst_ip,
        src_port=payload.src_port,
        dst_port=payload.dst_port,
        protocol=payload.protocol,
        packet_count=payload.packet_count,
        byte_count=payload.byte_count,
        duration_sec=payload.duration_sec,
        avg_packet_size=result["avg_packet_size"],
        flow_rate_pps=result["flow_rate_pps"],
        flag_syn_count=payload.flag_syn_count,
        label=result["label"],
        attack_category=result["attack_category"],
        confidence=conf,
        is_malicious=result["is_malicious"],
        switch_id=payload.switch_id,
        is_demo=False,
    )
    db.add(record)
    db.flush()

    # Persist PredictionBatch + PredictionRecord history
    model_name = active_run.model_name if active_run else f"Active {result['model_algorithm']}"
    batch = PredictionBatch(
        source_type="manual_flow",
        source_name=f"{payload.src_ip} → {payload.dst_ip}:{payload.dst_port}",
        model_run_id=active_run.id if active_run else None,
        model_name=model_name,
        algorithm=result["model_algorithm"],
        data_origin="actual_input",
        total_records=1,
        normal_count=0 if result["is_malicious"] else 1,
        malicious_count=1 if result["is_malicious"] else 0,
        created_by=current_user.email,
        owner_id=current_user.id,
    )
    db.add(batch)
    db.flush()

    pred_row = PredictionRecord(
        batch_id=batch.id,
        model_run_id=active_run.id if active_run else None,
        model_name=model_name,
        predicted_label=result["label"],
        attack_category=result["attack_category"],
        is_malicious=result["is_malicious"],
        confidence=result["confidence"],
        probability_supported=result["probability_supported"],
        class_probabilities_json=json.dumps(result["class_probabilities"]) if result["class_probabilities"] else None,
        src_ip=payload.src_ip,
        dst_ip=payload.dst_ip,
        src_port=payload.src_port,
        dst_port=payload.dst_port,
        protocol=payload.protocol,
        verification_status="unverified_prediction",
        data_origin="actual_input",
        owner_id=current_user.id,
    )
    db.add(pred_row)

    created_alert_id = None
    created_alert_code = None
    created_rule_id = None

    if result["is_malicious"]:
        sev, rec_action = classify_severity(db, result["attack_category"], result["confidence"])
        conf_txt = (
            f"{conf * 100:.1f}% model probability"
            if result["probability_supported"]
            else "model prediction (no probability output)"
        )
        alert_code = _next_alert_code(db)
        alert = SecurityAlert(
            alert_code=alert_code,
            title=f"AI Predicted {result['attack_category']}",
            description=(
                f"Automated alert from ML prediction (unverified): flow {payload.src_ip}:{payload.src_port} -> "
                f"{payload.dst_ip}:{payload.dst_port} ({payload.protocol}) predicted as "
                f"{result['attack_category']} ({conf_txt})."
            ),
            severity=sev,
            status="new",
            attack_category=result["attack_category"],
            src_ip=payload.src_ip,
            dst_ip=payload.dst_ip,
            src_port=payload.src_port,
            dst_port=payload.dst_port,
            protocol=payload.protocol,
            confidence=result["confidence"],
            probability_supported=result["probability_supported"],
            affected_device=payload.switch_id,
            recommended_action=rec_action[:120],
            prediction_id=pred_row.id,
            owner_id=current_user.id,
            is_demo=False,
        )
        db.add(alert)
        db.flush()
        created_alert_id = alert.id
        created_alert_code = alert_code

        if payload.auto_mitigate:
            action = "DROP" if sev == "critical" else "RATE_LIMIT"
            rule = MitigationRule(
                rule_name=f"Simulated-{action} {result['attack_category']} ({payload.src_ip})",
                action=action,
                target_ip=payload.src_ip,
                target_port=payload.dst_port,
                protocol=payload.protocol,
                switch_name=payload.switch_id,
                priority=980 if sev == "critical" else 800,
                status="active",
                auto_triggered=True,
                hit_count=0,
                reason=f"Simulated SDN entry for {alert_code} (no live hardware modified)",
                is_demo=False,
            )
            db.add(rule)
            db.flush()
            created_rule_id = rule.id

    db.commit()
    db.refresh(pred_row)

    return {
        **result,
        "traffic_record_id": record.id,
        "prediction_id": pred_row.id,
        "batch_id": batch.id,
        "verification_status": "unverified_prediction",
        "alert_id": created_alert_id,
        "alert_code": created_alert_code,
        "mitigation_rule_id": created_rule_id,
    }


@router.post("/predict-csv")
def predict_uploaded_csv(
    file: UploadFile = File(...),
    max_rows: int = Form(default=500),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if not file.filename:
        raise HTTPException(status_code=400, detail="Please upload a CSV file.")
    max_rows = max(1, min(int(max_rows), settings.MAX_PREDICT_BATCH_ROWS))

    active_run = _get_active_model_run(db)
    try:
        bundle = load_trusted_model_bundle(
            active_run.artifact_filename if active_run else None,
            active_run.model_checksum if active_run else None,
        )
        stored_name, _ = save_uploaded_csv_stream(file.file, file.filename)
        csv_path = safe_dataset_path(stored_name)
        df = read_csv_sample(csv_path, nrows=max_rows)
        # Clean up temporary prediction upload immediately after reading
        if os.path.exists(csv_path):
            os.remove(csv_path)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Prediction CSV processing failed: {exc}")

    if df.empty:
        raise HTTPException(status_code=400, detail="Uploaded CSV contains no rows.")

    preds = predict_dataframe(df, bundle)
    mal_count = sum(1 for p in preds if p["is_malicious"])
    norm_count = len(preds) - mal_count

    model_name = active_run.model_name if active_run else f"Active {bundle.get('algorithm', 'random_forest')}"
    batch = PredictionBatch(
        source_type="uploaded_csv",
        source_name=os.path.basename(file.filename),
        model_run_id=active_run.id if active_run else None,
        model_name=model_name,
        algorithm=bundle.get("algorithm", "random_forest"),
        data_origin="actual_input",
        total_records=len(preds),
        normal_count=norm_count,
        malicious_count=mal_count,
        created_by=current_user.email,
        owner_id=current_user.id,
    )
    db.add(batch)
    db.flush()

    saved_rows = []
    alerts_created = 0
    MAX_AUTO_ALERTS_PER_BATCH = 25
    for p in preds:
        row = PredictionRecord(
            batch_id=batch.id,
            model_run_id=active_run.id if active_run else None,
            model_name=model_name,
            predicted_label=p["label"],
            attack_category=p["attack_category"],
            is_malicious=p["is_malicious"],
            confidence=p["confidence"],
            probability_supported=p["probability_supported"],
            class_probabilities_json=json.dumps(p["class_probabilities"]) if p["class_probabilities"] else None,
            src_ip=p["src_ip"],
            dst_ip=p["dst_ip"],
            src_port=p["src_port"],
            dst_port=p["dst_port"],
            protocol=p["protocol"],
            verification_status="unverified_prediction",
            data_origin="actual_input",
            owner_id=current_user.id,
        )
        db.add(row)
        db.flush()
        saved_rows.append(row)

        if p["is_malicious"] and alerts_created < MAX_AUTO_ALERTS_PER_BATCH:
            sev, rec_action = classify_severity(db, p["attack_category"], p["confidence"])
            code = _next_alert_code(db)
            db.add(
                SecurityAlert(
                    alert_code=code,
                    title=f"Batch Predicted {p['attack_category']}",
                    description=(
                        f"Auto-generated from CSV batch '{batch.source_name}' (#{batch.id}). "
                        f"Unverified ML prediction: {p['attack_category']}."
                    ),
                    severity=sev,
                    status="new",
                    attack_category=p["attack_category"],
                    src_ip=p["src_ip"] or "0.0.0.0",
                    dst_ip=p["dst_ip"] or "0.0.0.0",
                    src_port=p["src_port"],
                    dst_port=p["dst_port"],
                    protocol=p["protocol"] or "TCP",
                    confidence=p["confidence"],
                    probability_supported=p["probability_supported"],
                    affected_device="Batch CSV Upload",
                    recommended_action=rec_action[:120],
                    prediction_id=row.id,
                    owner_id=current_user.id,
                    is_demo=False,
                )
            )
            db.flush()
            alerts_created += 1

    db.commit()
    return {
        "batch_id": batch.id,
        "source_name": batch.source_name,
        "model_name": model_name,
        "algorithm": batch.algorithm,
        "total_records": len(preds),
        "normal_count": norm_count,
        "malicious_count": mal_count,
        "alerts_generated": alerts_created,
        "probability_supported": bundle.get("supports_probability", True),
        "predictions": [_serialize_prediction(r) for r in saved_rows[:100]],
    }


@router.get("/history")
def get_prediction_history(
    filter_label: str = Query(default="all"),
    verification: str = Query(default="all"),
    limit: int = Query(default=100, ge=10, le=500),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = db.query(PredictionRecord).filter(
        or_(PredictionRecord.owner_id == current_user.id, PredictionRecord.owner_id.is_(None))
    )
    if filter_label in ("Normal", "Malicious"):
        query = query.filter(PredictionRecord.predicted_label == filter_label)
    if verification in ("unverified_prediction", "verified_attack", "false_positive"):
        query = query.filter(PredictionRecord.verification_status == verification)

    records = query.order_by(PredictionRecord.created_at.desc()).limit(limit).all()
    all_rows = (
        db.query(PredictionRecord)
        .filter(or_(PredictionRecord.owner_id == current_user.id, PredictionRecord.owner_id.is_(None)))
        .all()
    )
    batches = (
        db.query(PredictionBatch)
        .filter(or_(PredictionBatch.owner_id == current_user.id, PredictionBatch.owner_id.is_(None)))
        .order_by(PredictionBatch.created_at.desc())
        .limit(10)
        .all()
    )

    return {
        "summary": {
            "total_analyzed": len(all_rows),
            "normal_count": sum(1 for r in all_rows if not r.is_malicious),
            "malicious_count": sum(1 for r in all_rows if r.is_malicious),
            "verified_attacks": sum(1 for r in all_rows if r.verification_status == "verified_attack"),
            "false_positives": sum(1 for r in all_rows if r.verification_status == "false_positive"),
            "unverified": sum(1 for r in all_rows if r.verification_status == "unverified_prediction"),
        },
        "batches": [
            {
                "id": b.id,
                "source_type": b.source_type,
                "source_name": b.source_name,
                "model_name": b.model_name,
                "algorithm": b.algorithm,
                "total_records": b.total_records,
                "normal_count": b.normal_count,
                "malicious_count": b.malicious_count,
                "created_at": b.created_at.isoformat(),
            }
            for b in batches
        ],
        "records": [_serialize_prediction(r) for r in records],
    }


@router.patch("/history/{prediction_id}/verify")
def verify_prediction(
    prediction_id: int,
    payload: PredictionVerificationUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    row = db.query(PredictionRecord).filter(PredictionRecord.id == prediction_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="Prediction record not found.")
    if row.owner_id is not None and row.owner_id != current_user.id:
        raise HTTPException(status_code=403, detail="You do not have access to this prediction record.")
    row.verification_status = payload.verification_status
    db.commit()
    db.refresh(row)
    return _serialize_prediction(row)


@router.get("/presets")
def get_sample_presets(current_user: User = Depends(get_current_user)):
    return {
        "presets": [
            {
                "name": "Normal HTTPS Browsing",
                "src_ip": "10.0.10.101",
                "dst_ip": "104.21.44.8",
                "src_port": 51420,
                "dst_port": 443,
                "protocol": "TLS",
                "packet_count": 48,
                "byte_count": 28400,
                "duration_sec": 6.4,
                "flag_syn_count": 1,
            },
            {
                "name": "Volumetric SYN/UDP DDoS",
                "src_ip": "185.220.101.45",
                "dst_ip": "10.0.30.10",
                "src_port": 48120,
                "dst_port": 80,
                "protocol": "TCP",
                "packet_count": 9800,
                "byte_count": 764000,
                "duration_sec": 1.4,
                "flag_syn_count": 3200,
            },
            {
                "name": "Aggressive Port Scan",
                "src_ip": "203.0.113.52",
                "dst_ip": "10.0.30.20",
                "src_port": 44210,
                "dst_port": 31337,
                "protocol": "TCP",
                "packet_count": 180,
                "byte_count": 9720,
                "duration_sec": 0.4,
                "flag_syn_count": 140,
            },
            {
                "name": "SSH Brute Force Burst",
                "src_ip": "91.134.209.18",
                "dst_ip": "10.0.30.20",
                "src_port": 39100,
                "dst_port": 22,
                "protocol": "TCP",
                "packet_count": 480,
                "byte_count": 69000,
                "duration_sec": 8.5,
                "flag_syn_count": 120,
            },
            {
                "name": "SQL Injection Probe",
                "src_ip": "45.155.205.233",
                "dst_ip": "10.0.30.10",
                "src_port": 52180,
                "dst_port": 8080,
                "protocol": "HTTP",
                "packet_count": 96,
                "byte_count": 98200,
                "duration_sec": 1.8,
                "flag_syn_count": 4,
            },
        ]
    }
