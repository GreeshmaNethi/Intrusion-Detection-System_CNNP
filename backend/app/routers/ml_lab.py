import json
import os
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Dataset, MLModelRun, User
from app.schemas import MLTrainRequest
from app.security import get_current_user
from app.services.dataset_service import safe_dataset_path
from app.services.ml_service import (
    MODEL_PATH,
    load_trusted_model_bundle,
    safe_artifact_path,
    train_and_evaluate,
    train_from_dataset_csv,
)
import joblib

router = APIRouter(prefix="/api/ml-lab", tags=["ML Model Lab"])


def _safe_json_loads(raw: str | None, fallback):
    if not raw:
        return fallback
    try:
        return json.loads(raw)
    except Exception:
        return fallback


def _serialize_run(run: MLModelRun) -> dict:
    return {
        "id": run.id,
        "model_name": run.model_name,
        "algorithm": run.algorithm,
        "version": run.version,
        "accuracy": run.accuracy,
        "precision_score": run.precision_score,
        "recall_score": run.recall_score,
        "f1_score": run.f1_score,
        "false_positive_rate": run.false_positive_rate,
        "training_samples": run.training_samples,
        "features_used": run.features_used,
        "confusion_matrix": _safe_json_loads(run.confusion_matrix_json, {"tn": 0, "fp": 0, "fn": 0, "tp": 0}),
        "multiclass_confusion_matrix": _safe_json_loads(run.multiclass_cm_json, None),
        "classification_report": _safe_json_loads(run.classification_report_json, []),
        "class_labels": _safe_json_loads(run.class_labels_json, []),
        "feature_importance": _safe_json_loads(run.feature_importance_json, []),
        "preprocessing_summary": _safe_json_loads(run.preprocessing_summary_json, None),
        "supports_probability": True if run.supports_probability is None else bool(run.supports_probability),
        "dataset_id": run.dataset_id,
        "dataset_name": run.dataset_name or "Synthetic SDN Baseline",
        "data_source": run.data_source or "synthetic_sample",
        "training_status": run.training_status or "completed",
        "artifact_filename": run.artifact_filename,
        "is_active": run.is_active,
        "trained_at": run.trained_at.isoformat(),
        "notes": run.notes,
    }


@router.get("/models")
def list_models(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    runs = db.query(MLModelRun).order_by(MLModelRun.trained_at.desc()).all()
    serialized = [_serialize_run(r) for r in runs]
    return {
        "models": serialized,
        "active_model": next((m for m in serialized if m["is_active"]), None),
    }


@router.post("/train", status_code=status.HTTP_201_CREATED)
def train_model(
    payload: MLTrainRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    nice_names = {
        "random_forest": "Random Forest",
        "extra_trees": "Extra Trees",
        "decision_tree": "Decision Tree",
        "logistic_regression": "Logistic Regression",
    }

    dataset_name = "Synthetic SDN Sample Dataset"
    dataset_id = None
    data_source = "synthetic_sample"

    try:
        if payload.dataset_id:
            ds = db.query(Dataset).filter(Dataset.id == payload.dataset_id).first()
            if not ds:
                raise HTTPException(status_code=404, detail="Selected dataset not found.")
            if ds.owner_id is not None and ds.owner_id != current_user.id:
                raise HTTPException(status_code=403, detail="You do not have access to train on this dataset.")
            csv_path = safe_dataset_path(ds.stored_filename)
            if not os.path.exists(csv_path):
                raise HTTPException(status_code=404, detail="Dataset CSV file is missing on server.")

            target_col = payload.target_column or ds.target_column
            if not target_col:
                raise HTTPException(
                    status_code=400,
                    detail="Please select a target label column for this dataset before training.",
                )

            selected_features = payload.selected_features or (
                _safe_json_loads(ds.selected_features_json, None)
            )
            label_mapping = payload.label_mapping or (
                _safe_json_loads(ds.label_mapping_json, None)
            )

            metrics = train_from_dataset_csv(
                csv_path,
                target_column=target_col,
                algorithm=payload.algorithm,
                selected_features=selected_features,
                label_mapping=label_mapping,
                test_size=payload.test_size,
                missing_strategy=payload.missing_strategy,
                drop_duplicates=payload.drop_duplicates,
                handle_infinite=payload.handle_infinite,
                use_scaling=payload.use_scaling,
                max_rows=payload.max_rows,
                binary_only=payload.binary_only,
            )
            dataset_id = ds.id
            dataset_name = ds.original_filename
            data_source = "synthetic_sample" if ds.is_sample else "uploaded_dataset"
        else:
            metrics = train_and_evaluate(
                algorithm=payload.algorithm,
                sample_size=payload.sample_size,
            )
    except HTTPException:
        raise
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Model training failed: {exc}")

    # Mark previous runs inactive and persist new model run
    db.query(MLModelRun).update({"is_active": False})
    count = db.query(MLModelRun).count()
    name = (
        payload.model_name.strip()
        if payload.model_name
        else f"{nice_names[payload.algorithm]} ({'Uploaded CSV' if data_source == 'uploaded_dataset' else 'Sample'})"
    )
    run = MLModelRun(
        model_name=name,
        algorithm=metrics["algorithm"],
        version=f"v1.{count}",
        accuracy=metrics["accuracy"],
        precision_score=metrics["precision_score"],
        recall_score=metrics["recall_score"],
        f1_score=metrics["f1_score"],
        false_positive_rate=metrics["false_positive_rate"],
        training_samples=metrics["training_samples"],
        features_used=metrics["features_used"][:250],
        confusion_matrix_json=json.dumps(metrics["confusion_matrix"]),
        multiclass_cm_json=json.dumps(metrics["multiclass_confusion_matrix"]),
        classification_report_json=json.dumps(metrics["classification_report"]),
        class_labels_json=json.dumps(metrics["class_labels"]),
        feature_importance_json=json.dumps(metrics["feature_importance"]),
        preprocessing_summary_json=json.dumps(metrics["preprocessing_summary"]),
        supports_probability=metrics["supports_probability"],
        artifact_filename=metrics["artifact_filename"],
        model_checksum=metrics["model_checksum"],
        dataset_id=dataset_id,
        dataset_name=dataset_name,
        data_source=data_source,
        training_status="completed",
        is_active=True,
        notes=f"Trained on {metrics['training_samples']} rows ({dataset_name}) by {current_user.email}",
    )
    db.add(run)
    db.commit()
    db.refresh(run)
    return _serialize_run(run)


@router.post("/models/{model_id}/activate")
def activate_model(
    model_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    run = db.query(MLModelRun).filter(MLModelRun.id == model_id).first()
    if not run:
        raise HTTPException(status_code=404, detail="Model run not found.")

    # Safely verify and reload persisted Pipeline artifact if present
    if run.artifact_filename:
        try:
            bundle = load_trusted_model_bundle(run.artifact_filename, run.model_checksum)
            joblib.dump(bundle, MODEL_PATH)
        except (FileNotFoundError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=f"Cannot safely load saved model: {exc}")

    db.query(MLModelRun).update({"is_active": False})
    run.is_active = True
    db.commit()
    db.refresh(run)
    return _serialize_run(run)


@router.delete("/models/{model_id}")
def delete_model(
    model_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    run = db.query(MLModelRun).filter(MLModelRun.id == model_id).first()
    if not run:
        raise HTTPException(status_code=404, detail="Model run not found.")
    if run.is_active:
        raise HTTPException(status_code=400, detail="Cannot delete the currently active model.")

    if run.artifact_filename:
        try:
            path = safe_artifact_path(run.artifact_filename)
            if os.path.exists(path):
                os.remove(path)
        except Exception:
            pass
    db.delete(run)
    db.commit()
    return {"deleted": True, "id": model_id}
