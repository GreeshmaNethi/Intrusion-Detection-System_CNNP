import json
import os
from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Dataset, User
from app.schemas import DatasetCleanRequest, DatasetConfigureRequest
from app.security import get_current_user
from app.services.dataset_service import (
    analyze_csv_streaming,
    clean_dataset_file,
    generate_cicids_sample_csv,
    safe_dataset_path,
    save_uploaded_csv_stream,
)

router = APIRouter(prefix="/api/datasets", tags=["Dataset Management"])


def _serialize_dataset(ds: Dataset) -> dict:
    return {
        "id": ds.id,
        "original_filename": ds.original_filename,
        "file_size_bytes": ds.file_size_bytes,
        "row_count": ds.row_count,
        "column_count": ds.column_count,
        "columns": json.loads(ds.columns_json),
        "missing_values": json.loads(ds.missing_values_json),
        "total_missing": sum(json.loads(ds.missing_values_json).values()),
        "inf_values_count": ds.inf_values_count,
        "duplicate_rows_count": ds.duplicate_rows_count,
        "target_column": ds.target_column,
        "selected_features": json.loads(ds.selected_features_json) if ds.selected_features_json else [],
        "label_mapping": json.loads(ds.label_mapping_json) if ds.label_mapping_json else {},
        "column_mapping": json.loads(ds.column_mapping_json) if ds.column_mapping_json else {},
        "class_distribution": json.loads(ds.class_distribution_json) if ds.class_distribution_json else [],
        "normal_count": ds.normal_count,
        "malicious_count": ds.malicious_count,
        "is_cleaned": ds.is_cleaned,
        "is_sample": ds.is_sample,
        "uploaded_by": ds.uploaded_by,
        "created_at": ds.created_at.isoformat(),
        "updated_at": ds.updated_at.isoformat() if ds.updated_at else ds.created_at.isoformat(),
    }


def _persist_profiled_dataset(
    db: Session,
    *,
    original_filename: str,
    stored_filename: str,
    file_size_bytes: int,
    uploaded_by: str,
    owner_id: int,
    is_sample: bool = False,
) -> tuple[Dataset, dict]:
    path = safe_dataset_path(stored_filename)
    profile = analyze_csv_streaming(path, preview_rows=20)
    ds = Dataset(
        original_filename=original_filename,
        stored_filename=stored_filename,
        file_size_bytes=file_size_bytes,
        row_count=profile["row_count"],
        column_count=profile["column_count"],
        columns_json=json.dumps(profile["columns"]),
        missing_values_json=json.dumps(profile["missing_values"]),
        inf_values_count=profile["inf_values_count"],
        duplicate_rows_count=profile["duplicate_rows_count"],
        target_column=profile["target_column"],
        selected_features_json=json.dumps(profile["recommended_features"]),
        label_mapping_json=json.dumps(profile["suggested_label_mapping"]),
        column_mapping_json=json.dumps(profile["suggested_mapping"]),
        class_distribution_json=json.dumps(profile["label_distribution"]),
        normal_count=profile["normal_count"],
        malicious_count=profile["malicious_count"],
        is_cleaned=False,
        is_sample=is_sample,
        uploaded_by=uploaded_by,
        owner_id=owner_id,
    )
    db.add(ds)
    db.commit()
    db.refresh(ds)
    return ds, profile


def _check_dataset_access(ds: Dataset | None, user: User):
    if not ds:
        raise HTTPException(status_code=404, detail="Dataset not found.")
    if ds.owner_id is not None and ds.owner_id != user.id:
        raise HTTPException(status_code=403, detail="You do not have access to this dataset.")


@router.get("")
def list_datasets(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    rows = (
        db.query(Dataset)
        .filter(or_(Dataset.owner_id == current_user.id, Dataset.owner_id.is_(None)))
        .order_by(Dataset.created_at.desc())
        .all()
    )
    return {"datasets": [_serialize_dataset(d) for d in rows]}


@router.post("/upload", status_code=status.HTTP_201_CREATED)
def upload_dataset(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if not file.filename:
        raise HTTPException(status_code=400, detail="No file selected.")
    try:
        stored_name, size_bytes = save_uploaded_csv_stream(file.file, file.filename)
        ds, profile = _persist_profiled_dataset(
            db,
            original_filename=os.path.basename(file.filename),
            stored_filename=stored_name,
            file_size_bytes=size_bytes,
            uploaded_by=current_user.email,
            owner_id=current_user.id,
            is_sample=False,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Failed to parse CSV dataset: {exc}")

    return {"dataset": _serialize_dataset(ds), "profile": profile}


@router.post("/generate-sample", status_code=status.HTTP_201_CREATED)
def generate_sample_cicids(
    rows: int = Query(default=1600, ge=300, le=5000),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    stored_name, size_bytes = generate_cicids_sample_csv(rows=rows)
    ds, profile = _persist_profiled_dataset(
        db,
        original_filename=f"SAMPLE_CICIDS2017_Style_{rows}rows.csv",
        stored_filename=stored_name,
        file_size_bytes=size_bytes,
        uploaded_by=current_user.email,
        owner_id=current_user.id,
        is_sample=True,
    )
    return {"dataset": _serialize_dataset(ds), "profile": profile}


@router.get("/{dataset_id}")
def get_dataset_detail(
    dataset_id: int,
    target_column: str | None = Query(default=None),
    preview_rows: int = Query(default=20, ge=5, le=50),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    ds = db.query(Dataset).filter(Dataset.id == dataset_id).first()
    _check_dataset_access(ds, current_user)
    path = safe_dataset_path(ds.stored_filename)
    if not os.path.exists(path):
        raise HTTPException(status_code=404, detail="Dataset file is missing on server.")

    profile = analyze_csv_streaming(
        path,
        target_column=target_column or ds.target_column,
        preview_rows=preview_rows,
    )
    return {"dataset": _serialize_dataset(ds), "profile": profile}


@router.put("/{dataset_id}/configure")
def configure_dataset_mapping(
    dataset_id: int,
    payload: DatasetConfigureRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    ds = db.query(Dataset).filter(Dataset.id == dataset_id).first()
    _check_dataset_access(ds, current_user)

    path = safe_dataset_path(ds.stored_filename)
    profile = analyze_csv_streaming(path, target_column=payload.target_column, preview_rows=15)
    if payload.target_column not in profile["columns"]:
        raise HTTPException(status_code=400, detail=f"Target column '{payload.target_column}' not found.")

    ds.target_column = payload.target_column
    ds.selected_features_json = json.dumps(
        payload.selected_features
        if payload.selected_features is not None
        else profile["recommended_features"]
    )
    if payload.column_mapping is not None:
        ds.column_mapping_json = json.dumps(payload.column_mapping)
    if payload.label_mapping is not None:
        ds.label_mapping_json = json.dumps(payload.label_mapping)
    else:
        ds.label_mapping_json = json.dumps(profile["suggested_label_mapping"])

    ds.class_distribution_json = json.dumps(profile["label_distribution"])
    ds.normal_count = profile["normal_count"]
    ds.malicious_count = profile["malicious_count"]
    db.commit()
    db.refresh(ds)
    return {"dataset": _serialize_dataset(ds), "profile": profile}


@router.post("/{dataset_id}/clean")
def clean_dataset(
    dataset_id: int,
    payload: DatasetCleanRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    ds = db.query(Dataset).filter(Dataset.id == dataset_id).first()
    _check_dataset_access(ds, current_user)

    src_path = safe_dataset_path(ds.stored_filename)
    try:
        cleaned_filename, summary = clean_dataset_file(
            src_path,
            f"ds{ds.id}",
            remove_duplicates=payload.remove_duplicates,
            handle_infinite=payload.handle_infinite,
            missing_strategy=payload.missing_strategy,
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Dataset cleaning failed: {exc}")

    # Re-profile cleaned file and update dataset pointer
    cleaned_path = safe_dataset_path(cleaned_filename)
    profile = analyze_csv_streaming(cleaned_path, target_column=ds.target_column, preview_rows=20)
    ds.stored_filename = cleaned_filename
    ds.file_size_bytes = summary["file_size_bytes"]
    ds.row_count = profile["row_count"]
    ds.missing_values_json = json.dumps(profile["missing_values"])
    ds.inf_values_count = profile["inf_values_count"]
    ds.duplicate_rows_count = profile["duplicate_rows_count"]
    ds.class_distribution_json = json.dumps(profile["label_distribution"])
    ds.normal_count = profile["normal_count"]
    ds.malicious_count = profile["malicious_count"]
    ds.is_cleaned = True
    db.commit()
    db.refresh(ds)

    return {"dataset": _serialize_dataset(ds), "profile": profile, "cleaning_summary": summary}


@router.delete("/{dataset_id}")
def delete_dataset(
    dataset_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    ds = db.query(Dataset).filter(Dataset.id == dataset_id).first()
    _check_dataset_access(ds, current_user)
    try:
        path = safe_dataset_path(ds.stored_filename)
        if os.path.exists(path):
            os.remove(path)
    except Exception:
        pass
    db.delete(ds)
    db.commit()
    return {"deleted": True, "id": dataset_id}
