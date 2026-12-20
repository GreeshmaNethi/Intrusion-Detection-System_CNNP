import json
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.config import settings
from app.database import ACTIVE_DB_ENGINE, DB_FALLBACK_REASON, get_db
from app.models import MLModelRun, SystemSetting, User
from app.schemas import SettingsUpdate
from app.security import get_current_user

router = APIRouter(prefix="/api/settings", tags=["Settings"])

ALLOWED_SECTIONS = {
    "controller",
    "automation",
    "notifications",
    "appearance",
    "model_config",
    "dataset_config",
}

SECTION_DEFAULTS = {
    "model_config": {
        "default_algorithm": "random_forest",
        "default_test_split": 0.25,
        "default_missing_strategy": "median",
        "auto_scale_linear": True,
    },
    "dataset_config": {
        "max_upload_mb": settings.MAX_UPLOAD_MB,
        "max_training_rows": settings.MAX_TRAINING_ROWS,
        "auto_remove_duplicates": True,
        "auto_handle_infinite": True,
    },
}


def _user_key(user_id: int, section: str) -> str:
    return f"user:{user_id}:{section}"


@router.get("")
def get_settings(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    rows = db.query(SystemSetting).all()
    raw_map = {row.key: json.loads(row.value_json) for row in rows}

    merged = dict(SECTION_DEFAULTS)
    for sec in ALLOWED_SECTIONS:
        user_val = raw_map.get(_user_key(current_user.id, sec))
        global_val = raw_map.get(sec)
        if global_val or user_val:
            merged[sec] = {**(merged.get(sec, {})), **(global_val or {}), **(user_val or {})}

    active_model = db.query(MLModelRun).filter(MLModelRun.is_active.is_(True)).first()

    return {
        "settings": merged,
        "system": {
            "app_name": settings.APP_NAME,
            "app_version": settings.APP_VERSION,
            "environment": settings.ENVIRONMENT,
            "db_engine": ACTIVE_DB_ENGINE,
            "db_fallback_reason": DB_FALLBACK_REASON if settings.ENVIRONMENT != "production" else None,
            "active_model": {
                "name": active_model.model_name if active_model else "None",
                "algorithm": active_model.algorithm if active_model else "None",
                "version": active_model.version if active_model else "",
            },
            "profile": {
                "id": current_user.id,
                "full_name": current_user.full_name,
                "email": current_user.email,
                "role": current_user.role,
                "organization": current_user.organization,
            },
        },
    }


@router.put("/{section}")
def update_settings_section(
    section: str,
    payload: SettingsUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if section not in ALLOWED_SECTIONS:
        raise HTTPException(status_code=400, detail=f"Unsupported settings section: {section}")

    key = _user_key(current_user.id, section)
    row = db.query(SystemSetting).filter(SystemSetting.key == key).first()
    if row:
        merged = {**json.loads(row.value_json), **payload.values}
        row.value_json = json.dumps(merged)
    else:
        base = SECTION_DEFAULTS.get(section, {})
        merged = {**base, **payload.values}
        db.add(SystemSetting(key=key, value_json=json.dumps(merged)))

    db.commit()
    return {"section": section, "values": merged, "saved": True}
