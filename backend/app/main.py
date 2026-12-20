import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import inspect, text

from app.config import settings
from app.database import ACTIVE_DB_ENGINE, DB_FALLBACK_REASON, Base, SessionLocal, engine
from app.middleware import RateLimitMiddleware, SecurityHeadersMiddleware
from app.routers import (
    alerts,
    auth,
    dashboard,
    datasets,
    detection,
    intelligence,
    mitigation,
    ml_lab,
    reports,
    settings as settings_router,
    topology,
    traffic,
)
from app.services.seed_service import seed_database

logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)s | %(name)s | %(message)s")
logger = logging.getLogger("netsentinel.main")


def _ensure_ml_columns() -> None:
    """Safely add Prompt 2 nullable columns to existing ml_model_runs tables without losing data."""
    inspector = inspect(engine)
    if "ml_model_runs" not in inspector.get_table_names():
        return
    existing = {col["name"] for col in inspector.get_columns("ml_model_runs")}
    additions = {
        "artifact_filename": "VARCHAR(180)",
        "model_checksum": "VARCHAR(80)",
        "dataset_id": "INTEGER",
        "dataset_name": "VARCHAR(180)",
        "data_source": "VARCHAR(30)",
        "training_status": "VARCHAR(30)",
        "supports_probability": "BOOLEAN",
        "classification_report_json": "TEXT",
        "multiclass_cm_json": "TEXT",
        "class_labels_json": "TEXT",
        "preprocessing_summary_json": "TEXT",
    }
    with engine.begin() as conn:
        for col_name, col_type in additions.items():
            if col_name not in existing:
                conn.execute(text(f"ALTER TABLE ml_model_runs ADD COLUMN {col_name} {col_type}"))
                logger.info("Added column ml_model_runs.%s", col_name)


def _ensure_prompt3_columns() -> None:
    """Safely add Prompt 3 nullable columns to existing security_alerts tables."""
    inspector = inspect(engine)
    if "security_alerts" not in inspector.get_table_names():
        return
    existing = {col["name"] for col in inspector.get_columns("security_alerts")}
    additions = {
        "alert_code": "VARCHAR(40)",
        "src_port": "INTEGER",
        "dst_port": "INTEGER",
        "protocol": "VARCHAR(20)",
        "investigation_notes": "TEXT",
        "prediction_id": "INTEGER",
        "probability_supported": "BOOLEAN",
        "updated_at": "TIMESTAMP",
    }
    with engine.begin() as conn:
        for col_name, col_type in additions.items():
            if col_name not in existing:
                conn.execute(text(f"ALTER TABLE security_alerts ADD COLUMN {col_name} {col_type}"))
                logger.info("Added column security_alerts.%s", col_name)


def _ensure_prompt4_columns() -> None:
    """Safely add Prompt 4 nullable ownership/topology columns to pre-existing databases."""
    inspector = inspect(engine)
    table_additions = {
        "network_devices": {"topology_id": "INTEGER", "owner_id": "INTEGER"},
        "network_links": {"topology_id": "INTEGER"},
        "security_alerts": {"owner_id": "INTEGER"},
        "mitigation_actions": {"owner_id": "INTEGER"},
        "datasets": {"owner_id": "INTEGER"},
        "prediction_batches": {"owner_id": "INTEGER"},
        "prediction_records": {"owner_id": "INTEGER"},
        "generated_reports": {"filters_json": "TEXT", "owner_id": "INTEGER"},
    }
    existing_tables = set(inspector.get_table_names())
    with engine.begin() as conn:
        for tbl, cols in table_additions.items():
            if tbl not in existing_tables:
                continue
            existing_cols = {c["name"] for c in inspector.get_columns(tbl)}
            for col_name, col_type in cols.items():
                if col_name not in existing_cols:
                    conn.execute(text(f"ALTER TABLE {tbl} ADD COLUMN {col_name} {col_type}"))
                    logger.info("Added column %s.%s", tbl, col_name)

        # Allow duplicate device names across separate saved topologies (drop legacy unique index on network_devices.name)
        if "network_devices" in existing_tables:
            if engine.dialect.name == "sqlite":
                idx_rows = conn.execute(text("PRAGMA index_list('network_devices')")).fetchall()
                has_name_unique = False
                for idx in idx_rows:
                    idx_name = idx[1]
                    is_unique = idx[2]
                    if is_unique:
                        cols_info = conn.execute(text(f"PRAGMA index_info('{idx_name}')")).fetchall()
                        if len(cols_info) == 1 and cols_info[0][2] == "name":
                            has_name_unique = True
                            break
                if has_name_unique:
                    conn.execute(text("PRAGMA foreign_keys=OFF"))
                    conn.execute(text(
                        """
                        CREATE TABLE network_devices_new (
                            id INTEGER PRIMARY KEY,
                            topology_id INTEGER REFERENCES network_topologies(id) ON DELETE CASCADE,
                            name VARCHAR(80) NOT NULL,
                            device_type VARCHAR(30) NOT NULL,
                            ip_address VARCHAR(45) NOT NULL,
                            mac_address VARCHAR(32),
                            status VARCHAR(20) NOT NULL,
                            location VARCHAR(80) NOT NULL,
                            pos_x FLOAT NOT NULL,
                            pos_y FLOAT NOT NULL,
                            cpu_usage FLOAT NOT NULL,
                            throughput_mbps FLOAT NOT NULL,
                            description VARCHAR(255),
                            is_simulated BOOLEAN NOT NULL,
                            owner_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
                            created_at DATETIME NOT NULL
                        )
                        """
                    ))
                    conn.execute(text(
                        """
                        INSERT INTO network_devices_new (
                            id, topology_id, name, device_type, ip_address, mac_address,
                            status, location, pos_x, pos_y, cpu_usage, throughput_mbps,
                            description, is_simulated, owner_id, created_at
                        )
                        SELECT
                            id, topology_id, name, device_type, ip_address, mac_address,
                            status, location, pos_x, pos_y, cpu_usage, throughput_mbps,
                            description, is_simulated, owner_id, created_at
                        FROM network_devices
                        """
                    ))
                    conn.execute(text("DROP TABLE network_devices"))
                    conn.execute(text("ALTER TABLE network_devices_new RENAME TO network_devices"))
                    conn.execute(text("PRAGMA foreign_keys=ON"))
                    logger.info("Migrated network_devices table to allow multi-topology device names.")
            elif engine.dialect.name == "postgresql":
                conn.execute(text("ALTER TABLE network_devices DROP CONSTRAINT IF EXISTS network_devices_name_key"))


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Initializing NetSentinel AI database schema (%s)...", ACTIVE_DB_ENGINE)
    Base.metadata.create_all(bind=engine)
    _ensure_ml_columns()
    _ensure_prompt3_columns()
    _ensure_prompt4_columns()
    if settings.SEED_DEMO_DATA:
        db = SessionLocal()
        try:
            seed_database(db)
            logger.info("Demo seed check completed.")
        finally:
            db.close()
    yield
    logger.info("Shutting down NetSentinel AI backend.")


app = FastAPI(
    title="NetSentinel AI API",
    description="AI-Driven Intrusion Detection and Automated Threat Mitigation in Software-Defined Networks (SDN)",
    version=settings.APP_VERSION,
    docs_url="/api/docs" if settings.ENVIRONMENT != "production" else None,
    redoc_url=None,
    lifespan=lifespan,
)

app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(RateLimitMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(
        status_code=500,
        content={"detail": "An unexpected internal server error occurred."},
    )


@app.get("/api/health", tags=["System"])
def health_check():
    db_ok = True
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception:
        db_ok = False
    return {
        "status": "ok" if db_ok else "degraded",
        "app": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "environment": settings.ENVIRONMENT,
        "database_connected": db_ok,
        "database_engine": ACTIVE_DB_ENGINE,
        "fallback_note": DB_FALLBACK_REASON if settings.ENVIRONMENT != "production" else None,
        "simulation_mode": True,
    }


app.include_router(auth.router)
app.include_router(dashboard.router)
app.include_router(topology.router)
app.include_router(traffic.router)
app.include_router(detection.router)
app.include_router(datasets.router)
app.include_router(intelligence.router)
app.include_router(alerts.router)
app.include_router(mitigation.router)
app.include_router(ml_lab.router)
app.include_router(reports.router)
app.include_router(settings_router.router)
