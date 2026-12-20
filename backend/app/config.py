import os
import secrets
from dotenv import load_dotenv

load_dotenv()


def _normalize_db_url(raw_url: str) -> str:
    if raw_url.startswith("postgres://"):
        return raw_url.replace("postgres://", "postgresql+psycopg2://", 1)
    return raw_url


class Settings:
    APP_NAME: str = os.getenv("APP_NAME", "NetSentinel AI")
    APP_VERSION: str = os.getenv("APP_VERSION", "1.4.0")
    ENVIRONMENT: str = os.getenv("ENVIRONMENT", "development").lower()

    DATABASE_URL: str = _normalize_db_url(
        os.getenv(
            "DATABASE_URL",
            "postgresql+psycopg2://postgres:postgres@localhost:5432/netsentinel_ai",
        )
    )
    ALLOW_SQLITE_FALLBACK: bool = (
        os.getenv("ALLOW_SQLITE_FALLBACK", "true" if os.getenv("ENVIRONMENT", "development").lower() != "production" else "false").lower()
        == "true"
    )
    SQLITE_FALLBACK_URL: str = os.getenv("SQLITE_FALLBACK_URL", "sqlite:///./netsentinel_demo.db")

    _raw_secret = os.getenv("JWT_SECRET_KEY", "").strip()
    if ENVIRONMENT == "production" and (not _raw_secret or "REPLACE_WITH" in _raw_secret):
        raise RuntimeError("JWT_SECRET_KEY must be set to a strong secret in production.")
    JWT_SECRET_KEY: str = _raw_secret or secrets.token_urlsafe(32)
    JWT_ALGORITHM: str = os.getenv("JWT_ALGORITHM", "HS256")
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int = int(os.getenv("JWT_ACCESS_TOKEN_EXPIRE_MINUTES", "720"))

    CORS_ORIGINS: list[str] = [
        origin.strip()
        for origin in os.getenv("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",")
        if origin.strip()
    ]
    SEED_DEMO_DATA: bool = os.getenv("SEED_DEMO_DATA", "true").lower() == "true"

    MODEL_DIR: str = os.path.join(os.path.dirname(os.path.dirname(__file__)), "ml_artifacts")
    DATASET_DIR: str = os.path.join(os.path.dirname(os.path.dirname(__file__)), "uploaded_datasets")

    MAX_UPLOAD_MB: int = int(os.getenv("MAX_UPLOAD_MB", "100"))
    MAX_TRAINING_ROWS: int = int(os.getenv("MAX_TRAINING_ROWS", "50000"))
    MAX_PREVIEW_ROWS: int = int(os.getenv("MAX_PREVIEW_ROWS", "50"))
    MAX_PREDICT_BATCH_ROWS: int = int(os.getenv("MAX_PREDICT_BATCH_ROWS", "2000"))
    RATE_LIMIT_PER_MIN: int = int(os.getenv("RATE_LIMIT_PER_MIN", "240"))
    AUTH_RATE_LIMIT_PER_MIN: int = int(os.getenv("AUTH_RATE_LIMIT_PER_MIN", "30"))


settings = Settings()
