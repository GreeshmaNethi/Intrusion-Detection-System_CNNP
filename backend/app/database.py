import logging
from sqlalchemy import create_engine, text
from sqlalchemy.orm import declarative_base, sessionmaker
from app.config import settings

logger = logging.getLogger("netsentinel.database")

Base = declarative_base()

ACTIVE_DB_ENGINE = "postgresql"
DB_FALLBACK_REASON: str | None = None


def _build_engine():
    global ACTIVE_DB_ENGINE, DB_FALLBACK_REASON
    url = settings.DATABASE_URL
    if url.startswith("sqlite"):
        ACTIVE_DB_ENGINE = "sqlite"
        return create_engine(url, connect_args={"check_same_thread": False}, future=True)

    try:
        pg_engine = create_engine(
            url,
            pool_pre_ping=True,
            connect_args={"connect_timeout": 3},
            future=True,
        )
        with pg_engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        ACTIVE_DB_ENGINE = "postgresql"
        DB_FALLBACK_REASON = None
        logger.info("Connected to PostgreSQL database successfully.")
        return pg_engine
    except Exception as exc:
        if not settings.ALLOW_SQLITE_FALLBACK:
            raise RuntimeError(
                f"Could not connect to PostgreSQL at {url} and fallback is disabled: {exc}"
            ) from exc
        ACTIVE_DB_ENGINE = "sqlite_fallback"
        DB_FALLBACK_REASON = str(exc).split("\n")[0]
        logger.warning(
            "PostgreSQL unavailable (%s). Using SQLite local fallback at %s for demo continuity.",
            DB_FALLBACK_REASON,
            settings.SQLITE_FALLBACK_URL,
        )
        return create_engine(
            settings.SQLITE_FALLBACK_URL,
            connect_args={"check_same_thread": False},
            future=True,
        )


engine = _build_engine()
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
