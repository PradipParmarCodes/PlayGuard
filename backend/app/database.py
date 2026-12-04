from sqlalchemy import create_engine, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker
from app.config import settings

engine = create_engine(settings.database_url, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


class Base(DeclarativeBase):
    """Base declarative class for SQLAlchemy models."""


def get_db():
    """Yield a database session per request and ensure closure."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def ensure_schema() -> None:
    """Create missing tables and idempotently migrate existing columns."""
    Base.metadata.create_all(bind=engine)
    if engine.dialect.name == "postgresql":
        with engine.begin() as conn:
            conn.execute(text("ALTER TABLE applications ADD COLUMN IF NOT EXISTS play_resource_name VARCHAR(255)"))
            conn.execute(text("ALTER TABLE applications ADD COLUMN IF NOT EXISTS play_verified_at TIMESTAMPTZ"))
            conn.execute(text("ALTER TABLE notification_settings ADD COLUMN IF NOT EXISTS gcs_bucket_id VARCHAR(160)"))
            conn.execute(text("ALTER TABLE notification_settings ADD COLUMN IF NOT EXISTS gcs_last_synced_at TIMESTAMPTZ"))
            conn.execute(text("ALTER TABLE notification_settings ADD COLUMN IF NOT EXISTS gcs_sync_status TEXT"))
