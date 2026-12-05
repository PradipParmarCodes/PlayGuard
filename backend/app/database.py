from sqlalchemy import create_engine, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker
from app.config import settings


def _sqlalchemy_database_url(raw_url: str) -> str:
    """Use the psycopg v3 driver for provider URLs that omit an explicit driver."""
    if raw_url.startswith("postgresql://"):
        return "postgresql+psycopg://" + raw_url.removeprefix("postgresql://")
    if raw_url.startswith("postgres://"):
        return "postgresql+psycopg://" + raw_url.removeprefix("postgres://")
    return raw_url

engine = create_engine(_sqlalchemy_database_url(settings.database_url), pool_pre_ping=True)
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
    """Create missing tables and migrate columns once per database startup transaction."""
    with engine.begin() as conn:
        if engine.dialect.name == "postgresql":
            # Vercel can cold-start several Python workers at once. Serialize
            # schema creation so concurrent create_all/ALTER TABLE calls cannot
            # deadlock each other on PostgreSQL relation locks.
            conn.execute(text("SELECT pg_advisory_xact_lock(381947205)"))
        Base.metadata.create_all(bind=conn)
        if engine.dialect.name == "postgresql":
            conn.execute(text("ALTER TABLE applications ADD COLUMN IF NOT EXISTS play_resource_name VARCHAR(255)"))
            conn.execute(text("ALTER TABLE applications ADD COLUMN IF NOT EXISTS play_verified_at TIMESTAMPTZ"))
            conn.execute(text("ALTER TABLE notification_settings ADD COLUMN IF NOT EXISTS gcs_bucket_id VARCHAR(160)"))
            conn.execute(text("ALTER TABLE notification_settings ADD COLUMN IF NOT EXISTS gcs_last_synced_at TIMESTAMPTZ"))
            conn.execute(text("ALTER TABLE notification_settings ADD COLUMN IF NOT EXISTS gcs_sync_status TEXT"))
