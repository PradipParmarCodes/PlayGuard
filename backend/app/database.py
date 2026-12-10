from sqlalchemy import create_engine, inspect, text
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
    """Create missing tables once without blocking concurrent Vercel workers."""
    with engine.connect() as conn:
        if engine.dialect.name == "postgresql":
            # Vercel can cold-start several workers at once. A non-blocking
            # session advisory lock lets one worker migrate while others serve
            # requests against the already-created schema.
            acquired = bool(conn.scalar(text("SELECT pg_try_advisory_lock(381947205)")))
            conn.commit()
            if not acquired:
                return
        try:
            with conn.begin():
                Base.metadata.create_all(bind=conn)
                if engine.dialect.name == "postgresql":
                    conn.execute(text("ALTER TABLE applications ADD COLUMN IF NOT EXISTS play_resource_name VARCHAR(255)"))
                    conn.execute(text("ALTER TABLE applications ADD COLUMN IF NOT EXISTS play_verified_at TIMESTAMPTZ"))
                    conn.execute(text("ALTER TABLE notification_settings ADD COLUMN IF NOT EXISTS gcs_bucket_id VARCHAR(160)"))
                    conn.execute(text("ALTER TABLE notification_settings ADD COLUMN IF NOT EXISTS gcs_last_synced_at TIMESTAMPTZ"))
                    conn.execute(text("ALTER TABLE notification_settings ADD COLUMN IF NOT EXISTS gcs_sync_status TEXT"))
                    conn.execute(text("ALTER TABLE client_billing_profiles ADD COLUMN IF NOT EXISTS first_live_paid_amount FLOAT"))
                    conn.execute(text("ALTER TABLE client_billing_profiles ADD COLUMN IF NOT EXISTS first_live_paid BOOLEAN NOT NULL DEFAULT FALSE"))
                    conn.execute(text("ALTER TABLE client_billing_profiles ADD COLUMN IF NOT EXISTS first_live_paid_on DATE"))
                    conn.execute(text("ALTER TABLE client_billing_profiles ADD COLUMN IF NOT EXISTS first_live_usd_to_inr FLOAT"))
                    conn.execute(text("ALTER TABLE client_billing_profiles ADD COLUMN IF NOT EXISTS transfer_only BOOLEAN NOT NULL DEFAULT FALSE"))
                    conn.execute(text("ALTER TABLE client_payments ADD COLUMN IF NOT EXISTS usd_to_inr FLOAT"))
                elif engine.dialect.name == "sqlite":
                    columns = inspect(conn).get_columns("client_billing_profiles")
                    if not any(column["name"] == "transfer_only" for column in columns):
                        conn.execute(text("ALTER TABLE client_billing_profiles ADD COLUMN transfer_only BOOLEAN NOT NULL DEFAULT FALSE"))
                    if not any(column["name"] == "first_live_usd_to_inr" for column in columns):
                        conn.execute(text("ALTER TABLE client_billing_profiles ADD COLUMN first_live_usd_to_inr FLOAT"))
                    payment_columns = inspect(conn).get_columns("client_payments")
                    if not any(column["name"] == "usd_to_inr" for column in payment_columns):
                        conn.execute(text("ALTER TABLE client_payments ADD COLUMN usd_to_inr FLOAT"))
        finally:
            if engine.dialect.name == "postgresql":
                conn.execute(text("SELECT pg_advisory_unlock(381947205)"))
                conn.commit()
