from datetime import date, datetime, timezone
from sqlalchemy import Boolean, Date, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint, false
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.database import Base


class Application(Base):
    """Registered Android application tracked in PlayGuard."""

    __tablename__ = "applications"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    package_name: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    display_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    source: Mapped[str] = mapped_column(String(30), default="manual")
    status: Mapped[str] = mapped_column(String(30), default="not_scanned")
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    play_resource_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    play_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )

    latest_vitals: Mapped["AppVitalsSnapshot | None"] = relationship(
        "AppVitalsSnapshot",
        back_populates="application",
        uselist=False,
        cascade="all, delete-orphan",
    )
    latest_policy_audit: Mapped["PlayPolicyAudit | None"] = relationship(
        "PlayPolicyAudit",
        back_populates="application",
        uselist=False,
        cascade="all, delete-orphan",
    )
    billing_profile: Mapped["ClientBillingProfile | None"] = relationship(
        "ClientBillingProfile",
        back_populates="application",
        uselist=False,
        cascade="all, delete-orphan",
    )


class ClientBillingProfile(Base):
    """Client-facing billing notes and weekly amount for one tracked app."""

    __tablename__ = "client_billing_profiles"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    application_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("applications.id", ondelete="CASCADE"), unique=True, index=True
    )
    client_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    live_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    transfer_only: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    weekly_amount: Mapped[float | None] = mapped_column(Float, nullable=True)
    first_live_paid_amount: Mapped[float | None] = mapped_column(Float, nullable=True)
    first_live_paid: Mapped[bool] = mapped_column(Boolean, default=False)
    first_live_paid_on: Mapped[date | None] = mapped_column(Date, nullable=True)
    first_live_usd_to_inr: Mapped[float | None] = mapped_column(Float, nullable=True)
    currency: Mapped[str] = mapped_column(String(8), default="USD")
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc)
    )

    application: Mapped[Application] = relationship("Application", back_populates="billing_profile")
    payments: Mapped[list["ClientPayment"]] = relationship(
        "ClientPayment",
        back_populates="billing_profile",
        cascade="all, delete-orphan",
        order_by="ClientPayment.week_start.desc()",
    )


class ClientPayment(Base):
    """One weekly payment check for a client app."""

    __tablename__ = "client_payments"
    __table_args__ = (UniqueConstraint("billing_profile_id", "week_start", name="uq_client_payment_week"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    billing_profile_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("client_billing_profiles.id", ondelete="CASCADE"), index=True
    )
    week_start: Mapped[date] = mapped_column(Date, index=True)
    amount: Mapped[float] = mapped_column(Float, default=0)
    paid: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    paid_on: Mapped[date | None] = mapped_column(Date, nullable=True)
    usd_to_inr: Mapped[float | None] = mapped_column(Float, nullable=True)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc)
    )

    billing_profile: Mapped[ClientBillingProfile] = relationship("ClientBillingProfile", back_populates="payments")


class User(Base):
    """PlayGuard account; client users are restricted to assigned applications."""

    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    username: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    display_name: Mapped[str] = mapped_column(String(255))
    password_hash: Mapped[str] = mapped_column(String(512))
    role: Mapped[str] = mapped_column(String(30), default="client_viewer", index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )


class UserApplication(Base):
    """Explicit app assignment used for client-level data isolation."""

    __tablename__ = "user_applications"
    __table_args__ = (UniqueConstraint("user_id", "application_id", name="uq_user_application"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[int] = mapped_column(Integer, ForeignKey("users.id", ondelete="CASCADE"), index=True)
    application_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("applications.id", ondelete="CASCADE"), index=True
    )


class AppVitalsSnapshot(Base):
    """Latest read-only Android vitals snapshot fetched from Play Developer Reporting API."""

    __tablename__ = "app_vitals_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    application_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("applications.id", ondelete="CASCADE"), unique=True, index=True
    )
    crash_rate: Mapped[float | None] = mapped_column(Float, nullable=True)
    crash_rate_7d: Mapped[float | None] = mapped_column(Float, nullable=True)
    anr_rate: Mapped[float | None] = mapped_column(Float, nullable=True)
    anr_rate_7d: Mapped[float | None] = mapped_column(Float, nullable=True)
    distinct_users: Mapped[int | None] = mapped_column(Integer, nullable=True)
    open_error_issues: Mapped[int] = mapped_column(Integer, default=0)
    latest_freshness_date: Mapped[str | None] = mapped_column(String(32), nullable=True)
    error_issues_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )

    application: Mapped[Application] = relationship("Application", back_populates="latest_vitals")


class PlayConsoleConnection(Base):
    """Singleton state recording the last Google Play Console connection verification."""

    __tablename__ = "play_console_connections"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    client_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    project_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    verified: Mapped[bool] = mapped_column(Boolean, default=False)
    last_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    discovered_app_count: Mapped[int] = mapped_column(Integer, default=0)
    status_message: Mapped[str | None] = mapped_column(Text, nullable=True)


class PlayPolicyAudit(Base):
    """Latest Play Console track, listing, and uploaded APK policy verification per app."""

    __tablename__ = "play_policy_audits"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    application_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("applications.id", ondelete="CASCADE"), unique=True, index=True
    )
    audited_version_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    apk_inspected: Mapped[bool] = mapped_column(Boolean, default=False)
    verdict: Mapped[str] = mapped_column(String(30))
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    critical_count: Mapped[int] = mapped_column(Integer, default=0)
    high_count: Mapped[int] = mapped_column(Integer, default=0)
    medium_count: Mapped[int] = mapped_column(Integer, default=0)
    low_count: Mapped[int] = mapped_column(Integer, default=0)
    tracks_json: Mapped[str] = mapped_column(Text)
    listing_json: Mapped[str] = mapped_column(Text)
    summary_json: Mapped[str] = mapped_column(Text)
    findings_json: Mapped[str] = mapped_column(Text)
    publisher_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    audited_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )

    application: Mapped[Application] = relationship("Application", back_populates="latest_policy_audit")


class ReleaseArtifact(Base):
    """Metadata-only history of locally inspected release APKs."""

    __tablename__ = "release_artifacts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    application_id: Mapped[int] = mapped_column(Integer, ForeignKey("applications.id", ondelete="CASCADE"), index=True)
    filename: Mapped[str] = mapped_column(String(255))
    version_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    version_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    verdict: Mapped[str] = mapped_column(String(30))
    report_json: Mapped[str] = mapped_column(Text)
    inspected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)


class StoreListingSnapshot(Base):
    """Store listing versions observed by the scheduled Play Console watch."""

    __tablename__ = "store_listing_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    application_id: Mapped[int] = mapped_column(Integer, ForeignKey("applications.id", ondelete="CASCADE"), index=True)
    listing_json: Mapped[str] = mapped_column(Text)
    changed_fields_json: Mapped[str] = mapped_column(Text, default="[]")
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)


class AppAlert(Base):
    """Risk-color-coded notification recorded whenever any Play Console or build change is detected."""

    __tablename__ = "app_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    application_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("applications.id", ondelete="CASCADE"), nullable=True, index=True
    )
    package_name: Mapped[str] = mapped_column(String(255), index=True)
    app_name: Mapped[str] = mapped_column(String(255))
    risk_level: Mapped[str] = mapped_column(String(20), index=True)  # high | medium | low | safe
    color: Mapped[str] = mapped_column(String(20))  # red | amber | blue | green
    change_type: Mapped[str] = mapped_column(String(60))
    title: Mapped[str] = mapped_column(String(255))
    message: Mapped[str] = mapped_column(Text)
    details_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    risk_score: Mapped[int] = mapped_column(Integer, default=0)
    score_delta: Mapped[int] = mapped_column(Integer, default=0)
    is_read: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True
    )


class NotificationSettings(Base):
    """Singleton notification, auto-watch, and analytics bulk bucket configuration."""

    __tablename__ = "notification_settings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    auto_watch_enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    watch_interval_seconds: Mapped[int] = mapped_column(Integer, default=60)
    notify_on_small_changes: Mapped[bool] = mapped_column(Boolean, default=True)
    mac_desktop_alerts: Mapped[bool] = mapped_column(Boolean, default=True)
    webhook_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_watch_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_watch_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    gcs_bucket_id: Mapped[str | None] = mapped_column(String(160), nullable=True)
    gcs_last_synced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    gcs_sync_status: Mapped[str | None] = mapped_column(Text, nullable=True)


class AppDailyMetric(Base):
    """Daily downloads, new users, active users, uninstalls, and crash vitals per app and source."""

    __tablename__ = "app_daily_metrics"
    __table_args__ = (
        UniqueConstraint("package_name", "metric_date", "source", name="uq_app_daily_pkg_date_src"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    application_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("applications.id", ondelete="CASCADE"), nullable=True, index=True
    )
    package_name: Mapped[str] = mapped_column(String(255), index=True)
    metric_date: Mapped[date] = mapped_column(Date, index=True)
    source: Mapped[str] = mapped_column(String(30), default="reporting_api")  # gcs_bulk | csv_upload | reporting_api
    new_users: Mapped[int | None] = mapped_column(Integer, nullable=True)
    daily_downloads: Mapped[int | None] = mapped_column(Integer, nullable=True)
    active_users: Mapped[int | None] = mapped_column(Integer, nullable=True)
    uninstalls: Mapped[int | None] = mapped_column(Integer, nullable=True)
    upgrades: Mapped[int | None] = mapped_column(Integer, nullable=True)
    store_visitors: Mapped[int | None] = mapped_column(Integer, nullable=True)
    crash_rate: Mapped[float | None] = mapped_column(Float, nullable=True)
    anr_rate: Mapped[float | None] = mapped_column(Float, nullable=True)
    country_metrics_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc)
    )
