import json
from datetime import date, datetime
from pydantic import BaseModel, ConfigDict, Field, field_validator


class ApplicationCreate(BaseModel):
    """Payload to manually register an Android package name."""

    package_name: str = Field(min_length=3, max_length=255, pattern=r"^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)+$")
    display_name: str | None = Field(default=None, max_length=255)
    notes: str | None = None


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=120)
    password: str = Field(min_length=1, max_length=200)


class AuthUserRead(BaseModel):
    id: int
    username: str
    display_name: str
    role: str
    is_active: bool
    application_ids: list[int] = Field(default_factory=list)


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: AuthUserRead


class BillingProfileUpdate(BaseModel):
    """Client billing note attached to one PlayGuard application."""

    client_name: str | None = Field(default=None, max_length=255)
    live_date: date | None = None
    transfer_only: bool | None = None
    weekly_amount: float | None = Field(default=None, ge=0)
    first_live_paid_amount: float | None = Field(default=None, ge=0)
    first_live_paid: bool = False
    first_live_paid_on: date | None = None
    currency: str = Field(default="USD", pattern=r"^(USD|INR)$")
    notes: str | None = None


class BillingPaymentUpdate(BaseModel):
    """Weekly payment status for one client application."""

    week_start: date
    amount: float = Field(default=0, ge=0)
    paid: bool = False
    paid_on: date | None = None
    note: str | None = None


class BillingPaymentRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    week_start: date
    amount: float
    paid: bool
    paid_on: date | None = None
    usd_to_inr: float | None = None
    note: str | None = None


class BillingRecordRead(BaseModel):
    """Billing profile plus the current-week payment check for an app."""

    application_id: int
    package_name: str
    app_name: str | None = None
    configured: bool = False
    client_name: str | None = None
    live_date: date | None = None
    transfer_only: bool = False
    weekly_amount: float | None = None
    first_live_paid_amount: float | None = None
    first_live_paid: bool = False
    first_live_paid_on: date | None = None
    first_live_usd_to_inr: float | None = None
    currency: str = "USD"
    notes: str | None = None
    current_week_start: date | None
    current_week_paid: bool = False
    current_week_amount: float = 0
    current_week_paid_on: date | None = None
    current_week_usd_to_inr: float | None = None
    current_week_note: str | None = None
    recent_payments: list[BillingPaymentRead] = Field(default_factory=list)


class BillingSummaryRead(BaseModel):
    app_count: int = 0
    paid_this_week_count: int = 0
    unpaid_this_week_count: int = 0
    weekly_paid_total: float = 0
    weekly_unpaid_total: float = 0
    first_live_paid_count: int = 0
    first_live_paid_total: float = 0
    usd_to_inr_rate: float = 0


class UserCreateRequest(BaseModel):
    username: str = Field(min_length=3, max_length=120)
    display_name: str = Field(min_length=1, max_length=255)
    password: str = Field(min_length=12, max_length=200)
    role: str = Field(default="client_viewer", pattern=r"^(client_admin|client_viewer)$")
    application_ids: list[int] = Field(default_factory=list)


class UserUpdateRequest(BaseModel):
    display_name: str | None = Field(default=None, min_length=1, max_length=255)
    password: str | None = Field(default=None, min_length=12, max_length=200)
    role: str | None = Field(default=None, pattern=r"^(client_admin|client_viewer)$")
    is_active: bool | None = None
    application_ids: list[int] | None = None


class ErrorIssueSummary(BaseModel):
    """Grouped crash or ANR error issue returned by Play Developer Reporting API."""

    type: str
    error_issue_id: str | None = None
    location: str | None = None
    cause: str | None = None


class AppVitalsRead(BaseModel):
    """Read-only Android vitals summary attached to an application."""

    model_config = ConfigDict(from_attributes=True)

    crash_rate: float | None = None
    crash_rate_7d: float | None = None
    anr_rate: float | None = None
    anr_rate_7d: float | None = None
    distinct_users: int | None = None
    open_error_issues: int = 0
    latest_freshness_date: str | None = None
    error_issues: list[ErrorIssueSummary] = Field(default_factory=list)
    note: str | None = None
    fetched_at: datetime

    @classmethod
    def from_snapshot(cls, snapshot) -> "AppVitalsRead | None":
        """Convert an AppVitalsSnapshot ORM instance into an API schema."""
        if snapshot is None:
            return None
        issues: list[ErrorIssueSummary] = []
        if snapshot.error_issues_json:
            try:
                raw_items = json.loads(snapshot.error_issues_json)
                issues = [ErrorIssueSummary(**item) for item in raw_items]
            except (ValueError, TypeError):
                issues = []
        return cls(
            crash_rate=snapshot.crash_rate,
            crash_rate_7d=snapshot.crash_rate_7d,
            anr_rate=snapshot.anr_rate,
            anr_rate_7d=snapshot.anr_rate_7d,
            distinct_users=snapshot.distinct_users,
            open_error_issues=snapshot.open_error_issues,
            latest_freshness_date=snapshot.latest_freshness_date,
            error_issues=issues,
            note=snapshot.note,
            fetched_at=snapshot.fetched_at,
        )


class PolicyFinding(BaseModel):
    """Individual Play Store policy, manifest, certificate, or listing finding."""

    rule_id: str
    severity: str
    category: str
    title: str
    description: str
    remediation: str
    file_path: str | None = None
    evidence: str | None = None


class TrackSummary(BaseModel):
    """Summary of a Play Console release track."""

    track: str
    status: str
    name: str | None = None
    version_codes: list[str] = Field(default_factory=list)
    user_fraction: float | None = None
    release_notes: list[str] = Field(default_factory=list)


class CountryAvailabilitySummary(BaseModel):
    """Per-track country targeting fetched from Play Console edits.countryAvailability."""

    track: str | None = None
    country_count: int = 0
    rest_of_world: bool = False
    sync_with_production: bool | None = None
    countries: list[str] = Field(default_factory=list)
    regulated_included: list[str] = Field(default_factory=list)
    regulated_excluded: list[str] = Field(default_factory=list)


class PublicStoreSummary(BaseModel):
    """Public Google Play Store age rating, downloads tier, icon, and rating badges."""

    public_live: bool = False
    content_rating: str | None = None
    category: str | None = None
    age_descriptors: list[str] = Field(default_factory=list)
    contains_ads: bool | None = None
    in_app_purchases: bool | None = None
    downloads_badge: str | None = None
    rating_value: float | None = None
    rating_count: int | None = None
    icon_url: str | None = None
    developer_name: str | None = None
    note: str | None = None


class ComplianceCluesSummary(BaseModel):
    """Automatically extracted simulated-vs-real-money, age rating, and distribution clues."""

    is_gambling_related: bool = False
    is_real_money_signal: bool = False
    gambling_keywords: list[str] = Field(default_factory=list)
    real_money_keywords: list[str] = Field(default_factory=list)
    has_simulated_disclaimer: bool = False
    mentions_18_plus: bool = False
    real_money_payment_sdks: list[str] = Field(default_factory=list)
    has_play_billing: bool = False
    subscriptions_count: int | None = None
    public_live: bool = False
    public_content_rating: str | None = None
    public_age_descriptors: list[str] = Field(default_factory=list)
    country_count: int | None = None
    country_track: str | None = None
    rest_of_world: bool | None = None
    countries_to_remove: list[str] = Field(default_factory=list)
    countries_for_manual_review: list[str] = Field(default_factory=list)
    already_removed_countries: list[str] = Field(default_factory=list)
    classification: str = "not_gambling"
    detection_confidence: str = "none"
    country_recommendation: str = "no_automatic_country_removal"
    api_limitation_note: str | None = None


class ListingSummary(BaseModel):
    """Store listing and support contact summary from Play Console."""

    title: str | None = None
    short_description: str | None = None
    full_description: str | None = None
    default_language: str | None = None
    contact_email: str | None = None
    contact_website: str | None = None
    languages: list[str] = Field(default_factory=list)
    country_availability: CountryAvailabilitySummary | None = None
    public_store: PublicStoreSummary | None = None


class CertificateSummary(BaseModel):
    """Signing certificate summary extracted from Play APK."""

    file: str
    subject: str
    issuer: str
    sha256: str
    expires_at: str


class ReviewSummary(BaseModel):
    """Recent Play Store user review summary."""

    review_id: str | None = None
    author: str
    rating: int | None = None
    text: str = ""
    developer_reply: str | None = None


class ApkSummary(BaseModel):
    """Technical metadata extracted from Play Console generated universal APK."""

    version_name: str | None = None
    min_sdk: int | None = None
    target_sdk: int | None = None
    permissions: list[str] = Field(default_factory=list)
    sensitive_permissions: list[str] = Field(default_factory=list)
    abis: list[str] = Field(default_factory=list)
    certificates: list[CertificateSummary] = Field(default_factory=list)
    detected_sdks: list[str] = Field(default_factory=list)
    reviews: list[ReviewSummary] = Field(default_factory=list)
    compliance_clues: ComplianceCluesSummary | None = None


class PlayPolicyAuditRead(BaseModel):
    """Stored Play Console release, listing, and APK policy audit report."""

    model_config = ConfigDict(from_attributes=True)

    audited_version_code: str | None = None
    apk_inspected: bool = False
    verdict: str
    risk_score: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    tracks: list[TrackSummary] = Field(default_factory=list)
    listing_summary: ListingSummary
    summary: ApkSummary
    findings: list[PolicyFinding] = Field(default_factory=list)
    publisher_note: str | None = None
    audited_at: datetime

    @classmethod
    def from_orm_audit(cls, row) -> "PlayPolicyAuditRead | None":
        """Convert a PlayPolicyAudit ORM instance into an API schema."""
        if row is None:
            return None
        tracks_data = json.loads(row.tracks_json) if row.tracks_json else []
        listing_data = json.loads(row.listing_json) if row.listing_json else {}
        summary_data = json.loads(row.summary_json) if row.summary_json else {}
        findings_data = json.loads(row.findings_json) if row.findings_json else []

        return cls(
            audited_version_code=row.audited_version_code,
            apk_inspected=row.apk_inspected,
            verdict=row.verdict,
            risk_score=row.risk_score,
            critical_count=row.critical_count,
            high_count=row.high_count,
            medium_count=row.medium_count,
            low_count=row.low_count,
            tracks=[TrackSummary(**t) for t in tracks_data],
            listing_summary=ListingSummary(**listing_data),
            summary=ApkSummary(**summary_data),
            findings=[PolicyFinding(**f) for f in findings_data],
            publisher_note=row.publisher_note,
            audited_at=row.audited_at,
        )


class ApplicationRead(BaseModel):
    """Application inventory item returned to the frontend."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    package_name: str
    display_name: str | None
    source: str
    status: str
    notes: str | None
    play_resource_name: str | None = None
    play_verified_at: datetime | None = None
    created_at: datetime
    latest_vitals: AppVitalsRead | None = None
    latest_policy_audit: PlayPolicyAuditRead | None = None

    @field_validator("latest_vitals", mode="before")
    @classmethod
    def convert_vitals_snapshot(cls, value):
        """Normalize ORM AppVitalsSnapshot relationships into AppVitalsRead."""
        if value is None or isinstance(value, AppVitalsRead):
            return value
        if hasattr(value, "fetched_at"):
            return AppVitalsRead.from_snapshot(value)
        return value

    @field_validator("latest_policy_audit", mode="before")
    @classmethod
    def convert_policy_audit(cls, value):
        """Normalize ORM PlayPolicyAudit relationships into PlayPolicyAuditRead."""
        if value is None or isinstance(value, PlayPolicyAuditRead):
            return value
        if hasattr(value, "audited_at"):
            return PlayPolicyAuditRead.from_orm_audit(value)
        return value


class PlayConsoleAppInfo(BaseModel):
    """App record discovered from Play Console apps:search."""

    name: str
    package_name: str
    display_name: str | None = None


class PlayConsoleStatusRead(BaseModel):
    """Non-secret Play Console connection status exposed to the UI."""

    configured: bool
    key_source: str
    key_file_name: str | None = None
    client_email: str | None = None
    project_id: str | None = None
    verified: bool = False
    last_verified_at: datetime | None = None
    discovered_app_count: int = 0
    status_message: str | None = None


class PlayConsoleVerifyResponse(BaseModel):
    """Response returned after verifying Play Console connectivity."""

    configured: bool
    verified: bool
    key_file_name: str | None = None
    client_email: str | None = None
    project_id: str | None = None
    discovered_app_count: int = 0
    apps: list[PlayConsoleAppInfo] = Field(default_factory=list)
    message: str
    remediation_hint: str | None = None


class AppAlertRead(BaseModel):
    """Risk-color-coded change notification item."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    application_id: int | None = None
    package_name: str
    app_name: str
    risk_level: str  # high | medium | low | safe
    color: str  # red | amber | blue | green
    change_type: str
    title: str
    message: str
    details: list[str] = Field(default_factory=list)
    risk_score: int = 0
    score_delta: int = 0
    is_read: bool = False
    created_at: datetime

    @classmethod
    def from_orm_alert(cls, row) -> "AppAlertRead":
        """Convert AppAlert ORM row to API schema."""
        details = json.loads(row.details_json) if row.details_json else []
        return cls(
            id=row.id,
            application_id=row.application_id,
            package_name=row.package_name,
            app_name=row.app_name,
            risk_level=row.risk_level,
            color=row.color,
            change_type=row.change_type,
            title=row.title,
            message=row.message,
            details=details if isinstance(details, list) else [],
            risk_score=row.risk_score,
            score_delta=row.score_delta,
            is_read=row.is_read,
            created_at=row.created_at,
        )


class NotificationSettingsRead(BaseModel):
    """Auto-watch and direct notification configuration."""

    model_config = ConfigDict(from_attributes=True)

    auto_watch_enabled: bool = True
    watch_interval_seconds: int = 60
    notify_on_small_changes: bool = True
    mac_desktop_alerts: bool = True
    webhook_url: str | None = None
    last_watch_at: datetime | None = None
    last_watch_summary: str | None = None


class NotificationSettingsUpdate(BaseModel):
    """Update auto-watch and direct notification configuration."""

    auto_watch_enabled: bool | None = None
    watch_interval_seconds: int | None = Field(default=None, ge=15, le=3600)
    notify_on_small_changes: bool | None = None
    mac_desktop_alerts: bool | None = None
    webhook_url: str | None = None


class WatchRunResponse(BaseModel):
    """Summary returned after running a watch cycle for changes."""

    checked_apps: int
    changes_detected: int
    alerts_created: list[AppAlertRead] = Field(default_factory=list)
    checked_at: datetime
    summary: str


class StoreListingEditorRead(BaseModel):
    """Full untruncated Play Console store listing and support details for editing."""

    package_name: str
    language: str
    available_languages: list[str] = Field(default_factory=list)
    title: str = ""
    short_description: str = ""
    full_description: str = ""
    contact_email: str | None = None
    contact_website: str | None = None


class StoreListingUpdateRequest(BaseModel):
    """Direct store listing update submitted to Google Play Console edits API."""

    language: str = Field(default="en-US", min_length=2, max_length=20)
    title: str = Field(min_length=1, max_length=50)
    short_description: str = Field(max_length=80)
    full_description: str = Field(max_length=4000)
    contact_email: str | None = Field(default=None, max_length=255)
    contact_website: str | None = Field(default=None, max_length=500)
    changes_not_sent_for_review: bool = False


class PlayReleaseRead(BaseModel):
    package_name: str
    track: str
    release_name: str
    version_code: int
    status: str
    rollout_percent: int | None = None
    submitted_for_review: bool


class ReportsTotalsRead(BaseModel):
    total_apps: int
    published_apps: int
    exact_stats_apps: int
    has_exact_stats: bool
    downloads_total: int | None = None
    new_users_total: int | None = None
    uninstalls_total: int | None = None
    upgrades_total: int | None = None
    store_visitors_total: int | None = None
    conversion_rate_pct: float | None = None
    public_downloads_floor: int = 0
    active_users_latest: int = 0
    is_privacy_floored: bool = False
    avg_crash_rate: float | None = None
    avg_anr_rate: float | None = None
    growth_7d_pct: float | None = None


class DailySeriesPointRead(BaseModel):
    date: str
    new_users: int | None = None
    downloads: int | None = None
    active_users: int = 0
    uninstalls: int | None = None
    upgrades: int | None = None
    store_visitors: int | None = None
    crash_rate: float | None = None
    anr_rate: float | None = None
    source: str


class CountryStatRead(BaseModel):
    country: str
    downloads: int
    new_users: int
    active_devices: int
    uninstalls: int


class AppReportSummaryRead(BaseModel):
    application_id: int
    package_name: str
    display_name: str
    icon_url: str | None = None
    public_live: bool = False
    downloads_badge: str | None = None
    rating_value: float | None = None
    rating_count: int | None = None
    daily_active_users: int | None = None
    is_privacy_floored: bool = False
    downloads_period: int | None = None
    new_users_period: int | None = None
    uninstalls_period: int | None = None
    upgrades_period: int | None = None
    crash_rate: float | None = None
    anr_rate: float | None = None
    risk_score: int | None = None
    verdict: str = "UNSCANNED"
    target_countries: int = 0
    reviews_count: int = 0
    has_exact_stats: bool = False


class GcsBucketConfigRead(BaseModel):
    bucket_id: str | None = None
    configured: bool = False
    last_synced_at: datetime | None = None
    last_sync_status: str | None = None


class GcsBucketConfigUpdate(BaseModel):
    bucket_id: str | None = Field(default=None, max_length=255)
    sync_now: bool = True


class DashboardReportsRead(BaseModel):
    days: int
    package_name: str | None = None
    totals: ReportsTotalsRead
    daily_series: list[DailySeriesPointRead] = Field(default_factory=list)
    country_breakdown: list[CountryStatRead] = Field(default_factory=list)
    apps: list[AppReportSummaryRead] = Field(default_factory=list)
    insights: list[str] = Field(default_factory=list)
    gcs_config: GcsBucketConfigRead


class ReportsSyncResponse(BaseModel):
    reporting_rows_synced: int
    gcs_files_synced: int = 0
    gcs_rows_saved: int = 0
    message: str


class CsvUploadResponse(BaseModel):
    report_kind: str
    rows_imported: int
    packages: list[str] = Field(default_factory=list)
    message: str


class ReviewReplyRequest(BaseModel):
    reply_text: str = Field(min_length=2, max_length=350)


class ReviewReplyResponse(BaseModel):
    review_id: str
    reply_text: str
    last_edited: dict | None = None
