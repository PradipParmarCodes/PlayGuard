import asyncio
from html import escape
from contextlib import asynccontextmanager, suppress
from datetime import date, datetime, timedelta, timezone
import json
import re
import sys
import threading
import zipfile
import httpx
from pathlib import Path
from tempfile import NamedTemporaryFile
from uuid import uuid4
from zoneinfo import ZoneInfo

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session, joinedload

from app.alerts import (
    detect_audit_changes,
    detect_vitals_changes,
    dispatch_direct_notifications,
    snapshot_from_orm_audit,
    snapshot_from_orm_vitals,
)
from app.apk_auditor import SENSITIVE_USER_PERMISSIONS, compute_verdict_and_score, inspect_apk_file
from app.ai_review import AIReviewError, review_app_evidence
from app.config import settings
from app.database import SessionLocal, ensure_schema, get_db
from app.auth import (
    auth_middleware,
    can_access_app,
    create_access_token,
    ensure_bootstrap_admin,
    get_current_user,
    hash_password,
    require_app_access,
    require_master,
    require_risk_manager,
    verify_password,
)
from app.models import (
    AppAlert,
    AppDailyMetric,
    Application,
    AppVitalsSnapshot,
    ClientBillingProfile,
    ClientPayment,
    NotificationSettings,
    PlayConsoleConnection,
    PlayPolicyAudit,
    ReleaseArtifact,
    StoreListingSnapshot,
    User,
    UserApplication,
)
from app.play_console import (
    PlayConsoleApiError,
    PlayConsoleConfigError,
    fetch_app_vitals,
    fetch_full_store_listing,
    probe_play_console_app_state,
    read_configured_metadata,
    reply_to_review,
    upload_aab_release,
    update_store_listing_and_commit,
    verify_and_list_apps,
    verify_play_console_app_and_policy,
)
from app.play_reports import (
    build_dashboard_report,
    generate_report_csv,
    normalize_bucket_id,
    parse_play_console_csv_bytes,
    sync_gcs_bucket_reports,
    sync_reporting_timeseries_to_db,
    upsert_daily_metrics,
)
from app.schemas import (
    AppAlertRead,
    ApplicationCreate,
    ApplicationRead,
    AuthUserRead,
    BillingPaymentRead,
    BillingPaymentUpdate,
    BillingProfileUpdate,
    BillingRecordRead,
    BillingSummaryRead,
    CsvUploadResponse,
    DashboardReportsRead,
    GcsBucketConfigRead,
    GcsBucketConfigUpdate,
    NotificationSettingsRead,
    NotificationSettingsUpdate,
    LoginRequest,
    LoginResponse,
    PlayConsoleAppInfo,
    PlayConsoleStatusRead,
    PlayConsoleVerifyResponse,
    PlayReleaseRead,
    ReportsSyncResponse,
    ReviewReplyRequest,
    ReviewReplyResponse,
    StoreListingEditorRead,
    StoreListingUpdateRequest,
    UserCreateRequest,
    UserUpdateRequest,
    WatchRunResponse,
)

_WATCH_LOCK = threading.Lock()


def _get_or_create_play_state(db: Session) -> PlayConsoleConnection:
    state = db.get(PlayConsoleConnection, 1)
    if state is None:
        state = PlayConsoleConnection(id=1, verified=False, discovered_app_count=0)
        db.add(state)
        db.flush()
    return state


def _get_or_create_notification_settings(db: Session) -> NotificationSettings:
    cfg = db.get(NotificationSettings, 1)
    if cfg is None:
        cfg = NotificationSettings(id=1)
        db.add(cfg)
        db.flush()
    return cfg


def _create_alert_row(
    db: Session,
    alert_data: dict,
    app_id: int | None,
    now: datetime,
) -> AppAlert:
    row = AppAlert(
        application_id=app_id,
        package_name=alert_data["package_name"],
        app_name=alert_data["app_name"],
        risk_level=alert_data["risk_level"],
        color=alert_data["color"],
        change_type=alert_data["change_type"],
        title=alert_data["title"],
        message=alert_data["message"],
        details_json=json.dumps(alert_data.get("details") or []),
        risk_score=int(alert_data.get("risk_score") or 0),
        score_delta=int(alert_data.get("score_delta") or 0),
        is_read=False,
        created_at=now,
    )
    db.add(row)
    db.flush()
    return row


def _format_api_error_detail(exc: PlayConsoleApiError) -> str:
    if exc.remediation_hint:
        return f"{exc.message} {exc.remediation_hint}"
    return exc.message


def _upsert_discovered_apps(
    db: Session, raw_apps: list[dict[str, str | None]], now: datetime
) -> list[AppAlert]:
    """Keep local application inventory aligned with Play Console apps and alert on new developer apps."""
    existing_count = db.scalar(select(func.count(Application.id))) or 0
    new_alerts: list[AppAlert] = []
    for item in raw_apps:
        pkg = item["package_name"]
        if not pkg:
            continue
        existing = db.scalar(select(Application).where(Application.package_name == pkg))
        if existing is None:
            app_row = Application(
                package_name=pkg,
                display_name=item.get("display_name"),
                source="google_play",
                status="play_verified",
                play_resource_name=item.get("name"),
                play_verified_at=now,
            )
            db.add(app_row)
            db.flush()
            if existing_count > 0:
                app_label = app_row.display_name or pkg
                new_alerts.append(
                    _create_alert_row(
                        db,
                        {
                            "package_name": pkg,
                            "app_name": app_label,
                            "risk_level": "medium",
                            "color": "amber",
                            "change_type": "new_app",
                            "title": f"New Play Console app detected: {app_label}",
                            "message": f"Developer added {pkg} on Google Play Console. Policy & APK check queued.",
                            "details": [f"Package: {pkg}"],
                            "risk_score": 0,
                            "score_delta": 0,
                        },
                        app_row.id,
                        now,
                    )
                )
        else:
            if item.get("display_name"):
                existing.display_name = item["display_name"]
            existing.source = "google_play"
            existing.play_resource_name = item.get("name")
            existing.play_verified_at = now
            if existing.status == "not_scanned":
                existing.status = "play_verified"
    return new_alerts


def _verify_and_persist_state(db: Session) -> PlayConsoleVerifyResponse:
    """Verify live Play Console access using the fixed JSON key and auto-load discovered apps."""
    path, _, metadata = read_configured_metadata()
    state = _get_or_create_play_state(db)
    cfg = _get_or_create_notification_settings(db)
    now = datetime.now(timezone.utc)

    if path is None or metadata is None:
        state.client_email = None
        state.project_id = None
        state.verified = False
        state.discovered_app_count = 0
        state.status_message = "No fixed Google Cloud service account JSON file is configured."
        db.commit()
        return PlayConsoleVerifyResponse(
            configured=False,
            verified=False,
            message=state.status_message,
            remediation_hint="Set GOOGLE_PLAY_SERVICE_ACCOUNT_FILE in backend/.env to your service account JSON path.",
        )

    state.client_email = metadata["client_email"]
    state.project_id = metadata["project_id"]

    try:
        result = verify_and_list_apps()
    except PlayConsoleApiError as exc:
        state.verified = False
        state.last_verified_at = now
        state.discovered_app_count = 0
        state.status_message = _format_api_error_detail(exc)
        db.commit()
        return PlayConsoleVerifyResponse(
            configured=True,
            verified=False,
            key_file_name=path.name,
            client_email=metadata["client_email"],
            project_id=metadata["project_id"],
            discovered_app_count=0,
            apps=[],
            message=exc.message,
            remediation_hint=exc.remediation_hint,
        )

    raw_apps = result["apps"]
    new_alerts = _upsert_discovered_apps(db, raw_apps, now)
    state.verified = True
    state.last_verified_at = now
    state.discovered_app_count = len(raw_apps)
    state.status_message = result["message"]
    db.commit()
    if new_alerts:
        dispatch_direct_notifications(new_alerts, cfg)

    return PlayConsoleVerifyResponse(
        configured=True,
        verified=True,
        key_file_name=path.name,
        client_email=result["client_email"],
        project_id=result["project_id"],
        discovered_app_count=len(raw_apps),
        apps=[PlayConsoleAppInfo(**item) for item in raw_apps],
        message=result["message"],
    )


def _persist_policy_audit(
    db: Session,
    app_row: Application,
    report: dict,
    now: datetime,
    cfg: NotificationSettings | None = None,
) -> AppAlert | None:
    cfg = cfg or _get_or_create_notification_settings(db)
    prev_snapshot = snapshot_from_orm_audit(app_row.latest_policy_audit)

    audit = app_row.latest_policy_audit
    if audit is None:
        audit = PlayPolicyAudit(application_id=app_row.id)
        db.add(audit)
        app_row.latest_policy_audit = audit

    listing_fields = ("title", "short_description", "full_description", "default_language", "contact_email", "contact_website", "languages")
    prior_listing_data = json.loads(audit.listing_json) if audit and audit.listing_json else None
    latest_listing_data = report.get("listing_summary") or {}
    prior_listing = {key: prior_listing_data.get(key) for key in listing_fields} if prior_listing_data else None
    latest_listing = {key: latest_listing_data.get(key) for key in listing_fields}
    if prior_listing != latest_listing:
        changed_fields = [key for key in listing_fields if prior_listing and prior_listing.get(key) != latest_listing.get(key)]
        db.add(StoreListingSnapshot(
            application_id=app_row.id,
            listing_json=json.dumps(latest_listing),
            changed_fields_json=json.dumps(changed_fields),
            observed_at=now,
        ))

    audit.audited_version_code = report["audited_version_code"]
    audit.apk_inspected = bool(report["apk_inspected"])
    audit.verdict = report["verdict"]
    audit.risk_score = report["risk_score"]
    audit.critical_count = report["critical_count"]
    audit.high_count = report["high_count"]
    audit.medium_count = report["medium_count"]
    audit.low_count = report["low_count"]
    audit.tracks_json = json.dumps(report["tracks"])
    audit.listing_json = json.dumps(report["listing_summary"])
    audit.summary_json = json.dumps(report["summary"])
    audit.findings_json = json.dumps(report["findings"])
    audit.publisher_note = report["publisher_note"]
    audit.audited_at = now

    app_row.play_verified_at = now
    app_row.status = f"policy_{report['verdict'].lower()}"

    alert_data = detect_audit_changes(
        prev_snapshot,
        report,
        app_name=app_row.display_name or app_row.package_name,
        package_name=app_row.package_name,
        notify_on_small_changes=cfg.notify_on_small_changes,
    )
    if alert_data is not None:
        return _create_alert_row(db, alert_data, app_row.id, now)
    return None


def _run_smart_policy_probe(app_row: Application) -> dict:
    """Refresh Play Console policy/listing/country state, downloading APK only when needed."""
    prev_audit = app_row.latest_policy_audit
    if prev_audit is None or not prev_audit.apk_inspected:
        return verify_play_console_app_and_policy(app_row.package_name)

    prev_findings = json.loads(prev_audit.findings_json) if prev_audit.findings_json else []
    binary_findings = [
        f
        for f in prev_findings
        if not str(f.get("rule_id") or "").startswith(("PERM_", "LISTING_", "POLICY_", "TRACK_"))
    ]
    prev_summary = json.loads(prev_audit.summary_json) if prev_audit.summary_json else {}
    report = probe_play_console_app_state(
        app_row.package_name,
        preserved_binary_findings=binary_findings,
        preserved_summary=prev_summary,
        preserved_note=prev_audit.publisher_note,
    )
    if report.get("audited_version_code") != prev_audit.audited_version_code:
        return verify_play_console_app_and_policy(app_row.package_name)
    return report


def _run_watch_cycle_sync() -> WatchRunResponse:
    """Run one lightweight Play Console change-detection cycle (downloads APK only if build changed)."""
    now = datetime.now(timezone.utc)
    if not _WATCH_LOCK.acquire(blocking=False):
        return WatchRunResponse(
            checked_apps=0,
            changes_detected=0,
            alerts_created=[],
            checked_at=now,
            summary="A watch check is already in progress.",
        )
    db = SessionLocal()
    try:
        cfg = _get_or_create_notification_settings(db)
        created_alerts: list[AppAlert] = []
        verify_res = _verify_and_persist_state(db)
        if not verify_res.verified:
            cfg.last_watch_at = now
            cfg.last_watch_summary = verify_res.message
            db.commit()
            return WatchRunResponse(
                checked_apps=0,
                changes_detected=0,
                alerts_created=[],
                checked_at=now,
                summary=verify_res.message,
            )

        apps_list = _list_applications(db)
        checked = 0
        for app_row in apps_list:
            if app_row.source != "google_play":
                continue
            checked += 1
            try:
                report = _run_smart_policy_probe(app_row)
                alert = _persist_policy_audit(db, app_row, report, now, cfg)
                if alert is not None:
                    created_alerts.append(alert)
            except (PlayConsoleConfigError, PlayConsoleApiError):
                continue

            try:
                vitals = fetch_app_vitals(app_row.package_name)
                v_alert = _persist_vitals(db, app_row, vitals, now, cfg)
                if v_alert is not None:
                    created_alerts.append(v_alert)
            except (PlayConsoleConfigError, PlayConsoleApiError):
                pass

        cfg.last_watch_at = now
        cfg.last_watch_summary = (
            f"Checked {checked} app(s): {len(created_alerts)} change alert(s)."
            if created_alerts
            else f"Checked {checked} app(s): no new changes."
        )
        db.commit()
        if created_alerts:
            dispatch_direct_notifications(created_alerts, cfg)
        return WatchRunResponse(
            checked_apps=checked,
            changes_detected=len(created_alerts),
            alerts_created=[AppAlertRead.from_orm_alert(a) for a in created_alerts],
            checked_at=now,
            summary=cfg.last_watch_summary,
        )
    finally:
        db.close()
        _WATCH_LOCK.release()


async def _auto_watch_loop() -> None:
    """Periodically check Google Play Console for any change and emit direct notifications."""
    await asyncio.sleep(8)
    while True:
        interval = 60
        enabled = True
        db = SessionLocal()
        try:
            cfg = _get_or_create_notification_settings(db)
            enabled = bool(cfg.auto_watch_enabled)
            interval = max(15, int(cfg.watch_interval_seconds or 60))
            db.commit()
        except Exception:
            pass
        finally:
            db.close()

        if enabled:
            with suppress(Exception):
                await asyncio.to_thread(_run_watch_cycle_sync)

        await asyncio.sleep(interval)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize schema, verify fixed Play Console key, and start automatic change watcher."""
    ensure_schema()
    db = SessionLocal()
    try:
        ensure_bootstrap_admin(db)
    finally:
        db.close()

    watcher_task: asyncio.Task | None = None
    if settings.enable_auto_watch and "unittest" not in sys.modules:
        watcher_task = asyncio.create_task(_auto_watch_loop())
    try:
        yield
    finally:
        if watcher_task is not None:
            watcher_task.cancel()
            with suppress(asyncio.CancelledError):
                await watcher_task


app = FastAPI(
    title="PlayGuard API",
    version="0.4.0",
    description="PlayGuard API: fixed-key Play Console verification, Android vitals, and Play Store policy/release auditing.",
    lifespan=lifespan,
)

app.middleware("http")(auth_middleware)

_allowed_origins = [
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:3001",
    "http://127.0.0.1:3001",
    "http://localhost:3002",
    "http://127.0.0.1:3002",
    "http://localhost:3003",
    "http://127.0.0.1:3003",
    "http://localhost:3004",
    "http://127.0.0.1:3004",
    "http://localhost:3005",
    "http://127.0.0.1:3005",
]
if settings.frontend_url:
    _allowed_origins.append(settings.frontend_url.rstrip("/"))

app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _list_applications(db: Session, user: User | None = None) -> list[Application]:
    stmt = (
        select(Application)
        .options(
            joinedload(Application.latest_vitals),
            joinedload(Application.latest_policy_audit),
        )
        .order_by(Application.created_at.desc())
    )
    if user is not None and user.role != "master_admin":
        stmt = stmt.where(
            Application.id.in_(
                select(UserApplication.application_id).where(UserApplication.user_id == user.id)
            )
        )
    return list(db.scalars(stmt).unique().all())


_BILLING_TIMEZONE = ZoneInfo("Asia/Kolkata")


def _usd_to_inr_rate() -> float:
    try:
        response = httpx.get(
            "https://api.frankfurter.dev/v1/latest?base=USD&symbols=INR",
            timeout=5,
        )
        response.raise_for_status()
        rate = float(response.json()["rates"]["INR"])
        if rate <= 0:
            raise ValueError("The exchange rate must be positive.")
        return rate
    except (httpx.HTTPError, KeyError, TypeError, ValueError) as exc:
        raise HTTPException(status_code=503, detail="Could not retrieve the USD to INR rate. Try again shortly.") from exc


def _billing_today() -> date:
    return datetime.now(_BILLING_TIMEZONE).date()


def _calendar_week_start(today: date) -> date:
    return today - timedelta(days=today.weekday())


def _current_week_start(live_date: date | None = None, today: date | None = None) -> date:
    """Use an app's live date as its recurring 7-day billing-cycle anchor."""
    today = today or _billing_today()
    if live_date is None:
        return _calendar_week_start(today)
    if today < live_date:
        return live_date
    elapsed_days = (today - live_date).days
    return live_date + timedelta(days=(elapsed_days // 7) * 7)


def _billing_record(
    application: Application,
    profile: ClientBillingProfile | None,
    week_start: date,
    today: date | None = None,
) -> BillingRecordRead:
    today = today or _billing_today()
    transfer_only = bool(profile and profile.transfer_only)
    payments = list(profile.payments) if profile is not None else []
    current_payment = None
    if not transfer_only:
        current_payment = next((item for item in payments if item.week_start == week_start), None)
    if not transfer_only and current_payment is None and profile is not None and profile.live_date is not None:
        # Carry forward a payment marked under the previous shared calendar-week
        # scheme when its paid date falls within this app's current live-date cycle.
        legacy_week_start = _calendar_week_start(today)
        current_payment = next((
            item for item in payments
            if item.week_start == legacy_week_start
            and item.paid
            and item.paid_on is not None
            and week_start <= item.paid_on <= today
        ), None)
    return BillingRecordRead(
        application_id=application.id,
        package_name=application.package_name,
        app_name=application.display_name,
        configured=profile is not None,
        client_name=profile.client_name if profile else None,
        live_date=profile.live_date if profile else None,
        transfer_only=transfer_only,
        weekly_amount=profile.weekly_amount if profile and not transfer_only else None,
        first_live_paid_amount=profile.first_live_paid_amount if profile else None,
        first_live_paid=bool(profile and profile.first_live_paid),
        first_live_paid_on=profile.first_live_paid_on if profile else None,
        first_live_usd_to_inr=profile.first_live_usd_to_inr if profile else None,
        currency=profile.currency if profile else "USD",
        notes=profile.notes if profile else None,
        current_week_start=None if transfer_only else week_start,
        current_week_paid=bool(current_payment and current_payment.paid),
        current_week_amount=current_payment.amount if current_payment else 0,
        current_week_paid_on=current_payment.paid_on if current_payment else None,
        current_week_usd_to_inr=current_payment.usd_to_inr if current_payment else None,
        current_week_note=current_payment.note if current_payment else None,
        recent_payments=[
            BillingPaymentRead.model_validate(item)
            for item in payments[:8]
        ],
    )


def _get_application_with_details(
    db: Session, app_id: int, user: User | None = None
) -> Application | None:
    stmt = (
        select(Application)
        .options(
            joinedload(Application.latest_vitals),
            joinedload(Application.latest_policy_audit),
        )
        .where(Application.id == app_id)
    )
    if user is not None and user.role != "master_admin":
        stmt = stmt.where(
            Application.id.in_(
                select(UserApplication.application_id).where(UserApplication.user_id == user.id)
            )
        )
    return db.scalar(stmt)


def _auth_user_read(db: Session, user: User) -> AuthUserRead:
    app_ids = list(
        db.scalars(
            select(UserApplication.application_id).where(UserApplication.user_id == user.id)
        ).all()
    )
    return AuthUserRead(
        id=user.id,
        username=user.username,
        display_name=user.display_name,
        role=user.role,
        is_active=user.is_active,
        application_ids=app_ids,
    )


@app.post("/api/v1/auth/login", response_model=LoginResponse)
def login(payload: LoginRequest, db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.username == payload.username.strip().lower()))
    if user is None or not user.is_active or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid username or password.")
    return LoginResponse(access_token=create_access_token(user), user=_auth_user_read(db, user))


@app.get("/api/v1/auth/me", response_model=AuthUserRead)
def current_user_profile(
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if current_user is None:
        raise HTTPException(status_code=401, detail="Authentication required.")
    return _auth_user_read(db, current_user)


@app.get("/api/v1/admin/users", response_model=list[AuthUserRead])
def list_client_users(
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    require_master(current_user)
    rows = list(db.scalars(select(User).order_by(User.created_at.asc())).all())
    return [_auth_user_read(db, row) for row in rows]


@app.post("/api/v1/admin/users", response_model=AuthUserRead, status_code=201)
def create_client_user(
    payload: UserCreateRequest,
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    require_master(current_user)
    username = payload.username.strip().lower()
    if db.scalar(select(User).where(User.username == username)) is not None:
        raise HTTPException(status_code=409, detail="Username already exists.")
    app_ids = sorted(set(payload.application_ids))
    if app_ids:
        found = set(db.scalars(select(Application.id).where(Application.id.in_(app_ids))).all())
        missing = sorted(set(app_ids) - found)
        if missing:
            raise HTTPException(status_code=400, detail=f"Unknown application IDs: {missing}")
    user = User(
        username=username,
        display_name=payload.display_name.strip(),
        password_hash=hash_password(payload.password),
        role=payload.role,
        is_active=True,
    )
    db.add(user)
    db.flush()
    for app_id in app_ids:
        db.add(UserApplication(user_id=user.id, application_id=app_id))
    db.commit()
    db.refresh(user)
    return _auth_user_read(db, user)


@app.put("/api/v1/admin/users/{user_id}", response_model=AuthUserRead)
def update_client_user(
    user_id: int,
    payload: UserUpdateRequest,
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    require_master(current_user)
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found.")
    if payload.display_name is not None:
        user.display_name = payload.display_name.strip()
    if payload.password is not None:
        user.password_hash = hash_password(payload.password)
    if payload.role is not None:
        user.role = payload.role
    if payload.is_active is not None:
        user.is_active = payload.is_active
    if payload.application_ids is not None:
        app_ids = sorted(set(payload.application_ids))
        found = set(db.scalars(select(Application.id).where(Application.id.in_(app_ids))).all()) if app_ids else set()
        missing = sorted(set(app_ids) - found)
        if missing:
            raise HTTPException(status_code=400, detail=f"Unknown application IDs: {missing}")
        db.execute(delete(UserApplication).where(UserApplication.user_id == user.id))
        for app_id in app_ids:
            db.add(UserApplication(user_id=user.id, application_id=app_id))
    db.commit()
    db.refresh(user)
    return _auth_user_read(db, user)


@app.get("/health")
def health():
    """Report service health."""
    return {"status": "ok", "service": "playguard-api"}


@app.get("/api/v1/apps", response_model=list[ApplicationRead])
def list_apps(
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return all Play Console / registered apps with latest vitals and policy audit."""
    return _list_applications(db, current_user)


@app.get("/api/v1/billing", response_model=list[BillingRecordRead])
def list_billing(
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return apps explicitly added to a client's billing record."""
    applications = _list_applications(db, current_user)
    profiles = list(
        db.scalars(
            select(ClientBillingProfile).options(joinedload(ClientBillingProfile.payments))
        ).unique().all()
    )
    profiles_by_app = {profile.application_id: profile for profile in profiles}
    today = _billing_today()
    return [
        _billing_record(
            app,
            profiles_by_app[app.id],
            _current_week_start(profiles_by_app[app.id].live_date, today),
            today,
        )
        for app in applications
        if app.id in profiles_by_app and profiles_by_app[app.id].client_name
    ]


@app.get("/api/v1/billing/summary", response_model=BillingSummaryRead)
def billing_summary(
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return separate weekly and first-live payment totals for billed apps."""
    records = list_billing(current_user, db)
    weekly_records = [item for item in records if not item.transfer_only]
    paid_week = [item for item in weekly_records if item.current_week_paid]
    unpaid_week = [item for item in weekly_records if not item.current_week_paid]
    first_paid = [item for item in records if item.first_live_paid]
    return BillingSummaryRead(
        app_count=len(records),
        paid_this_week_count=len(paid_week),
        unpaid_this_week_count=len(unpaid_week),
        weekly_paid_total=sum(item.current_week_amount for item in paid_week),
        weekly_unpaid_total=sum(item.weekly_amount or 0 for item in unpaid_week),
        first_live_paid_count=len(first_paid),
        first_live_paid_total=sum(item.first_live_paid_amount or 0 for item in first_paid),
        usd_to_inr_rate=_usd_to_inr_rate() if records else 0,
    )


@app.put("/api/v1/billing/apps/{app_id}", response_model=BillingRecordRead)
def update_billing_profile(
    app_id: int,
    payload: BillingProfileUpdate,
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Create or update the client note attached to an application."""
    require_master(current_user)
    application = db.get(Application, app_id, with_for_update=True)
    if application is None:
        raise HTTPException(status_code=404, detail="Application not found.")
    profile = db.scalar(
        select(ClientBillingProfile).where(ClientBillingProfile.application_id == app_id)
    )
    if profile is None:
        profile = ClientBillingProfile(application_id=app_id)
        db.add(profile)
    profile.client_name = payload.client_name.strip() if payload.client_name else None
    profile.live_date = payload.live_date
    if payload.transfer_only is not None:
        profile.transfer_only = payload.transfer_only
    profile.weekly_amount = None if profile.transfer_only else payload.weekly_amount
    profile.first_live_paid_amount = payload.first_live_paid_amount
    profile.currency = payload.currency.strip().upper()
    profile.first_live_paid = payload.first_live_paid
    profile.first_live_paid_on = payload.first_live_paid_on if payload.first_live_paid else None
    if not payload.first_live_paid:
        profile.first_live_usd_to_inr = None
    elif profile.currency == "USD" and profile.first_live_paid_on and profile.first_live_usd_to_inr is None:
        profile.first_live_usd_to_inr = _usd_to_inr_rate()
    elif profile.currency == "INR":
        profile.first_live_usd_to_inr = None
    profile.notes = payload.notes.strip() if payload.notes else None
    db.commit()
    db.refresh(profile)
    return _billing_record(application, profile, _current_week_start(profile.live_date))


@app.put("/api/v1/billing/apps/{app_id}/payment", response_model=BillingRecordRead)
def update_billing_payment(
    app_id: int,
    payload: BillingPaymentUpdate,
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Mark a client's selected week paid or unpaid and keep the payment note."""
    require_master(current_user)
    application = db.get(Application, app_id, with_for_update=True)
    if application is None:
        raise HTTPException(status_code=404, detail="Application not found.")
    profile = db.scalar(
        select(ClientBillingProfile).where(ClientBillingProfile.application_id == app_id)
    )
    if profile is None:
        profile = ClientBillingProfile(
            application_id=app_id,
            client_name=application.display_name,
            currency="USD",
        )
        db.add(profile)
        db.flush()
    if profile.transfer_only:
        raise HTTPException(status_code=409, detail="Transfer-only apps have no weekly rent.")
    payment = db.scalar(
        select(ClientPayment).where(
            ClientPayment.billing_profile_id == profile.id,
            ClientPayment.week_start == payload.week_start,
        )
    )
    if payment is None:
        payment = ClientPayment(
            billing_profile_id=profile.id,
            week_start=payload.week_start,
        )
        db.add(payment)
    payment.amount = payload.amount
    payment.paid = payload.paid
    payment.paid_on = payload.paid_on if payload.paid else None
    payment.usd_to_inr = _usd_to_inr_rate() if payload.paid and profile.currency == "USD" else None
    payment.note = payload.note.strip() if payload.note else None
    db.commit()
    db.refresh(profile)
    return _billing_record(application, profile, _current_week_start(profile.live_date))


@app.post("/api/v1/apps", response_model=ApplicationRead, status_code=201)
def create_app(
    payload: ApplicationCreate,
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Manually register an Android application package name."""
    require_master(current_user)
    existing = db.scalar(select(Application).where(Application.package_name == payload.package_name))
    if existing:
        raise HTTPException(status_code=409, detail="This package name is already registered.")
    item = Application(
        package_name=payload.package_name,
        display_name=payload.display_name,
        notes=payload.notes,
    )
    db.add(item)
    db.commit()
    db.refresh(item)
    return item


@app.post("/api/v1/apps/upload-build", response_model=ApplicationRead, status_code=201)
async def create_app_from_build(
    package_name: str = Form(...),
    display_name: str | None = Form(default=None),
    file: UploadFile = File(...),
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Register an app and run a local static pre-launch scan on an APK.

    This intentionally does not publish to Google Play. The uploaded build is
    inspected in a temporary file and removed after the scan so customer APKs
    are not retained by default.
    """
    require_master(current_user)
    normalized_package = package_name.strip()
    if not normalized_package or not re.fullmatch(r"[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)+", normalized_package):
        raise HTTPException(status_code=422, detail="Enter a valid Android package ID, for example com.example.app.")
    if not file.filename or Path(file.filename).suffix.lower() != ".apk":
        raise HTTPException(status_code=415, detail="Upload a release APK for the pre-launch scan. AAB publishing is not enabled in this local module yet.")
    if db.scalar(select(Application).where(Application.package_name == normalized_package)) is not None:
        raise HTTPException(status_code=409, detail="This package name is already registered.")

    max_upload_bytes = 350 * 1024 * 1024
    total_bytes = 0
    temp_path: Path | None = None
    try:
        with NamedTemporaryFile(prefix=f"playguard-{uuid4().hex}-", suffix=".apk", delete=False) as temp_file:
            temp_path = Path(temp_file.name)
            while chunk := await file.read(1024 * 1024):
                total_bytes += len(chunk)
                if total_bytes > max_upload_bytes:
                    raise HTTPException(status_code=413, detail="APK exceeds the 350 MB inspection limit.")
                temp_file.write(chunk)
        apk_report = inspect_apk_file(temp_path, expected_package=normalized_package)
    except HTTPException:
        raise
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        raise HTTPException(status_code=400, detail=f"Could not inspect this APK: {exc}") from exc
    finally:
        await file.close()
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)

    findings = list(apk_report.get("findings") or [])
    verdict, risk_score, counts = compute_verdict_and_score(findings)
    manifest = apk_report.get("manifest") or {}
    app_label = (display_name or "").strip() or normalized_package
    now = datetime.now(timezone.utc)
    item = Application(
        package_name=normalized_package,
        display_name=app_label,
        source="uploaded_build",
        status=f"policy_{verdict.lower()}",
        notes=f"Pre-launch APK scan completed for {file.filename} ({total_bytes // 1024} KB). The build was not retained.",
    )
    db.add(item)
    db.flush()
    audit = PlayPolicyAudit(
        application_id=item.id,
        audited_version_code=str(manifest.get("version_code")) if manifest.get("version_code") is not None else None,
        apk_inspected=True,
        verdict=verdict,
        risk_score=risk_score,
        critical_count=counts["CRITICAL"],
        high_count=counts["HIGH"],
        medium_count=counts["MEDIUM"],
        low_count=counts["LOW"],
        tracks_json=json.dumps([]),
        listing_json=json.dumps({"title": app_label, "languages": [], "public_store": {"public_live": False}}),
        summary_json=json.dumps({
            "version_name": manifest.get("version_name"),
            "min_sdk": manifest.get("min_sdk"),
            "target_sdk": manifest.get("target_sdk"),
            "permissions": manifest.get("permissions") or [],
            "sensitive_permissions": [],
            "abis": apk_report.get("abis") or [],
            "certificates": apk_report.get("certificates") or [],
            "detected_sdks": apk_report.get("detected_sdks") or [],
            "reviews": [],
            "compliance_clues": {},
        }),
        findings_json=json.dumps(findings),
        publisher_note="Local APK pre-launch scan only. Run Play Console verification separately for listing, countries, tracks, and vitals.",
        audited_at=now,
    )
    db.add(audit)
    db.commit()
    return _get_application_with_details(db, item.id, current_user)


@app.post("/api/v1/apps/{app_id}/release-preview")
async def preview_release_build(
    app_id: int,
    file: UploadFile = File(...),
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Scan a candidate APK, compare its permissions/SDKs with the last scan, and save metadata only."""
    require_risk_manager(current_user)
    require_app_access(db, current_user, app_id)
    app_row = db.get(Application, app_id)
    if app_row is None:
        raise HTTPException(status_code=404, detail="Application not found.")
    if not file.filename or Path(file.filename).suffix.lower() != ".apk":
        raise HTTPException(status_code=415, detail="Upload a release APK to preview its impact. AAB files are not supported for local inspection.")

    max_upload_bytes = 350 * 1024 * 1024
    total_bytes = 0
    temp_path: Path | None = None
    try:
        with NamedTemporaryFile(prefix=f"playguard-preview-{uuid4().hex}-", suffix=".apk", delete=False) as temp_file:
            temp_path = Path(temp_file.name)
            while chunk := await file.read(1024 * 1024):
                total_bytes += len(chunk)
                if total_bytes > max_upload_bytes:
                    raise HTTPException(status_code=413, detail="APK exceeds the 350 MB inspection limit.")
                temp_file.write(chunk)
        apk_report = inspect_apk_file(temp_path, expected_package=app_row.package_name)
    except HTTPException:
        raise
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        raise HTTPException(status_code=400, detail=f"Could not inspect this APK: {exc}") from exc
    finally:
        await file.close()
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)

    manifest = apk_report.get("manifest") or {}
    permissions = sorted(set(manifest.get("permissions") or []))
    sdks = sorted(set(apk_report.get("detected_sdks") or []))
    previous = db.scalar(select(ReleaseArtifact).where(ReleaseArtifact.application_id == app_id).order_by(ReleaseArtifact.inspected_at.desc()).limit(1))
    if previous:
        previous_report = json.loads(previous.report_json)
        previous_permissions = set(previous_report.get("permissions") or [])
        previous_sdks = set(previous_report.get("detected_sdks") or [])
    elif app_row.latest_policy_audit and app_row.latest_policy_audit.apk_inspected:
        previous_summary = json.loads(app_row.latest_policy_audit.summary_json or "{}")
        previous_permissions = set(previous_summary.get("permissions") or [])
        previous_sdks = set(previous_summary.get("detected_sdks") or [])
        previous_report = {"version_name": previous_summary.get("version_name"), "permissions": list(previous_permissions), "detected_sdks": list(previous_sdks)}
    else:
        previous_report = None
        previous_permissions = set()
        previous_sdks = set()

    added_permissions = sorted(set(permissions) - previous_permissions)
    removed_permissions = sorted(previous_permissions - set(permissions))
    added_sdks = sorted(set(sdks) - previous_sdks)
    removed_sdks = sorted(previous_sdks - set(sdks))
    sensitive_added = [permission for permission in added_permissions if permission.rsplit(".", 1)[-1] in SENSITIVE_USER_PERMISSIONS]
    findings = apk_report.get("findings") or []
    verdict, risk_score, counts = compute_verdict_and_score(findings)
    recommendations = []
    if sensitive_added:
        recommendations.append("Review the new sensitive permissions and confirm the Play Console Data safety and permission declarations still match.")
    if added_sdks:
        recommendations.append("Review newly detected SDKs for data collection, ads, billing, and Data safety disclosures.")
    if any(str(f.get("severity", "")).upper() in {"CRITICAL", "HIGH"} for f in findings):
        recommendations.append("Resolve or explicitly accept the critical/high APK findings before starting a rollout.")
    if not recommendations:
        recommendations.append("No new sensitive permissions or SDKs were detected. Compare the release notes and validate the candidate in internal testing.")

    report = {
        "filename": Path(file.filename).name,
        "version_code": str(manifest.get("version_code")) if manifest.get("version_code") is not None else None,
        "version_name": manifest.get("version_name"),
        "previous_version_name": previous_report.get("version_name") if previous_report else None,
        "permissions": permissions,
        "detected_sdks": sdks,
        "added_permissions": added_permissions,
        "removed_permissions": removed_permissions,
        "sensitive_permissions_added": sensitive_added,
        "added_sdks": added_sdks,
        "removed_sdks": removed_sdks,
        "verdict": verdict,
        "risk_score": risk_score,
        "counts": counts,
        "findings": findings,
        "recommendations": recommendations,
        "previous_scan_available": previous_report is not None,
        "binary_retained": False,
    }
    db.add(ReleaseArtifact(
        application_id=app_id,
        filename=report["filename"],
        version_code=report["version_code"],
        version_name=report["version_name"],
        risk_score=risk_score,
        verdict=verdict,
        report_json=json.dumps(report),
        inspected_at=datetime.now(timezone.utc),
    ))
    db.commit()
    return report


@app.get("/api/v1/apps/{app_id}/evidence-pack.html")
def download_evidence_pack(
    app_id: int,
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Download a self-contained, client-ready HTML evidence report for an app."""
    require_app_access(db, current_user, app_id)
    app_row = _get_application_with_details(db, app_id, current_user)
    if app_row is None:
        raise HTTPException(status_code=404, detail="Application not found.")
    audit = app_row.latest_policy_audit
    summary = json.loads(audit.summary_json) if audit and audit.summary_json else {}
    findings = json.loads(audit.findings_json) if audit and audit.findings_json else []
    alerts = list(db.scalars(select(AppAlert).where(AppAlert.application_id == app_id).order_by(AppAlert.created_at.desc()).limit(20)).all())
    artifacts = list(db.scalars(select(ReleaseArtifact).where(ReleaseArtifact.application_id == app_id).order_by(ReleaseArtifact.inspected_at.desc()).limit(10)).all())
    listing_changes = list(db.scalars(select(StoreListingSnapshot).where(StoreListingSnapshot.application_id == app_id).order_by(StoreListingSnapshot.observed_at.desc()).limit(10)).all())

    def li(items: list[str]) -> str:
        return "".join(f"<li>{escape(str(item))}</li>" for item in items) or "<li>None recorded</li>"

    finding_items = [f"{f.get('severity', 'INFO')} · {f.get('title', f.get('rule_id', 'Finding'))}" for f in findings]
    permission_items = summary.get("permissions") or []
    sdk_items = summary.get("detected_sdks") or []
    artifact_items = [f"{a.version_name or 'Unknown version'} ({a.verdict}, risk {a.risk_score}/100) · {a.inspected_at:%Y-%m-%d %H:%M UTC}" for a in artifacts]
    alert_items = [f"{a.title}: {a.message}" for a in alerts]
    drift_items = []
    for row in listing_changes:
        fields = json.loads(row.changed_fields_json or "[]")
        drift_items.append(f"{row.observed_at:%Y-%m-%d %H:%M UTC} · changed: {', '.join(fields) if fields else 'Initial listing snapshot'}")
    risk = audit.risk_score if audit else "Not scanned"
    verdict = audit.verdict if audit else "Not scanned"
    app_name = escape(app_row.display_name or app_row.package_name)
    package = escape(app_row.package_name)
    html = f"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>PlayGuard Evidence Pack · {app_name}</title>
<style>body{{font:15px/1.6 system-ui,-apple-system,Segoe UI,sans-serif;color:#172b45;background:#f3f7fc;margin:0}}main{{max-width:980px;margin:36px auto;padding:0 20px}}header,.card{{background:#fff;border:1px solid #dce6f2;border-radius:16px;padding:24px;margin-bottom:16px}}header{{background:linear-gradient(120deg,#061e2c,#075749);color:#fff}}h1{{margin:0 0 5px}}h2{{font-size:17px;margin:0 0 10px}}.meta{{color:#bfe8dd}}.stats{{display:flex;gap:12px;flex-wrap:wrap}}.stats b{{padding:8px 12px;background:#edf6f4;border-radius:9px}}li{{margin:4px 0}}small{{color:#60728a}}@media print{{body{{background:#fff}}main{{margin:0 auto}}header,.card{{break-inside:avoid}}}}</style>
<main><header><small>PLAYGUARD · CLIENT EVIDENCE PACK</small><h1>{app_name}</h1><div class="meta">{package} · Generated {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC}</div></header>
<section class="card"><h2>Release readiness</h2><div class="stats"><b>Verdict: {escape(str(verdict))}</b><b>Risk score: {escape(str(risk))}/100</b><b>Current crash rate: {escape(str(app_row.latest_vitals.crash_rate if app_row.latest_vitals else 'Unavailable'))}</b><b>Current ANR rate: {escape(str(app_row.latest_vitals.anr_rate if app_row.latest_vitals else 'Unavailable'))}</b></div><p>Latest PlayGuard scan: {escape(audit.audited_at.strftime('%Y-%m-%d %H:%M UTC') if audit else 'No scan recorded')}.</p></section>
<section class="card"><h2>Policy and APK findings ({len(findings)})</h2><ul>{li(finding_items)}</ul></section>
<section class="card"><h2>Detected permissions</h2><ul>{li(permission_items)}</ul></section><section class="card"><h2>Detected SDKs</h2><ul>{li(sdk_items)}</ul></section>
<section class="card"><h2>Release impact previews</h2><ul>{li(artifact_items)}</ul></section><section class="card"><h2>Store listing drift history</h2><ul>{li(drift_items)}</ul></section><section class="card"><h2>Recent rollout alerts</h2><ul>{li(alert_items)}</ul></section>
<small>APK files are not retained. Vitals and listing history reflect the most recent successful Play Console watch checks.</small></main></html>"""
    filename = re.sub(r"[^A-Za-z0-9._-]+", "-", app_row.package_name)
    return Response(content=html, media_type="text/html; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="{filename}-playguard-evidence.html"'})


@app.delete("/api/v1/apps/{app_id}", status_code=204)
def delete_app(
    app_id: int,
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Remove an application from the local inventory."""
    require_master(current_user)
    item = db.get(Application, app_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Application not found.")
    db.delete(item)
    db.commit()


@app.get("/api/v1/play-console/status", response_model=PlayConsoleStatusRead)
def play_console_status(
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return non-secret fixed Play Console configuration and verification state."""
    try:
        path, key_source, metadata = read_configured_metadata()
    except PlayConsoleConfigError as exc:
        return PlayConsoleStatusRead(
            configured=False,
            key_source="invalid",
            verified=False,
            status_message=str(exc),
        )

    if current_user is not None and current_user.role != "master_admin":
        state = db.get(PlayConsoleConnection, 1)
        return PlayConsoleStatusRead(
            configured=path is not None,
            key_source="managed",
            verified=bool(state.verified) if state else False,
            discovered_app_count=state.discovered_app_count if state else 0,
            status_message="Play Console is managed by your account administrator.",
        )

    if path is None or metadata is None:
        return PlayConsoleStatusRead(
            configured=False,
            key_source="none",
            verified=False,
            status_message="No fixed Google Cloud service account JSON file configured.",
        )

    state = db.get(PlayConsoleConnection, 1)
    email_matches = state is not None and state.client_email == metadata["client_email"]
    # Keep the status endpoint fast and read-only. Full Google Play discovery is
    # intentionally triggered by the explicit Verify / Check Assigned Apps action
    # so a serverless page load is not held open by multiple Google API requests.
    if not email_matches and state is None:
        state = _get_or_create_play_state(db)
        state.client_email = metadata["client_email"]
        state.project_id = metadata["project_id"]
        state.verified = False
        state.status_message = "Google Play access is configured and ready to verify."
        db.commit()

    return PlayConsoleStatusRead(
        configured=True,
        key_source=key_source,
        key_file_name=path.name,
        client_email=metadata["client_email"],
        project_id=metadata["project_id"],
        verified=bool(state.verified) if state else False,
        last_verified_at=state.last_verified_at if state else None,
        discovered_app_count=state.discovered_app_count if state else 0,
        status_message=state.status_message if state else None,
    )


@app.post("/api/v1/play-console/verify", response_model=PlayConsoleVerifyResponse)
def verify_play_console(
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Check Play Console for any newly added apps and re-verify fixed JSON key access."""
    require_master(current_user)
    try:
        return _verify_and_persist_state(db)
    except PlayConsoleConfigError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _persist_vitals(
    db: Session,
    app_row: Application,
    vitals: dict,
    now: datetime,
    cfg: NotificationSettings | None = None,
) -> AppAlert | None:
    cfg = cfg or _get_or_create_notification_settings(db)
    prev_snapshot = snapshot_from_orm_vitals(app_row.latest_vitals)

    snapshot = app_row.latest_vitals
    if snapshot is None:
        snapshot = AppVitalsSnapshot(application_id=app_row.id)
        db.add(snapshot)

    snapshot.crash_rate = vitals["crash_rate"]
    snapshot.crash_rate_7d = vitals["crash_rate_7d"]
    snapshot.anr_rate = vitals["anr_rate"]
    snapshot.anr_rate_7d = vitals["anr_rate_7d"]
    snapshot.distinct_users = vitals["distinct_users"]
    snapshot.open_error_issues = vitals["open_error_issues"]
    snapshot.latest_freshness_date = vitals["latest_freshness_date"]
    snapshot.error_issues_json = json.dumps(vitals["error_issues"])
    snapshot.note = vitals["note"]
    snapshot.fetched_at = now

    app_row.play_verified_at = now
    if app_row.latest_policy_audit is None:
        has_metrics = any(
            val is not None
            for val in (vitals["crash_rate"], vitals["crash_rate_7d"], vitals["anr_rate"], vitals["anr_rate_7d"])
        )
        app_row.status = "vitals_synced" if (has_metrics or vitals["open_error_issues"] > 0) else "no_vitals_yet"

    curr_risk = app_row.latest_policy_audit.risk_score if app_row.latest_policy_audit else 0
    alert_data = detect_vitals_changes(
        prev_snapshot,
        vitals,
        app_name=app_row.display_name or app_row.package_name,
        package_name=app_row.package_name,
        current_risk_score=curr_risk,
        notify_on_small_changes=cfg.notify_on_small_changes,
    )
    if alert_data is not None:
        crash_rate = vitals.get("crash_rate")
        anr_rate = vitals.get("anr_rate")
        if (crash_rate is not None and crash_rate >= 0.01) or (anr_rate is not None and anr_rate >= 0.02):
            guidance = "Rollout Guard: pause the staged rollout and investigate this regression before increasing rollout percentage."
            alert_data["message"] = f"{alert_data['message']} | {guidance}"
            alert_data["details"] = [*alert_data.get("details", []), guidance]
        return _create_alert_row(db, alert_data, app_row.id, now)
    return None


@app.post("/api/v1/apps/{app_id}/vitals", response_model=ApplicationRead)
def refresh_app_vitals(
    app_id: int,
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Fetch read-only Crash/ANR vitals and top error issues for a registered app."""
    require_app_access(db, current_user, app_id)
    app_row = _get_application_with_details(db, app_id, current_user)
    if app_row is None:
        raise HTTPException(status_code=404, detail="Application not found.")

    try:
        vitals = fetch_app_vitals(app_row.package_name)
    except PlayConsoleConfigError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except PlayConsoleApiError as exc:
        raise HTTPException(
            status_code=exc.status_code if 400 <= exc.status_code < 500 else 502,
            detail=_format_api_error_detail(exc),
        ) from exc

    cfg = _get_or_create_notification_settings(db)
    alert = _persist_vitals(db, app_row, vitals, datetime.now(timezone.utc), cfg)
    db.commit()
    if alert is not None:
        dispatch_direct_notifications([alert], cfg)
    return _get_application_with_details(db, app_id)


@app.post("/api/v1/apps/{app_id}/ai-review")
def ai_review_app(
    app_id: int,
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    require_risk_manager(current_user)
    require_app_access(db, current_user, app_id)
    app_row = _get_application_with_details(db, app_id, current_user)
    if app_row is None or app_row.latest_policy_audit is None:
        raise HTTPException(status_code=404, detail="Run a PlayGuard scan before AI review.")
    audit = app_row.latest_policy_audit
    try:
        return review_app_evidence(
            app_row.package_name,
            json.loads(audit.listing_json or "{}"),
            json.loads(audit.summary_json or "{}"),
        )
    except AIReviewError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.post("/api/v1/apps/{app_id}/verify-policy", response_model=ApplicationRead)
def verify_app_policy(
    app_id: int,
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Verify Play Console release tracks, store listing, and uploaded bundle APK against Play policies."""
    require_risk_manager(current_user)
    require_app_access(db, current_user, app_id)
    app_row = _get_application_with_details(db, app_id, current_user)
    if app_row is None:
        raise HTTPException(status_code=404, detail="Application not found.")

    try:
        report = verify_play_console_app_and_policy(app_row.package_name)
    except PlayConsoleConfigError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except PlayConsoleApiError as exc:
        raise HTTPException(
            status_code=exc.status_code if 400 <= exc.status_code < 500 else 502,
            detail=_format_api_error_detail(exc),
        ) from exc

    cfg = _get_or_create_notification_settings(db)
    alert = _persist_policy_audit(db, app_row, report, datetime.now(timezone.utc), cfg)
    db.commit()
    if alert is not None:
        dispatch_direct_notifications([alert], cfg)
    return _get_application_with_details(db, app_id)


@app.post("/api/v1/apps/{app_id}/full-check", response_model=ApplicationRead)
def full_check_app(
    app_id: int,
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Run both Play Console policy/release/APK verification and Android vitals in one click."""
    require_risk_manager(current_user)
    require_app_access(db, current_user, app_id)
    app_row = _get_application_with_details(db, app_id, current_user)
    if app_row is None:
        raise HTTPException(status_code=404, detail="Application not found.")

    now = datetime.now(timezone.utc)
    cfg = _get_or_create_notification_settings(db)
    alerts_to_send: list[AppAlert] = []
    try:
        report = verify_play_console_app_and_policy(app_row.package_name)
        p_alert = _persist_policy_audit(db, app_row, report, now, cfg)
        if p_alert is not None:
            alerts_to_send.append(p_alert)
    except PlayConsoleConfigError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except PlayConsoleApiError as exc:
        raise HTTPException(
            status_code=exc.status_code if 400 <= exc.status_code < 500 else 502,
            detail=_format_api_error_detail(exc),
        ) from exc

    try:
        vitals = fetch_app_vitals(app_row.package_name)
        v_alert = _persist_vitals(db, app_row, vitals, now, cfg)
        if v_alert is not None:
            alerts_to_send.append(v_alert)
    except PlayConsoleApiError:
        pass

    db.commit()
    if alerts_to_send:
        dispatch_direct_notifications(alerts_to_send, cfg)
    return _get_application_with_details(db, app_id)


@app.get("/api/v1/alerts", response_model=list[AppAlertRead])
def list_alerts(
    after_id: int | None = Query(default=None),
    risk_level: str | None = Query(default=None),
    unread_only: bool = Query(default=False),
    limit: int = Query(default=60, ge=1, le=200),
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return risk-color-coded change notifications ordered newest first (or ascending when polling after_id)."""
    stmt = select(AppAlert)
    if current_user is not None and current_user.role != "master_admin":
        stmt = stmt.where(
            AppAlert.application_id.in_(
                select(UserApplication.application_id).where(UserApplication.user_id == current_user.id)
            )
        )
    if after_id is not None:
        stmt = stmt.where(AppAlert.id > after_id).order_by(AppAlert.id.asc())
    else:
        stmt = stmt.order_by(AppAlert.id.desc())
    if risk_level:
        stmt = stmt.where(AppAlert.risk_level == risk_level)
    if unread_only:
        stmt = stmt.where(AppAlert.is_read.is_(False))
    rows = list(db.scalars(stmt.limit(limit)).all())
    return [AppAlertRead.from_orm_alert(r) for r in rows]


@app.post("/api/v1/alerts/{alert_id}/read", response_model=AppAlertRead)
def mark_alert_read(
    alert_id: int,
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Mark a single notification as read."""
    row = db.get(AppAlert, alert_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Notification not found.")
    if row.application_id is not None:
        require_app_access(db, current_user, row.application_id)
    row.is_read = True
    db.commit()
    return AppAlertRead.from_orm_alert(row)


@app.post("/api/v1/alerts/read-all")
def mark_all_alerts_read(
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Mark all unread notifications as read."""
    stmt = select(AppAlert).where(AppAlert.is_read.is_(False))
    if current_user is not None and current_user.role != "master_admin":
        stmt = stmt.where(
            AppAlert.application_id.in_(
                select(UserApplication.application_id).where(UserApplication.user_id == current_user.id)
            )
        )
    rows = list(db.scalars(stmt).all())
    for row in rows:
        row.is_read = True
    db.commit()
    return {"marked_read": len(rows)}


@app.delete("/api/v1/alerts", status_code=204)
def clear_alerts(
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Delete all stored alert notifications."""
    require_master(current_user)
    db.execute(delete(AppAlert))
    db.commit()


@app.post("/api/v1/alerts/test", response_model=list[AppAlertRead])
def send_test_alerts(
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Emit sample risk-color-coded alerts (Red, Amber, Blue, Green) for instant testing."""
    require_master(current_user)
    now = datetime.now(timezone.utc)
    cfg = _get_or_create_notification_settings(db)
    samples = [
        {
            "package_name": "com.example.demo",
            "app_name": "Test High Risk Alert",
            "risk_level": "high",
            "color": "red",
            "change_type": "test_alert",
            "title": "Sample High Risk: Restricted permission or payment blocker",
            "message": "Red alert preview — triggers on critical/high risk spikes (score 50+ or +20 jump).",
            "details": ["Risk Score changed: 30 → 65 (+35)"],
            "risk_score": 65,
            "score_delta": 35,
        },
        {
            "package_name": "com.example.demo",
            "app_name": "Test Medium Risk Alert",
            "risk_level": "medium",
            "color": "amber",
            "change_type": "test_alert",
            "title": "Sample Medium Risk: New build / country adjustment needed",
            "message": "Amber alert preview — triggers on medium risks (score 15–49) or new app/build uploads.",
            "details": ["New build versionCode: 4 → 5"],
            "risk_score": 25,
            "score_delta": 5,
        },
        {
            "package_name": "com.example.demo",
            "app_name": "Test Small Change Alert",
            "risk_level": "low",
            "color": "blue",
            "change_type": "test_alert",
            "title": "Sample Small Change: Short description or review updated",
            "message": "Blue alert preview — triggers when any small Play Store text/review change is detected.",
            "details": ["Short description updated"],
            "risk_score": 3,
            "score_delta": 0,
        },
        {
            "package_name": "com.example.demo",
            "app_name": "Test Safe Alert",
            "risk_level": "safe",
            "color": "green",
            "change_type": "test_alert",
            "title": "Sample Safe: Risk score dropped after removing restricted countries",
            "message": "Green alert preview — triggers when issues are resolved and risk drops.",
            "details": ["Risk Score changed: 40 → 0 (-40)"],
            "risk_score": 0,
            "score_delta": -40,
        },
    ]
    rows = [_create_alert_row(db, item, None, now) for item in samples]
    db.commit()
    dispatch_direct_notifications([rows[0]], cfg)
    return [AppAlertRead.from_orm_alert(r) for r in rows]


@app.get("/api/v1/notification-settings", response_model=NotificationSettingsRead)
def get_notification_settings(
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return auto-watch and direct notification settings."""
    cfg = _get_or_create_notification_settings(db)
    db.commit()
    return cfg


@app.put("/api/v1/notification-settings", response_model=NotificationSettingsRead)
def update_notification_settings(
    payload: NotificationSettingsUpdate,
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Update auto-watch interval, small-change sensitivity, macOS desktop alerts, or webhook URL."""
    require_master(current_user)
    cfg = _get_or_create_notification_settings(db)
    if payload.auto_watch_enabled is not None:
        cfg.auto_watch_enabled = payload.auto_watch_enabled
    if payload.watch_interval_seconds is not None:
        cfg.watch_interval_seconds = payload.watch_interval_seconds
    if payload.notify_on_small_changes is not None:
        cfg.notify_on_small_changes = payload.notify_on_small_changes
    if payload.mac_desktop_alerts is not None:
        cfg.mac_desktop_alerts = payload.mac_desktop_alerts
    if payload.webhook_url is not None:
        cfg.webhook_url = payload.webhook_url.strip() or None
    db.commit()
    db.refresh(cfg)
    return cfg


@app.post("/api/v1/watch/run-now", response_model=WatchRunResponse)
def run_watch_now(current_user: User | None = Depends(get_current_user)):
    """Immediately check Google Play Console for any change (builds, listing, countries, vitals)."""
    require_master(current_user)
    return _run_watch_cycle_sync()


@app.get("/api/v1/apps/{app_id}/store-listing", response_model=StoreListingEditorRead)
def get_app_store_listing(
    app_id: int,
    language: str | None = Query(default=None),
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Fetch full untruncated Play Console store listing and contact info for direct editing."""
    require_app_access(db, current_user, app_id)
    app_row = _get_application_with_details(db, app_id, current_user)
    if app_row is None:
        raise HTTPException(status_code=404, detail="Application not found.")
    try:
        return fetch_full_store_listing(app_row.package_name, language=language)
    except PlayConsoleConfigError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except PlayConsoleApiError as exc:
        raise HTTPException(
            status_code=exc.status_code if 400 <= exc.status_code < 500 else 502,
            detail=_format_api_error_detail(exc),
        ) from exc


@app.put("/api/v1/apps/{app_id}/store-listing", response_model=ApplicationRead)
def update_app_store_listing(
    app_id: int,
    payload: StoreListingUpdateRequest,
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Update localized Play Console listing / support details directly, then re-evaluate risk."""
    require_master(current_user)
    app_row = _get_application_with_details(db, app_id, current_user)
    if app_row is None:
        raise HTTPException(status_code=404, detail="Application not found.")

    now = datetime.now(timezone.utc)
    cfg = _get_or_create_notification_settings(db)
    try:
        update_store_listing_and_commit(
            app_row.package_name,
            language=payload.language,
            title=payload.title,
            short_description=payload.short_description,
            full_description=payload.full_description,
            contact_email=payload.contact_email,
            contact_website=payload.contact_website,
            changes_not_sent_for_review=payload.changes_not_sent_for_review,
        )
        report = _run_smart_policy_probe(app_row)
    except PlayConsoleConfigError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except PlayConsoleApiError as exc:
        raise HTTPException(
            status_code=exc.status_code if 400 <= exc.status_code < 500 else 502,
            detail=_format_api_error_detail(exc),
        ) from exc

    alert = _persist_policy_audit(db, app_row, report, now, cfg)
    db.commit()
    if alert is not None:
        dispatch_direct_notifications([alert], cfg)
    return _get_application_with_details(db, app_id)


@app.post("/api/v1/apps/{app_id}/publish-release", response_model=PlayReleaseRead)
def publish_app_release(
    app_id: int,
    file: UploadFile = File(...),
    track: str = Form(default="internal"),
    release_name: str = Form(default=""),
    release_notes: str = Form(default=""),
    language: str = Form(default="en-US"),
    submit_for_review: bool = Form(default=False),
    rollout_percent: int = Form(default=10),
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Upload an Android App Bundle to an existing Play app and save or submit a track release."""
    require_master(current_user)
    application = db.get(Application, app_id)
    if application is None:
        raise HTTPException(status_code=404, detail="Application not found.")
    if not file.filename or Path(file.filename).suffix.lower() != ".aab":
        raise HTTPException(status_code=415, detail="Choose an Android App Bundle (.aab) file.")
    if track not in {"internal", "alpha", "beta", "production"}:
        raise HTTPException(status_code=422, detail="Choose internal, closed testing, open testing, or production.")
    if not 1 <= rollout_percent <= 100:
        raise HTTPException(status_code=422, detail="Rollout must be from 1% to 100%.")
    if len(release_name) > 100:
        raise HTTPException(status_code=422, detail="Release name must be 100 characters or fewer.")
    if len(release_notes) > 500:
        raise HTTPException(status_code=422, detail="Release notes must be 500 characters or fewer.")
    if not re.fullmatch(r"[A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8})*", language.strip()):
        raise HTTPException(status_code=422, detail="Enter a valid release-notes language tag, such as en-US.")

    max_upload_bytes = 1024 * 1024 * 1024
    total_bytes = 0
    bundle_path: Path | None = None
    try:
        with NamedTemporaryFile(prefix=f"playguard-release-{uuid4().hex}-", suffix=".aab", delete=False) as temp_file:
            bundle_path = Path(temp_file.name)
            while chunk := file.file.read(1024 * 1024):
                total_bytes += len(chunk)
                if total_bytes > max_upload_bytes:
                    raise HTTPException(status_code=413, detail="AAB exceeds the 1 GB upload limit.")
                temp_file.write(chunk)
        if total_bytes == 0:
            raise HTTPException(status_code=400, detail="The selected AAB file is empty.")
        result = upload_aab_release(
            application.package_name,
            bundle_path,
            track=track,
            release_name=release_name,
            release_notes=release_notes,
            language=language.strip(),
            submit_for_review=submit_for_review,
            rollout_percent=rollout_percent,
        )
    except HTTPException:
        raise
    except PlayConsoleConfigError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except PlayConsoleApiError as exc:
        raise HTTPException(
            status_code=exc.status_code if 400 <= exc.status_code < 500 else 502,
            detail=_format_api_error_detail(exc),
        ) from exc
    finally:
        file.file.close()
        if bundle_path is not None:
            bundle_path.unlink(missing_ok=True)
    return result


@app.get("/api/v1/reports/dashboard", response_model=DashboardReportsRead)
def get_reports_dashboard(
    days: int = Query(default=30, ge=7, le=90),
    package_name: str | None = Query(default=None),
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return Downloads, Active Users, New Users, Uninstalls, Country stats, and Growth insights."""
    apps = _list_applications(db, current_user)
    cfg = _get_or_create_notification_settings(db)
    existing_count = db.scalar(select(func.count(AppDailyMetric.id))) or 0
    if existing_count == 0 and apps:
        try:
            path, _, _ = read_configured_metadata()
            if path is not None:
                added = sync_reporting_timeseries_to_db(db, apps, days=days)
                if added > 0:
                    db.commit()
        except Exception:
            db.rollback()
    db.commit()
    return build_dashboard_report(db, apps, cfg, days=days, package_name=package_name or None)


@app.post("/api/v1/reports/sync", response_model=ReportsSyncResponse)
def sync_reports_now(
    days: int = Query(default=30, ge=7, le=90),
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Refresh 30d Reporting API series, public Store install tiers/icons, and GCS bulk reports if configured."""
    require_master(current_user)
    apps = _list_applications(db, current_user)
    cfg = _get_or_create_notification_settings(db)
    now = datetime.now(timezone.utc)

    reporting_rows = 0
    try:
        reporting_rows = sync_reporting_timeseries_to_db(db, apps, days=days)
    except PlayConsoleConfigError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except PlayConsoleApiError as exc:
        raise HTTPException(
            status_code=exc.status_code if 400 <= exc.status_code < 500 else 502,
            detail=_format_api_error_detail(exc),
        ) from exc

    # Refresh public Store badges / icons / ratings alongside analytics sync.
    for app_row in apps:
        try:
            report = _run_smart_policy_probe(app_row)
            _persist_policy_audit(db, app_row, report, now, cfg)
        except Exception:
            pass

    gcs_files = 0
    gcs_rows = 0
    if cfg.gcs_bucket_id:
        try:
            gcs_res = sync_gcs_bucket_reports(db, apps, cfg.gcs_bucket_id, months_back=3)
            gcs_files = gcs_res["files_synced"]
            gcs_rows = gcs_res["rows_saved"]
            cfg.gcs_last_synced_at = now
            cfg.gcs_sync_status = f"Synced {gcs_files} CSV report file(s) ({gcs_rows} rows) from {cfg.gcs_bucket_id}."
        except PlayConsoleApiError as exc:
            cfg.gcs_sync_status = _format_api_error_detail(exc)

    db.commit()
    msg = f"Synced {reporting_rows} Reporting API rows across {len(apps)} app(s)"
    if cfg.gcs_bucket_id:
        msg += f" + {gcs_files} GCS CSV file(s)."
    else:
        msg += "."
    return ReportsSyncResponse(
        reporting_rows_synced=reporting_rows,
        gcs_files_synced=gcs_files,
        gcs_rows_saved=gcs_rows,
        message=msg,
    )


@app.put("/api/v1/reports/gcs-config", response_model=GcsBucketConfigRead)
def update_gcs_bucket_config(
    payload: GcsBucketConfigUpdate,
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Save or clear Play Console GCS Bulk Reports Bucket ID (pubsite_prod_rev_...) and optionally sync."""
    require_master(current_user)
    cfg = _get_or_create_notification_settings(db)
    raw_id = (payload.bucket_id or "").strip()
    if not raw_id:
        cfg.gcs_bucket_id = None
        cfg.gcs_last_synced_at = None
        cfg.gcs_sync_status = None
        db.commit()
        return GcsBucketConfigRead(bucket_id=None, configured=False)

    try:
        bucket_id = normalize_bucket_id(raw_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    cfg.gcs_bucket_id = bucket_id
    now = datetime.now(timezone.utc)
    if payload.sync_now:
        apps = _list_applications(db)
        try:
            gcs_res = sync_gcs_bucket_reports(db, apps, bucket_id, months_back=3)
            cfg.gcs_last_synced_at = now
            cfg.gcs_sync_status = (
                f"Connected & synced {gcs_res['files_synced']} CSV file(s) ({gcs_res['rows_saved']} rows)."
            )
        except PlayConsoleConfigError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except PlayConsoleApiError as exc:
            cfg.gcs_sync_status = _format_api_error_detail(exc)
            db.commit()
            raise HTTPException(
                status_code=exc.status_code if 400 <= exc.status_code < 500 else 502,
                detail=_format_api_error_detail(exc),
            ) from exc

    db.commit()
    return GcsBucketConfigRead(
        bucket_id=cfg.gcs_bucket_id,
        configured=bool(cfg.gcs_bucket_id),
        last_synced_at=cfg.gcs_last_synced_at,
        last_sync_status=cfg.gcs_sync_status,
    )


@app.post("/api/v1/reports/upload-csv", response_model=CsvUploadResponse)
async def upload_play_console_csv(
    file: UploadFile = File(...),
    package_name: str | None = Form(default=None),
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Import a Play Console Statistics CSV (overview or country breakdown, UTF-16 or UTF-8)."""
    require_master(current_user)
    raw_bytes = await file.read()
    if len(raw_bytes) > 10 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="CSV file exceeds the 10 MB upload limit.")

    try:
        report_kind, parsed_rows, _ = parse_play_console_csv_bytes(raw_bytes, fallback_package=package_name)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    apps = _list_applications(db)
    apps_by_pkg = {a.package_name: a for a in apps}
    imported = upsert_daily_metrics(db, apps_by_pkg, parsed_rows, source="csv_upload")
    db.commit()
    pkgs = sorted({row["package_name"] for row in parsed_rows})
    return CsvUploadResponse(
        report_kind=report_kind,
        rows_imported=imported,
        packages=pkgs,
        message=f"Imported {imported} {report_kind} metric row(s) for {', '.join(pkgs)}.",
    )


@app.get("/api/v1/reports/export.csv")
def export_reports_csv(
    days: int = Query(default=30, ge=7, le=90),
    package_name: str | None = Query(default=None),
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Export Downloads, Active Users, New Users, and Crash/ANR Summary as a downloadable CSV."""
    apps = _list_applications(db, current_user)
    cfg = _get_or_create_notification_settings(db)
    report = build_dashboard_report(db, apps, cfg, days=days, package_name=package_name or None)
    csv_body = generate_report_csv(report)
    filename = f"playguard-report-{package_name or 'all-apps'}-{days}d.csv"
    return Response(
        content=csv_body,
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.post("/api/v1/apps/{app_id}/reviews/{review_id}/reply", response_model=ReviewReplyResponse)
def reply_to_app_review(
    app_id: int,
    review_id: str,
    payload: ReviewReplyRequest,
    current_user: User | None = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Reply directly to a Google Play user review using androidpublisher reviews:reply."""
    require_master(current_user)
    app_row = _get_application_with_details(db, app_id, current_user)
    if app_row is None:
        raise HTTPException(status_code=404, detail="Application not found.")

    try:
        res = reply_to_review(app_row.package_name, review_id, payload.reply_text)
    except PlayConsoleConfigError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except PlayConsoleApiError as exc:
        raise HTTPException(
            status_code=exc.status_code if 400 <= exc.status_code < 500 else 502,
            detail=_format_api_error_detail(exc),
        ) from exc

    # Update cached developer_reply in latest_policy_audit summary if present.
    if app_row.latest_policy_audit and app_row.latest_policy_audit.summary_json:
        try:
            summary_obj = json.loads(app_row.latest_policy_audit.summary_json)
            for rev in summary_obj.get("reviews") or []:
                if isinstance(rev, dict) and rev.get("review_id") == review_id:
                    rev["developer_reply"] = res["reply_text"]
            app_row.latest_policy_audit.summary_json = json.dumps(summary_obj)
            db.commit()
        except ValueError:
            pass

    return ReviewReplyResponse(**res)
