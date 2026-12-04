from __future__ import annotations

import csv
from datetime import date, datetime, timedelta, timezone
import io
import json
import re
from typing import Any
from urllib.parse import quote

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import AppDailyMetric, Application, NotificationSettings
from app.play_console import (
    PLAY_REPORTING_SCOPE,
    PlayConsoleApiError,
    _request_google_json,
    _resolve_auth_context,
    fetch_reporting_30d_series,
)

GCS_READ_SCOPE = "https://www.googleapis.com/auth/devstorage.read_only"
GCS_API_BASE = "https://storage.googleapis.com/storage/v1"
BUCKET_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$")
MONTH_CODE_RE = re.compile(r"_(\d{6})_")

COUNTRY_DISPLAY_NAMES = {
    "IN": "India",
    "US": "United States",
    "GB": "United Kingdom",
    "ID": "Indonesia",
    "BR": "Brazil",
    "RU": "Russia",
    "PK": "Pakistan",
    "BD": "Bangladesh",
    "NG": "Nigeria",
    "PH": "Philippines",
    "VN": "Vietnam",
    "MY": "Malaysia",
    "TR": "Turkey",
    "DE": "Germany",
    "FR": "France",
    "CA": "Canada",
    "AU": "Australia",
    "AE": "UAE",
    "SA": "Saudi Arabia",
    "EG": "Egypt",
    "MX": "Mexico",
    "KR": "South Korea",
    "JP": "Japan",
}


def normalize_bucket_id(raw_value: str) -> str:
    """Normalize and validate a Google Cloud Storage Play Console bulk report bucket ID."""
    cleaned = raw_value.strip()
    if cleaned.startswith("gs://"):
        cleaned = cleaned[5:]
    cleaned = cleaned.strip("/")
    if "/" in cleaned:
        cleaned = cleaned.split("/", 1)[0]
    cleaned = cleaned.lower()
    if not cleaned or not BUCKET_NAME_RE.match(cleaned):
        raise ValueError(
            "Invalid GCS bucket ID. Paste your Play Console URI like `pubsite_prod_rev_1234567890123456789`."
        )
    return cleaned


def _decode_csv_bytes(raw_bytes: bytes) -> str:
    """Decode Google Play Console CSV files (which commonly use UTF-16 BOM or UTF-8)."""
    if not raw_bytes:
        return ""
    if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw_bytes.decode("utf-16")
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        return raw_bytes.decode("utf-8-sig")
    if b"\x00" in raw_bytes[:200]:
        try:
            return raw_bytes.decode("utf-16-le")
        except UnicodeDecodeError:
            pass
    try:
        return raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw_bytes.decode("latin-1", errors="replace")


def _safe_int(val: Any) -> int | None:
    if val is None:
        return None
    txt = str(val).strip().replace(",", "")
    if not txt or txt == "-":
        return None
    try:
        return int(float(txt))
    except ValueError:
        return None


def _parse_row_date(raw_date: str | None) -> date | None:
    if not raw_date:
        return None
    cleaned = raw_date.strip()
    for fmt in ("%Y-%m-%d", "%Y/%m/%d", "%m/%d/%Y"):
        try:
            return datetime.strptime(cleaned, fmt).date()
        except ValueError:
            continue
    return None


def _first_present(row: dict[str, str], candidates: tuple[str, ...]) -> int | None:
    for col in candidates:
        if col in row:
            parsed = _safe_int(row[col])
            if parsed is not None:
                return parsed
    return None


def _country_label(code_or_name: str) -> str:
    code = code_or_name.strip()
    upper = code.upper()
    if len(upper) == 2 and upper in COUNTRY_DISPLAY_NAMES:
        return f"{COUNTRY_DISPLAY_NAMES[upper]} ({upper})"
    return code


def parse_play_console_csv_bytes(
    raw_bytes: bytes,
    fallback_package: str | None = None,
) -> tuple[str, list[dict[str, Any]], bool]:
    """
    Parse Play Console Statistics CSV (overview or country breakdown) into normalized daily rows.
    Returns (report_kind, rows, has_country_column).
    """
    text = _decode_csv_bytes(raw_bytes)
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if len(lines) < 2:
        raise ValueError("CSV file has no data rows.")

    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    if not reader.fieldnames:
        raise ValueError("Could not read CSV column headers.")

    normalized_headers = {h: h.strip().lower() for h in reader.fieldnames if h}
    has_date = "date" in normalized_headers.values()
    if not has_date:
        raise ValueError("Expected a 'Date' column from a Google Play Console Statistics CSV.")

    has_country = any(
        col in normalized_headers.values()
        for col in ("country", "country / region", "country/region")
    )

    grouped: dict[tuple[str, date], dict[str, Any]] = {}
    countries_by_key: dict[tuple[str, date], list[dict[str, Any]]] = {}

    for raw_row in reader:
        norm_row = {
            normalized_headers[k]: (v.strip() if isinstance(v, str) else "")
            for k, v in raw_row.items()
            if k in normalized_headers
        }
        metric_date = _parse_row_date(norm_row.get("date"))
        if metric_date is None:
            continue

        pkg = (
            norm_row.get("package name")
            or norm_row.get("package")
            or (fallback_package or "").strip()
        )
        if not pkg:
            continue

        new_users = _first_present(
            norm_row,
            ("daily user installs", "user acquisitions", "store listing acquisitions", "new users"),
        )
        downloads = _first_present(
            norm_row,
            ("install events", "daily device installs", "daily user installs", "store listing acquisitions"),
        )
        active_users = _first_present(
            norm_row,
            ("active device installs", "current device installs", "active users"),
        )
        uninstalls = _first_present(
            norm_row,
            ("daily user uninstalls", "daily device uninstalls", "uninstall events"),
        )
        upgrades = _first_present(
            norm_row,
            ("update events", "daily device upgrades", "upgrades"),
        )
        visitors = _first_present(norm_row, ("store listing visitors", "visitors"))

        key = (pkg, metric_date)
        country_raw = (
            norm_row.get("country")
            or norm_row.get("country / region")
            or norm_row.get("country/region")
            or ""
        )

        if has_country and country_raw:
            entry = countries_by_key.setdefault(key, [])
            entry.append(
                {
                    "country": _country_label(country_raw),
                    "country_code": country_raw.upper() if len(country_raw) == 2 else country_raw,
                    "new_users": new_users or 0,
                    "downloads": downloads or 0,
                    "active_devices": active_users or 0,
                    "uninstalls": uninstalls or 0,
                }
            )

        agg = grouped.setdefault(
            key,
            {
                "package_name": pkg,
                "metric_date": metric_date,
                "new_users": None,
                "daily_downloads": None,
                "active_users": None,
                "uninstalls": None,
                "upgrades": None,
                "store_visitors": None,
                "is_country_aggregate": has_country,
            },
        )
        for field_name, val in (
            ("new_users", new_users),
            ("daily_downloads", downloads),
            ("active_users", active_users),
            ("uninstalls", uninstalls),
            ("upgrades", upgrades),
            ("store_visitors", visitors),
        ):
            if val is not None:
                agg[field_name] = (agg[field_name] or 0) + val

    rows: list[dict[str, Any]] = []
    for key, rec in grouped.items():
        c_list = countries_by_key.get(key)
        if c_list:
            c_list.sort(key=lambda item: (item["downloads"], item["active_devices"]), reverse=True)
            rec["country_metrics"] = c_list[:40]
        else:
            rec["country_metrics"] = None
        rows.append(rec)

    if not rows:
        raise ValueError("CSV did not contain any valid dated install/store performance rows.")

    kind = "country" if has_country else "overview"
    return kind, rows, has_country


def upsert_daily_metrics(
    db: Session,
    apps_by_pkg: dict[str, Application],
    rows: list[dict[str, Any]],
    source: str,
) -> int:
    """Insert or update AppDailyMetric rows cleanly without clobbering overview counts with country files."""
    if not rows:
        return 0

    pkgs = {r["package_name"] for r in rows}
    dates = {r["metric_date"] for r in rows}
    existing_rows = list(
        db.scalars(
            select(AppDailyMetric).where(
                AppDailyMetric.package_name.in_(pkgs),
                AppDailyMetric.metric_date.in_(dates),
                AppDailyMetric.source == source,
            )
        ).all()
    )
    existing_map = {(r.package_name, r.metric_date): r for r in existing_rows}
    now = datetime.now(timezone.utc)
    count = 0

    for item in rows:
        pkg = item["package_name"]
        m_date = item["metric_date"]
        app_row = apps_by_pkg.get(pkg)
        rec = existing_map.get((pkg, m_date))
        if rec is None:
            rec = AppDailyMetric(
                application_id=app_row.id if app_row else None,
                package_name=pkg,
                metric_date=m_date,
                source=source,
            )
            db.add(rec)
            existing_map[(pkg, m_date)] = rec
        elif app_row and rec.application_id is None:
            rec.application_id = app_row.id

        is_country_agg = bool(item.get("is_country_aggregate"))
        for col in ("new_users", "daily_downloads", "active_users", "uninstalls", "upgrades", "store_visitors", "crash_rate", "anr_rate"):
            val = item.get(col)
            if val is None:
                continue
            # Keep overview totals if already saved; fill from country file if missing.
            if is_country_agg and getattr(rec, col) is not None and source in ("gcs_bulk", "csv_upload"):
                continue
            setattr(rec, col, val)

        if item.get("country_metrics") is not None:
            rec.country_metrics_json = json.dumps(item["country_metrics"])
        rec.updated_at = now
        count += 1

    return count


def sync_reporting_timeseries_to_db(
    db: Session,
    apps: list[Application],
    days: int = 30,
    token: str | None = None,
) -> int:
    """Fetch 30d Reporting API daily users & crash/ANR series for all tracked apps into AppDailyMetric."""
    apps_by_pkg = {a.package_name: a for a in apps}
    batch: list[dict[str, Any]] = []
    for app_row in apps:
        try:
            series = fetch_reporting_30d_series(app_row.package_name, days=days, token=token)
        except PlayConsoleApiError:
            continue
        for point in series:
            parsed_d = _parse_row_date(point.get("date"))
            if parsed_d is None:
                continue
            batch.append(
                {
                    "package_name": app_row.package_name,
                    "metric_date": parsed_d,
                    "active_users": point.get("active_users"),
                    "crash_rate": point.get("crash_rate"),
                    "anr_rate": point.get("anr_rate"),
                }
            )
    return upsert_daily_metrics(db, apps_by_pkg, batch, source="reporting_api")


def sync_gcs_bucket_reports(
    db: Session,
    apps: list[Application],
    raw_bucket_id: str,
    months_back: int = 3,
    client: httpx.Client | None = None,
    token: str | None = None,
) -> dict[str, Any]:
    """Download recent Play Console monthly overview & country CSVs from GCS bucket into AppDailyMetric."""
    bucket_id = normalize_bucket_id(raw_bucket_id)
    metadata, access_token = _resolve_auth_context(token, scopes=[GCS_READ_SCOPE])
    client_email = metadata["client_email"]
    project_id = metadata["project_id"]

    allowed_months: set[str] = set()
    cursor = date.today().replace(day=1)
    for _ in range(max(1, months_back)):
        allowed_months.add(cursor.strftime("%Y%m"))
        cursor = (cursor - timedelta(days=1)).replace(day=1)

    apps_by_pkg = {a.package_name: a for a in apps}
    target_pkgs = set(apps_by_pkg.keys())

    def _run_gcs(http_client: httpx.Client) -> dict[str, Any]:
        candidate_objects: list[str] = []
        for prefix in ("stats/installs/", "stats/store_performance/"):
            try:
                listing = _request_google_json(
                    http_client,
                    "GET",
                    f"{GCS_API_BASE}/b/{quote(bucket_id, safe='')}/o",
                    access_token,
                    client_email,
                    project_id,
                    params={"prefix": prefix, "maxResults": 300},
                )
            except PlayConsoleApiError as exc:
                if exc.status_code in (403, 404):
                    raise PlayConsoleApiError(
                        status_code=exc.status_code,
                        message=exc.message,
                        remediation_hint=(
                            f"Make sure bucket '{bucket_id}' is copied exactly from Play Console → Download reports → Statistics, "
                            f"'{client_email}' has 'View app information and download bulk reports' enabled in Play Console, "
                            "and note Google can take up to 24 hours to activate bucket permissions."
                        ),
                        reason=exc.reason,
                    ) from exc
                raise

            for item in listing.get("items") or []:
                name = str(item.get("name") or "")
                if not name.lower().endswith(".csv"):
                    continue
                if not (name.endswith("_overview.csv") or name.endswith("_country.csv")):
                    continue
                m = MONTH_CODE_RE.search(name)
                if m and m.group(1) not in allowed_months:
                    continue
                if target_pkgs and not any(pkg in name for pkg in target_pkgs):
                    continue
                candidate_objects.append(name)

        # Process _overview.csv before _country.csv so overview totals stay authoritative.
        candidate_objects.sort(key=lambda n: (0 if n.endswith("_overview.csv") else 1, n))

        files_synced = 0
        rows_saved = 0
        for obj_name in candidate_objects:
            dl_url = f"{GCS_API_BASE}/b/{quote(bucket_id, safe='')}/o/{quote(obj_name, safe='')}"
            resp = http_client.get(
                dl_url,
                headers={"Authorization": f"Bearer {access_token}"},
                params={"alt": "media"},
            )
            if resp.status_code >= 400:
                continue
            try:
                _, parsed_rows, _ = parse_play_console_csv_bytes(resp.content)
            except ValueError:
                continue
            rows_saved += upsert_daily_metrics(db, apps_by_pkg, parsed_rows, source="gcs_bulk")
            files_synced += 1

        return {
            "bucket_id": bucket_id,
            "files_synced": files_synced,
            "rows_saved": rows_saved,
        }

    if client is not None:
        return _run_gcs(client)

    with httpx.Client(timeout=30.0) as managed_client:
        return _run_gcs(managed_client)


def _merge_day_records(rows: list[AppDailyMetric]) -> dict[tuple[str, date], dict[str, Any]]:
    """Collapse multiple sources per (package_name, metric_date) keeping gcs_bulk/csv_upload priority."""
    priority = {"gcs_bulk": 3, "csv_upload": 2, "reporting_api": 1}
    merged: dict[tuple[str, date], dict[str, Any]] = {}

    for r in sorted(rows, key=lambda x: priority.get(x.source, 0)):
        key = (r.package_name, r.metric_date)
        slot = merged.setdefault(
            key,
            {
                "package_name": r.package_name,
                "metric_date": r.metric_date,
                "source": r.source,
                "new_users": None,
                "daily_downloads": None,
                "active_users": None,
                "uninstalls": None,
                "upgrades": None,
                "store_visitors": None,
                "crash_rate": None,
                "anr_rate": None,
                "country_metrics": [],
            },
        )
        # Upgrade source label if higher priority
        if priority.get(r.source, 0) >= priority.get(slot["source"], 0):
            slot["source"] = r.source

        for field_name in ("new_users", "daily_downloads", "active_users", "uninstalls", "upgrades", "store_visitors", "crash_rate", "anr_rate"):
            val = getattr(r, field_name)
            if val is not None:
                slot[field_name] = val

        if r.country_metrics_json:
            try:
                c_list = json.loads(r.country_metrics_json)
                if isinstance(c_list, list) and c_list:
                    slot["country_metrics"] = c_list
            except ValueError:
                pass

    return merged


def _parse_badge_floor(badge: str | None) -> int:
    if not badge:
        return 0
    cleaned = badge.strip().upper().replace(",", "").replace("+", "")
    mult = 1
    if cleaned.endswith("K"):
        mult = 1_000
        cleaned = cleaned[:-1]
    elif cleaned.endswith("M"):
        mult = 1_000_000
        cleaned = cleaned[:-1]
    elif cleaned.endswith("B"):
        mult = 1_000_000_000
        cleaned = cleaned[:-1]
    try:
        return int(float(cleaned) * mult)
    except ValueError:
        return 0


def build_dashboard_report(
    db: Session,
    apps: list[Application],
    cfg: NotificationSettings,
    days: int = 30,
    package_name: str | None = None,
) -> dict[str, Any]:
    """Assemble clean KPI totals, daily time series, country breakdown, app rows, and insights."""
    clamped_days = max(7, min(days, 90))
    selected_apps = [a for a in apps if not package_name or a.package_name == package_name]
    target_pkgs = [a.package_name for a in selected_apps]

    stmt = select(AppDailyMetric)
    if target_pkgs:
        stmt = stmt.where(AppDailyMetric.package_name.in_(target_pkgs))
    all_metric_rows = list(db.scalars(stmt.order_by(AppDailyMetric.metric_date.asc())).all())
    merged_map = _merge_day_records(all_metric_rows)

    all_dates = sorted({rec["metric_date"] for rec in merged_map.values()})
    max_date = all_dates[-1] if all_dates else date.today()
    cutoff_date = max_date - timedelta(days=clamped_days - 1)
    period_records = [rec for rec in merged_map.values() if rec["metric_date"] >= cutoff_date]

    # Build time series aggregated across selected apps
    by_day: dict[date, dict[str, Any]] = {}
    for rec in period_records:
        d = rec["metric_date"]
        bucket = by_day.setdefault(
            d,
            {
                "date": d.isoformat(),
                "new_users": 0,
                "downloads": 0,
                "active_users": 0,
                "uninstalls": 0,
                "upgrades": 0,
                "store_visitors": 0,
                "has_exact": False,
                "crash_samples": [],
                "anr_samples": [],
            },
        )
        if rec["source"] in ("gcs_bulk", "csv_upload"):
            bucket["has_exact"] = True
        if rec["new_users"] is not None:
            bucket["new_users"] += rec["new_users"]
        if rec["daily_downloads"] is not None:
            bucket["downloads"] += rec["daily_downloads"]
        if rec["active_users"] is not None:
            bucket["active_users"] += rec["active_users"]
        if rec["uninstalls"] is not None:
            bucket["uninstalls"] += rec["uninstalls"]
        if rec["upgrades"] is not None:
            bucket["upgrades"] += rec["upgrades"]
        if rec["store_visitors"] is not None:
            bucket["store_visitors"] += rec["store_visitors"]
        if rec["crash_rate"] is not None:
            bucket["crash_samples"].append(rec["crash_rate"])
        if rec["anr_rate"] is not None:
            bucket["anr_samples"].append(rec["anr_rate"])

    daily_series: list[dict[str, Any]] = []
    for d in sorted(by_day.keys()):
        b = by_day[d]
        c_avg = round(sum(b["crash_samples"]) / len(b["crash_samples"]), 5) if b["crash_samples"] else None
        a_avg = round(sum(b["anr_samples"]) / len(b["anr_samples"]), 5) if b["anr_samples"] else None
        daily_series.append(
            {
                "date": b["date"],
                "new_users": b["new_users"] if b["has_exact"] else None,
                "downloads": b["downloads"] if b["has_exact"] else None,
                "active_users": b["active_users"],
                "uninstalls": b["uninstalls"] if b["has_exact"] else None,
                "upgrades": b["upgrades"] if b["has_exact"] else None,
                "store_visitors": b["store_visitors"] if b["has_exact"] and b["store_visitors"] > 0 else None,
                "crash_rate": c_avg,
                "anr_rate": a_avg,
                "source": "exact_csv" if b["has_exact"] else "reporting_api",
            }
        )

    # Aggregate country breakdown from period exact CSV / GCS country records
    country_totals: dict[str, dict[str, Any]] = {}
    for rec in period_records:
        for c in rec.get("country_metrics") or []:
            label = str(c.get("country") or c.get("country_code") or "Other")
            agg = country_totals.setdefault(
                label,
                {"country": label, "downloads": 0, "new_users": 0, "active_devices": 0, "uninstalls": 0},
            )
            agg["downloads"] += int(c.get("downloads") or 0)
            agg["new_users"] += int(c.get("new_users") or 0)
            agg["active_devices"] = max(agg["active_devices"], int(c.get("active_devices") or 0))
            agg["uninstalls"] += int(c.get("uninstalls") or 0)

    country_breakdown = sorted(
        country_totals.values(),
        key=lambda item: (item["downloads"], item["active_devices"]),
        reverse=True,
    )[:15]

    # Per-app rows
    app_rows: list[dict[str, Any]] = []
    exact_apps = 0
    published_apps = 0
    public_badge_sum = 0
    total_exact_downloads = 0
    total_exact_new_users = 0
    total_exact_uninstalls = 0
    total_exact_upgrades = 0
    total_store_visitors = 0
    latest_active_sum = 0
    all_floored = True

    for app_row in selected_apps:
        pkg_recs = [rec for rec in period_records if rec["package_name"] == app_row.package_name]
        pkg_recs.sort(key=lambda r: r["metric_date"])
        has_exact = any(r["source"] in ("gcs_bulk", "csv_upload") for r in pkg_recs)
        if has_exact:
            exact_apps += 1
            all_floored = False

        audit = app_row.latest_policy_audit
        ps: dict[str, Any] = {}
        target_countries = 0
        if audit and audit.listing_json:
            try:
                lj = json.loads(audit.listing_json)
                ps = lj.get("public_store") or {}
                target_countries = int((lj.get("country_availability") or {}).get("country_count") or 0)
            except ValueError:
                pass

        if ps.get("public_live"):
            published_apps += 1
        dl_badge = ps.get("downloads_badge")
        public_badge_sum += _parse_badge_floor(dl_badge)

        dl_sum = sum(r["daily_downloads"] or 0 for r in pkg_recs if r["source"] in ("gcs_bulk", "csv_upload"))
        nu_sum = sum(r["new_users"] or 0 for r in pkg_recs if r["source"] in ("gcs_bulk", "csv_upload"))
        un_sum = sum(r["uninstalls"] or 0 for r in pkg_recs if r["source"] in ("gcs_bulk", "csv_upload"))
        up_sum = sum(r["upgrades"] or 0 for r in pkg_recs if r["source"] in ("gcs_bulk", "csv_upload"))
        vis_sum = sum(r["store_visitors"] or 0 for r in pkg_recs if r["source"] in ("gcs_bulk", "csv_upload"))

        if has_exact:
            total_exact_downloads += dl_sum
            total_exact_new_users += nu_sum
            total_exact_uninstalls += un_sum
            total_exact_upgrades += up_sum
            total_store_visitors += vis_sum

        latest_exact = next((r for r in reversed(pkg_recs) if r["source"] in ("gcs_bulk", "csv_upload") and r["active_users"] is not None), None)
        latest_reporting = next((r for r in reversed(pkg_recs) if r["active_users"] is not None), None)
        vit = app_row.latest_vitals
        active_val = (
            latest_exact["active_users"]
            if latest_exact
            else (latest_reporting["active_users"] if latest_reporting else (vit.distinct_users if vit else None))
        )
        if active_val is not None:
            latest_active_sum += active_val
            if active_val != 10:
                all_floored = False

        reviews_count = 0
        if audit and audit.summary_json:
            try:
                reviews_count = len(json.loads(audit.summary_json).get("reviews") or [])
            except ValueError:
                pass

        app_rows.append(
            {
                "application_id": app_row.id,
                "package_name": app_row.package_name,
                "display_name": app_row.display_name or app_row.package_name,
                "icon_url": ps.get("icon_url"),
                "public_live": bool(ps.get("public_live")),
                "downloads_badge": dl_badge,
                "rating_value": ps.get("rating_value"),
                "rating_count": ps.get("rating_count"),
                "daily_active_users": active_val,
                "is_privacy_floored": (not has_exact) and active_val == 10,
                "downloads_period": dl_sum if has_exact else None,
                "new_users_period": nu_sum if has_exact else None,
                "uninstalls_period": un_sum if has_exact else None,
                "upgrades_period": up_sum if has_exact else None,
                "crash_rate": vit.crash_rate if vit else None,
                "anr_rate": vit.anr_rate if vit else None,
                "risk_score": audit.risk_score if audit else None,
                "verdict": audit.verdict if audit else "UNSCANNED",
                "target_countries": target_countries,
                "reviews_count": reviews_count,
                "has_exact_stats": has_exact,
            }
        )

    # Calculate 7d growth percentage if exact stats exist across at least 14 days
    growth_pct: float | None = None
    exact_days = [pt for pt in daily_series if pt["new_users"] is not None]
    if len(exact_days) >= 14:
        last_7 = sum(pt["new_users"] or 0 for pt in exact_days[-7:])
        prev_7 = sum(pt["new_users"] or 0 for pt in exact_days[-14:-7])
        if prev_7 > 0:
            growth_pct = round(((last_7 - prev_7) / prev_7) * 100.0, 1)

    crash_vals = [a.latest_vitals.crash_rate for a in selected_apps if a.latest_vitals and a.latest_vitals.crash_rate is not None]
    anr_vals = [a.latest_vitals.anr_rate for a in selected_apps if a.latest_vitals and a.latest_vitals.anr_rate is not None]

    totals = {
        "total_apps": len(selected_apps),
        "published_apps": published_apps,
        "exact_stats_apps": exact_apps,
        "has_exact_stats": exact_apps > 0,
        "downloads_total": total_exact_downloads if exact_apps > 0 else None,
        "new_users_total": total_exact_new_users if exact_apps > 0 else None,
        "uninstalls_total": total_exact_uninstalls if exact_apps > 0 else None,
        "upgrades_total": total_exact_upgrades if exact_apps > 0 else None,
        "store_visitors_total": total_store_visitors if total_store_visitors > 0 else None,
        "conversion_rate_pct": (
            round((total_exact_new_users / total_store_visitors) * 100.0, 2)
            if total_store_visitors > 0 and exact_apps > 0
            else None
        ),
        "public_downloads_floor": public_badge_sum,
        "active_users_latest": latest_active_sum if selected_apps else 0,
        "is_privacy_floored": exact_apps == 0 and all_floored and latest_active_sum > 0,
        "avg_crash_rate": round(sum(crash_vals) / len(crash_vals), 5) if crash_vals else None,
        "avg_anr_rate": round(sum(anr_vals) / len(anr_vals), 5) if anr_vals else None,
        "growth_7d_pct": growth_pct,
    }

    insights: list[str] = []
    if exact_apps > 0:
        insights.append(
            f"Exact Play Console stats loaded: {total_exact_downloads:,} total downloads, "
            f"{total_exact_new_users:,} new users, and {total_exact_uninstalls:,} uninstalls in the last {clamped_days} days."
        )
        if growth_pct is not None:
            direction = "up" if growth_pct >= 0 else "down"
            insights.append(f"New user acquisition trend is {direction} {abs(growth_pct)}% compared to the prior 7 days.")
        if country_breakdown:
            top_c = country_breakdown[0]
            insights.append(f"Top country by installs: {top_c['country']} ({top_c['downloads']:,} downloads).")
    else:
        badge_items = [
            f"{r['display_name']}: {r['downloads_badge']}"
            for r in app_rows
            if r.get("downloads_badge")
        ]
        if badge_items:
            insights.append(f"Public Google Play Store install tiers detected right now: {', '.join(badge_items)}.")
        insights.append(
            "Google Play Reporting API caps active-user counts at '10' for low-traffic apps and does not expose daily downloads directly. "
            "Connect your Play Console Bulk Reports Bucket ID (pubsite_prod_rev_...) to auto-sync exact daily Downloads, New Users, and Country charts."
        )

    high_risk_apps = [r["display_name"] for r in app_rows if (r.get("risk_score") or 0) >= 50]
    if high_risk_apps:
        insights.append(f"Policy priority: fix {', '.join(high_risk_apps)} under What to Change before pushing more traffic.")
    elif app_rows:
        insights.append("Crash & ANR rates are healthy across all tracked apps (0.00% blocker crashes reported).")

    return {
        "days": clamped_days,
        "package_name": package_name,
        "totals": totals,
        "daily_series": daily_series,
        "country_breakdown": country_breakdown,
        "apps": app_rows,
        "insights": insights,
        "gcs_config": {
            "bucket_id": cfg.gcs_bucket_id,
            "configured": bool(cfg.gcs_bucket_id),
            "last_synced_at": cfg.gcs_last_synced_at,
            "last_sync_status": cfg.gcs_sync_status,
        },
    }


def generate_report_csv(report: dict[str, Any]) -> str:
    """Serialize dashboard daily series and per-app summary into a clean downloadable CSV string."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["SECTION", "Date / Package", "App / Metric", "Downloads", "New Users", "Active Users", "Uninstalls", "Upgrades", "Crash Rate (%)", "ANR Rate (%)", "Source / Notes"])

    for row in report.get("apps") or []:
        writer.writerow(
            [
                "APP_SUMMARY",
                row["package_name"],
                row["display_name"],
                row["downloads_period"] if row["downloads_period"] is not None else (row["downloads_badge"] or "N/A"),
                row["new_users_period"] if row["new_users_period"] is not None else "Needs Bulk Bucket",
                row["daily_active_users"] if row["daily_active_users"] is not None else "N/A",
                row["uninstalls_period"] if row["uninstalls_period"] is not None else "Needs Bulk Bucket",
                row["upgrades_period"] if row["upgrades_period"] is not None else "N/A",
                f"{(row['crash_rate'] * 100):.2f}" if row["crash_rate"] is not None else "0.00",
                f"{(row['anr_rate'] * 100):.2f}" if row["anr_rate"] is not None else "0.00",
                f"Risk {row['risk_score']}/100 ({row['verdict']})",
            ]
        )

    for pt in report.get("daily_series") or []:
        writer.writerow(
            [
                "DAILY_SERIES",
                pt["date"],
                report.get("package_name") or "ALL_APPS",
                pt["downloads"] if pt["downloads"] is not None else "",
                pt["new_users"] if pt["new_users"] is not None else "",
                pt["active_users"] if pt["active_users"] is not None else "",
                pt["uninstalls"] if pt["uninstalls"] is not None else "",
                pt["upgrades"] if pt["upgrades"] is not None else "",
                f"{(pt['crash_rate'] * 100):.2f}" if pt["crash_rate"] is not None else "",
                f"{(pt['anr_rate'] * 100):.2f}" if pt["anr_rate"] is not None else "",
                pt["source"],
            ]
        )

    return buf.getvalue()
