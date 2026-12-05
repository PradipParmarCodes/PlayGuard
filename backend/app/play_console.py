from datetime import date, timedelta
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any
from urllib.parse import quote

from google.auth.exceptions import GoogleAuthError
from google.auth.transport.requests import Request as GoogleAuthRequest
from google.oauth2 import service_account
import httpx

from app.apk_auditor import (
    GAMBLING_RESTRICTED_COUNTRIES,
    build_compliance_clues,
    compute_verdict_and_score,
    evaluate_permissions_and_listing,
    inspect_apk_file,
)
from app.config import BACKEND_DIR, settings

PLAY_REPORTING_BASE = "https://playdeveloperreporting.googleapis.com/v1beta1"
PLAY_REPORTING_SCOPE = "https://www.googleapis.com/auth/playdeveloperreporting"
PLAY_PUBLISHER_BASE = "https://androidpublisher.googleapis.com/androidpublisher/v3"
PLAY_PUBLISHER_SCOPE = "https://www.googleapis.com/auth/androidpublisher"
PLAY_STORE_WEB_URL = "https://play.google.com/store/apps/details"
DEFAULT_KEY_FILENAME = "play-console-service-account.json"
MAX_KEY_BYTES = 100 * 1024
MAX_SEARCH_PAGES = 10
MAX_APK_DOWNLOAD_BYTES = 250 * 1024 * 1024
SENSITIVE_GAMBLING_REGIONS = tuple(GAMBLING_RESTRICTED_COUNTRIES.keys())


class PlayConsoleConfigError(Exception):
    """Raised when the Google Cloud service account key is missing or malformed."""


class PlayConsoleApiError(Exception):
    """Raised when Google authentication or Play Reporting API requests fail."""

    def __init__(
        self,
        status_code: int,
        message: str,
        remediation_hint: str | None = None,
        reason: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message
        self.remediation_hint = remediation_hint
        self.reason = reason


def _secrets_file_path() -> Path:
    return Path(settings.secrets_dir) / DEFAULT_KEY_FILENAME


def resolve_credentials_path() -> tuple[Path | None, str]:
    """Return the configured service account path and its source without exposing key material."""
    if settings.google_play_service_account_json_b64:
        try:
            raw_bytes = base64.b64decode(
                settings.google_play_service_account_json_b64.strip(),
                validate=True,
            )
            parse_service_account_json(raw_bytes)
        except (ValueError, TypeError, base64.binascii.Error, PlayConsoleConfigError) as exc:
            raise PlayConsoleConfigError(
                "GOOGLE_PLAY_SERVICE_ACCOUNT_JSON_B64 is not a valid service-account JSON key."
            ) from exc

        key_hash = hashlib.sha256(raw_bytes).hexdigest()[:24]
        candidate = Path(tempfile.gettempdir()) / f"playguard-service-account-{key_hash}.json"
        if not candidate.is_file() or candidate.read_bytes() != raw_bytes:
            candidate.write_bytes(raw_bytes)
            os.chmod(candidate, 0o600)
        return candidate, "env_secret"

    if settings.google_play_service_account_file:
        candidate = Path(settings.google_play_service_account_file).expanduser()
        if not candidate.is_absolute():
            candidate = (BACKEND_DIR / candidate).resolve()
        if not candidate.is_file():
            raise PlayConsoleConfigError(
                f"Configured GOOGLE_PLAY_SERVICE_ACCOUNT_FILE does not exist: {candidate}"
            )
        return candidate, "env_file"

    uploaded = _secrets_file_path()
    if uploaded.is_file():
        return uploaded, "uploaded_file"

    return None, "none"


def parse_service_account_json(raw_bytes: bytes) -> dict[str, str]:
    """Validate a Google Cloud service account JSON key and return only non-secret metadata."""
    if len(raw_bytes) > MAX_KEY_BYTES:
        raise PlayConsoleConfigError("Service account JSON file exceeds the 100 KB limit.")

    try:
        payload = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PlayConsoleConfigError("Uploaded file is not valid UTF-8 JSON.") from exc

    if not isinstance(payload, dict):
        raise PlayConsoleConfigError("Service account file must contain a JSON object.")

    if "installed" in payload or "web" in payload:
        raise PlayConsoleConfigError(
            "This file looks like an OAuth Client ID JSON. Please upload a Google Cloud Service Account key JSON instead."
        )

    if payload.get("type") != "service_account":
        raise PlayConsoleConfigError('Invalid key type: expected `"type": "service_account"`.')

    required_fields = ("client_email", "private_key", "project_id")
    missing = [field for field in required_fields if not isinstance(payload.get(field), str) or not payload[field].strip()]
    if missing:
        raise PlayConsoleConfigError(f"Service account JSON is missing required fields: {', '.join(missing)}.")

    return {
        "client_email": payload["client_email"].strip(),
        "project_id": payload["project_id"].strip(),
    }


def save_service_account_json(raw_bytes: bytes) -> dict[str, str]:
    """Validate and save a service account JSON key strictly on the backend with 0600 permissions."""
    metadata = parse_service_account_json(raw_bytes)
    target = _secrets_file_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(target.parent, 0o700)
    target.write_bytes(raw_bytes)
    os.chmod(target, 0o600)
    return metadata


def delete_service_account_json() -> bool:
    """Remove the uploaded backend service account JSON key if present."""
    target = _secrets_file_path()
    if target.is_file():
        target.unlink()
        return True
    return False


def read_configured_metadata() -> tuple[Path | None, str, dict[str, str] | None]:
    """Resolve active key file and extract safe metadata without exposing private keys."""
    path, source = resolve_credentials_path()
    if path is None:
        return None, "none", None
    metadata = parse_service_account_json(path.read_bytes())
    return path, source, metadata


def fetch_access_token(credentials_path: Path, scopes: list[str] | None = None) -> str:
    """Mint a short-lived Google OAuth2 access token from a service account JSON file."""
    try:
        creds = service_account.Credentials.from_service_account_file(
            str(credentials_path),
            scopes=scopes or [PLAY_REPORTING_SCOPE],
        )
        creds.refresh(GoogleAuthRequest())
    except (GoogleAuthError, ValueError, OSError) as exc:
        raise PlayConsoleApiError(
            status_code=401,
            message=f"Failed to authenticate service account with Google OAuth2: {exc}",
            remediation_hint=(
                "Verify that the uploaded JSON key is active and has not been deleted or disabled in Google Cloud IAM."
            ),
            reason="OAUTH_REFRESH_FAILED",
        ) from exc

    if not creds.token:
        raise PlayConsoleApiError(
            status_code=401,
            message="Google OAuth2 did not return an access token.",
            remediation_hint="Re-generate the service account JSON key in Google Cloud Console and try again.",
            reason="EMPTY_TOKEN",
        )
    return creds.token


def _parse_google_error(
    response: httpx.Response,
    client_email: str | None,
    project_id: str | None,
) -> PlayConsoleApiError:
    """Convert Google API error payloads into actionable Play Console diagnostics."""
    reason: str | None = None
    api_status: str | None = None
    message = f"Google Play API returned HTTP {response.status_code}."

    try:
        body = response.json()
        err = body.get("error", {}) if isinstance(body, dict) else {}
        if isinstance(err, dict):
            message = err.get("message") or message
            api_status = err.get("status")
            for detail in err.get("details", []) or []:
                if isinstance(detail, dict) and detail.get("reason"):
                    reason = str(detail["reason"])
                    break
    except ValueError:
        if response.text.strip():
            message = response.text.strip()[:400]

    hint: str | None = None
    lower_msg = message.lower()
    email_label = client_email or "your service account email"
    project_label = project_id or "your Google Cloud project"

    if reason == "SERVICE_DISABLED" or "has not been used in project" in lower_msg or "it is disabled" in lower_msg:
        if (
            "androidpublisher" in lower_msg
            or "android developer api" in lower_msg
            or "androidpublisher" in str(response.request.url)
        ):
            hint = (
                f"Enable Google Play Android Developer API in Google Cloud Console "
                f"(https://console.cloud.google.com/apis/library/androidpublisher.googleapis.com?project={project_label}), "
                "wait ~1 minute, and verify again."
            )
        else:
            hint = (
                f"Enable Google Play Developer Reporting API (playdeveloperreporting.googleapis.com) "
                f"in Google Cloud Console for project '{project_label}', wait ~1 minute, then verify again."
            )
    elif response.status_code == 403 or api_status == "PERMISSION_DENIED":
        if "androidpublisher" in str(response.request.url):
            hint = (
                f"In Google Play Console → Users and permissions, confirm '{email_label}' has "
                "'View app information', 'Manage testing track releases' (or 'Manage production releases'), and 'Manage store presence' access."
            )
        else:
            hint = (
                f"Invite '{email_label}' in Google Play Console → Users and permissions, and grant "
                "'View app information and download bulk reports (read-only)' for your apps."
            )
    elif response.status_code == 401 or api_status == "UNAUTHENTICATED":
        hint = "Google rejected the service account credentials. Check that the key is valid and not revoked."

    return PlayConsoleApiError(
        status_code=response.status_code,
        message=message,
        remediation_hint=hint,
        reason=reason or api_status,
    )


def _request_google_json(
    client: httpx.Client,
    method: str,
    url: str,
    token: str,
    client_email: str | None,
    project_id: str | None,
    **kwargs: Any,
) -> dict[str, Any]:
    """Send an authenticated JSON request to Google APIs and translate errors uniformly."""
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    try:
        response = client.request(method, url, headers=headers, **kwargs)
    except httpx.HTTPError as exc:
        raise PlayConsoleApiError(
            status_code=502,
            message=f"Network error contacting Google Play API: {exc}",
            remediation_hint="Verify your Mac has internet access and can reach Google Play APIs.",
            reason="NETWORK_ERROR",
        ) from exc

    if response.status_code >= 400:
        raise _parse_google_error(response, client_email, project_id)

    try:
        data = response.json()
        return data if isinstance(data, dict) else {}
    except ValueError:
        return {}


def _resolve_auth_context(
    token: str | None,
    scopes: list[str] | None = None,
) -> tuple[dict[str, str], str]:
    """Load safe metadata and mint an access token unless a test token is supplied."""
    path, _, metadata = read_configured_metadata()
    if metadata is None or path is None:
        if token is None:
            raise PlayConsoleConfigError(
                "No fixed Google Cloud service account JSON file is configured."
            )
        return {"client_email": "test-service-account@example.iam.gserviceaccount.com", "project_id": "test-project"}, token

    resolved_token = token if token is not None else fetch_access_token(path, scopes=scopes)
    return metadata, resolved_token


def verify_and_list_apps(
    client: httpx.Client | None = None,
    token: str | None = None,
) -> dict[str, Any]:
    """Verify live Google Play Console access via apps:search and return all visible apps."""
    metadata, access_token = _resolve_auth_context(token)
    client_email = metadata["client_email"]
    project_id = metadata["project_id"]

    apps: list[dict[str, str | None]] = []
    page_token: str | None = None

    def _run_search(http_client: httpx.Client) -> None:
        nonlocal page_token
        for _ in range(MAX_SEARCH_PAGES):
            params: dict[str, Any] = {"pageSize": 100}
            if page_token:
                params["pageToken"] = page_token

            payload = _request_google_json(
                http_client,
                "GET",
                f"{PLAY_REPORTING_BASE}/apps:search",
                access_token,
                client_email,
                project_id,
                params=params,
            )

            for item in payload.get("apps", []) or []:
                if not isinstance(item, dict) or not item.get("packageName"):
                    continue
                apps.append(
                    {
                        "name": str(item.get("name") or f"apps/{item['packageName']}"),
                        "package_name": str(item["packageName"]),
                        "display_name": item.get("displayName"),
                    }
                )

            page_token = payload.get("nextPageToken")
            if not page_token:
                break

    if client is not None:
        _run_search(client)
    else:
        with httpx.Client(timeout=15.0) as managed_client:
            _run_search(managed_client)

    if apps:
        message = f"Verified Play Console connection ({len(apps)} accessible app{'s' if len(apps) != 1 else ''})."
    else:
        message = (
            "Authenticated with Google Play Developer Reporting API, but 0 apps were returned. "
            f"Ensure '{client_email}' is invited in Play Console → Users and permissions with read-only app access."
        )

    return {
        "verified": True,
        "client_email": client_email,
        "project_id": project_id,
        "apps": apps,
        "message": message,
    }


def _parse_metric_number(entry: dict[str, Any]) -> float | None:
    """Parse Google MetricValue decimalValue strings into Python floats."""
    decimal_obj = entry.get("decimalValue")
    if isinstance(decimal_obj, dict) and decimal_obj.get("value") is not None:
        try:
            return float(decimal_obj["value"])
        except (TypeError, ValueError):
            return None

    value_obj = entry.get("value")
    if isinstance(value_obj, dict):
        try:
            units = int(value_obj.get("units", 0))
            nanos = int(value_obj.get("nanos", 0))
            return units + nanos / 1_000_000_000
        except (TypeError, ValueError):
            return None
    return None


def _extract_daily_latest_end_time(metric_set_payload: dict[str, Any]) -> date | None:
    """Find the DAILY latestEndTime date from a Reporting API metric set freshnessInfo payload."""
    freshnesses = metric_set_payload.get("freshnessInfo", {}).get("freshnesses", []) or []
    for item in freshnesses:
        if not isinstance(item, dict) or item.get("aggregationPeriod") != "DAILY":
            continue
        end_time = item.get("latestEndTime")
        if isinstance(end_time, dict) and all(k in end_time for k in ("year", "month", "day")):
            try:
                return date(int(end_time["year"]), int(end_time["month"]), int(end_time["day"]))
            except (TypeError, ValueError):
                return None
    return None


def _date_to_google_datetime(target: date) -> dict[str, int]:
    return {"year": target.year, "month": target.month, "day": target.day}


def _row_sort_key(row: dict[str, Any]) -> tuple[int, int, int]:
    st = row.get("startTime") or {}
    return (int(st.get("year", 0)), int(st.get("month", 0)), int(st.get("day", 0)))


def _query_metric_set(
    client: httpx.Client,
    token: str,
    client_email: str,
    project_id: str,
    package_name: str,
    metric_set_name: str,
    metrics: list[str],
) -> tuple[dict[str, float | None], str | None, str | None]:
    """Fetch freshness and latest 7-day daily metrics for a Play Reporting metric set."""
    encoded_pkg = quote(package_name, safe="")
    resource_url = f"{PLAY_REPORTING_BASE}/apps/{encoded_pkg}/{metric_set_name}"

    try:
        meta = _request_google_json(client, "GET", resource_url, token, client_email, project_id)
    except PlayConsoleApiError as exc:
        if exc.status_code in (400, 404):
            return {}, None, f"No {metric_set_name} data available yet for {package_name}."
        raise

    latest_end = _extract_daily_latest_end_time(meta)
    if latest_end is None:
        return {}, None, f"No DAILY freshness window published yet for {metric_set_name}."

    start_day = latest_end - timedelta(days=7)
    query_body = {
        "timelineSpec": {
            "aggregationPeriod": "DAILY",
            "startTime": _date_to_google_datetime(start_day),
            "endTime": _date_to_google_datetime(latest_end),
        },
        "metrics": metrics,
        "pageSize": 30,
    }

    try:
        result = _request_google_json(
            client,
            "POST",
            f"{resource_url}:query",
            token,
            client_email,
            project_id,
            json=query_body,
        )
    except PlayConsoleApiError as exc:
        if exc.status_code in (400, 404):
            return {}, (latest_end - timedelta(days=1)).isoformat(), f"No {metric_set_name} rows in recent 7 days."
        raise

    rows = [row for row in (result.get("rows") or []) if isinstance(row, dict)]
    if not rows:
        return {}, (latest_end - timedelta(days=1)).isoformat(), f"No {metric_set_name} rows in recent 7 days."

    latest_row = max(rows, key=_row_sort_key)
    metric_entries = latest_row.get("metrics") or latest_row.get("metricValues") or []
    parsed: dict[str, float | None] = {}
    for entry in metric_entries:
        if isinstance(entry, dict) and entry.get("metric"):
            parsed[str(entry["metric"])] = _parse_metric_number(entry)

    freshness_date = (latest_end - timedelta(days=1)).isoformat()
    return parsed, freshness_date, None


def _fetch_error_issues(
    client: httpx.Client,
    token: str,
    client_email: str,
    project_id: str,
    package_name: str,
) -> tuple[list[dict[str, str | None]], int, str | None]:
    """Fetch top recent grouped error issues from Play Developer Reporting API."""
    encoded_pkg = quote(package_name, safe="")
    try:
        payload = _request_google_json(
            client,
            "GET",
            f"{PLAY_REPORTING_BASE}/apps/{encoded_pkg}/errorIssues:search",
            token,
            client_email,
            project_id,
            params={"pageSize": 25},
        )
    except PlayConsoleApiError as exc:
        if exc.status_code in (400, 403, 404):
            return [], 0, None
        raise

    raw_issues = [item for item in (payload.get("errorIssues") or []) if isinstance(item, dict)]
    summaries: list[dict[str, str | None]] = []
    for issue in raw_issues[:5]:
        details = issue.get("details") if isinstance(issue.get("details"), dict) else {}
        summaries.append(
            {
                "type": str(issue.get("type") or details.get("type") or "ERROR"),
                "error_issue_id": issue.get("errorIssueId") or issue.get("name"),
                "location": issue.get("location") or details.get("methodName"),
                "cause": issue.get("cause") or details.get("className"),
            }
        )
    return summaries, len(raw_issues), None


def fetch_app_vitals(
    package_name: str,
    client: httpx.Client | None = None,
    token: str | None = None,
) -> dict[str, Any]:
    """Fetch read-only Crash rate, ANR rate, and top error issues for an app."""
    metadata, access_token = _resolve_auth_context(token)
    client_email = metadata["client_email"]
    project_id = metadata["project_id"]

    def _run_fetch(http_client: httpx.Client) -> dict[str, Any]:
        crash_metrics, crash_date, crash_note = _query_metric_set(
            http_client,
            access_token,
            client_email,
            project_id,
            package_name,
            "crashRateMetricSet",
            ["crashRate", "crashRate7dUserWeighted", "distinctUsers"],
        )
        anr_metrics, anr_date, anr_note = _query_metric_set(
            http_client,
            access_token,
            client_email,
            project_id,
            package_name,
            "anrRateMetricSet",
            ["anrRate", "anrRate7dUserWeighted", "distinctUsers"],
        )
        issues, total_issues, issues_note = _fetch_error_issues(
            http_client, access_token, client_email, project_id, package_name
        )

        distinct_raw = crash_metrics.get("distinctUsers")
        if distinct_raw is None:
            distinct_raw = anr_metrics.get("distinctUsers")

        distinct_int = int(distinct_raw) if distinct_raw is not None else None
        notes = [note for note in (crash_note, anr_note, issues_note) if note]
        if distinct_int == 10 and (crash_metrics.get("crashRate") or 0.0) == 0.0 and total_issues == 0:
            notes.append(
                "Low daily traffic (10 or fewer daily users) — Google hides crash/ANR breakdowns until daily traffic grows."
            )

        return {
            "crash_rate": crash_metrics.get("crashRate"),
            "crash_rate_7d": crash_metrics.get("crashRate7dUserWeighted"),
            "anr_rate": anr_metrics.get("anrRate"),
            "anr_rate_7d": anr_metrics.get("anrRate7dUserWeighted"),
            "distinct_users": distinct_int,
            "open_error_issues": total_issues,
            "latest_freshness_date": crash_date or anr_date,
            "error_issues": issues,
            "note": " ".join(notes) if notes else None,
        }

    if client is not None:
        return _run_fetch(client)

    with httpx.Client(timeout=15.0) as managed_client:
        return _run_fetch(managed_client)


def _optional_publisher_get(
    client: httpx.Client,
    url: str,
    token: str,
    client_email: str,
    project_id: str,
) -> dict[str, Any] | None:
    """Call an optional androidpublisher read endpoint, returning None on 403/404."""
    try:
        return _request_google_json(client, "GET", url, token, client_email, project_id)
    except PlayConsoleApiError as exc:
        if exc.status_code in (403, 404):
            return None
        raise


def _pick_target_version_code(
    tracks: list[dict[str, Any]],
    bundles: list[dict[str, Any]],
    apks: list[dict[str, Any]],
) -> int | None:
    """Select the highest in-review/draft versionCode first, else the highest released versionCode."""
    review_codes: list[int] = []
    all_codes: list[int] = []

    for track in tracks:
        for rel in track.get("releases") or []:
            status = str(rel.get("status") or "")
            for raw_vc in rel.get("versionCodes") or []:
                try:
                    vc = int(raw_vc)
                except (TypeError, ValueError):
                    continue
                all_codes.append(vc)
                if status in ("inProgress", "draft"):
                    review_codes.append(vc)

    for item in bundles + apks:
        if item.get("versionCode") is not None:
            try:
                all_codes.append(int(item["versionCode"]))
            except (TypeError, ValueError):
                pass

    if review_codes:
        return max(review_codes)
    if all_codes:
        return max(all_codes)
    return None


def _summarize_tracks(tracks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    summaries: list[dict[str, Any]] = []
    for track in tracks:
        track_name = str(track.get("track") or "unknown")
        releases = track.get("releases") or []
        if not releases:
            continue
        for rel in releases[:3]:
            notes_raw = rel.get("releaseNotes") or []
            notes_text = [
                f"{n.get('language', 'en')}: {n.get('text', '')}"
                for n in notes_raw
                if isinstance(n, dict) and n.get("text")
            ]
            summaries.append(
                {
                    "track": track_name,
                    "status": str(rel.get("status") or "unknown"),
                    "name": rel.get("name"),
                    "version_codes": [str(v) for v in (rel.get("versionCodes") or [])],
                    "user_fraction": rel.get("userFraction"),
                    "release_notes": notes_text[:3],
                }
            )
    return summaries


def _download_and_inspect_generated_apk(
    client: httpx.Client,
    token: str,
    client_email: str,
    project_id: str,
    package_name: str,
    version_code: int,
) -> tuple[dict[str, Any] | None, str | None]:
    """Download Google Play's generated universal APK for a versionCode and inspect it statically."""
    encoded_pkg = quote(package_name, safe="")
    list_url = f"{PLAY_PUBLISHER_BASE}/applications/{encoded_pkg}/generatedApks/{version_code}"
    try:
        gen_payload = _request_google_json(client, "GET", list_url, token, client_email, project_id)
    except PlayConsoleApiError as exc:
        if exc.status_code in (400, 403, 404):
            return None, f"Play Console has no generated APK downloadable for versionCode {version_code}."
        raise

    download_id: str | None = None
    for entry in gen_payload.get("generatedApks") or []:
        if not isinstance(entry, dict):
            continue
        univ = entry.get("generatedUniversalApk")
        if isinstance(univ, dict) and univ.get("downloadId"):
            download_id = str(univ["downloadId"])
            break
        standalone = entry.get("generatedStandaloneApks") or []
        if standalone and isinstance(standalone[0], dict) and standalone[0].get("downloadId"):
            download_id = str(standalone[0]["downloadId"])
            break

    if not download_id:
        return None, f"No universal APK generated yet for versionCode {version_code}."

    dl_url = (
        f"{PLAY_PUBLISHER_BASE}/applications/{encoded_pkg}/generatedApks/{version_code}"
        f"/downloads/{quote(download_id, safe='')}:download"
    )
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as tmp_file:
            tmp_path = Path(tmp_file.name)
            total_bytes = 0
            with client.stream(
                "GET",
                dl_url,
                headers={"Authorization": f"Bearer {token}"},
                params={"alt": "media"},
            ) as resp:
                if resp.status_code >= 400:
                    resp.read()
                    raise _parse_google_error(resp, client_email, project_id)
                for chunk in resp.iter_bytes(chunk_size=65536):
                    total_bytes += len(chunk)
                    if total_bytes > MAX_APK_DOWNLOAD_BYTES:
                        return None, "Generated APK exceeds 250 MB download inspection cap."
                    tmp_file.write(chunk)

        return inspect_apk_file(tmp_path, expected_package=package_name), None
    except PlayConsoleApiError as exc:
        if exc.status_code in (403, 404):
            return None, f"Could not download generated APK for versionCode {version_code}: {exc.message}"
        raise
    finally:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def _fetch_country_availability(
    http_client: httpx.Client,
    app_base: str,
    edit_id: str,
    tracks: list[dict[str, Any]],
    access_token: str,
    client_email: str,
    project_id: str,
) -> dict[str, Any] | None:
    """Fetch targeted countries from Play Console edits.countryAvailability (skipping internal track)."""
    available_tracks = [str(t.get("track")) for t in tracks if t.get("track") and str(t.get("track")) != "internal"]
    candidate_tracks: list[str] = []
    for preferred in ("production", "beta", "alpha"):
        if preferred in available_tracks or not available_tracks:
            candidate_tracks.append(preferred)
    for tname in available_tracks:
        if tname not in candidate_tracks:
            candidate_tracks.append(tname)

    for track_name in candidate_tracks:
        url = f"{app_base}/edits/{edit_id}/countryAvailability/{quote(track_name, safe='')}"
        try:
            payload = _request_google_json(http_client, "GET", url, access_token, client_email, project_id)
        except PlayConsoleApiError as exc:
            if exc.status_code in (400, 403, 404):
                continue
            raise

        countries_raw = payload.get("countries") or []
        codes = sorted(
            {
                str(entry.get("countryCode")).upper()
                for entry in countries_raw
                if isinstance(entry, dict) and entry.get("countryCode")
            }
        )
        code_set = set(codes)
        return {
            "track": track_name,
            "country_count": len(codes),
            "rest_of_world": bool(payload.get("restOfWorld", False)),
            "sync_with_production": payload.get("syncWithProduction"),
            "countries": codes,
            "regulated_included": [c for c in SENSITIVE_GAMBLING_REGIONS if c in code_set],
            "regulated_excluded": [c for c in SENSITIVE_GAMBLING_REGIONS if c not in code_set],
        }
    return None


def _parse_public_store_html(html_text: str) -> dict[str, Any]:
    """Parse public Google Play Store HTML for age rating, downloads tier, icon, and rating."""
    content_rating: str | None = None
    category: str | None = None
    rating_value: float | None = None
    rating_count: int | None = None
    icon_url: str | None = None
    developer_name: str | None = None

    for match in re.finditer(r'<script type="application/ld\+json"[^>]*>(.*?)</script>', html_text, re.S):
        try:
            ld = json.loads(match.group(1))
        except json.JSONDecodeError:
            continue
        if isinstance(ld, dict) and ld.get("@type") == "SoftwareApplication":
            if isinstance(ld.get("contentRating"), str):
                content_rating = ld["contentRating"]
            if isinstance(ld.get("applicationCategory"), str):
                category = ld["applicationCategory"]
            if isinstance(ld.get("image"), str):
                icon_url = ld["image"]
            author = ld.get("author")
            if isinstance(author, dict) and isinstance(author.get("name"), str):
                developer_name = author["name"]
            agg = ld.get("aggregateRating")
            if isinstance(agg, dict):
                try:
                    if agg.get("ratingValue") is not None:
                        rating_value = round(float(agg["ratingValue"]), 2)
                    if agg.get("ratingCount") is not None:
                        rating_count = int(str(agg["ratingCount"]).replace(",", ""))
                except (TypeError, ValueError):
                    pass
            break

    if not icon_url:
        og_img = re.search(
            r'<meta[^>]+property=["\']og:image["\'][^>]+content=["\']([^"\']+)["\']',
            html_text,
            re.I,
        )
        if og_img:
            icon_url = og_img.group(1)

    downloads_badge: str | None = None
    dl_match = re.search(r'>([0-9][0-9,.]*\s*[KMB]?\+)<[^>]*>(?:\s*<[^>]*>)*\s*Downloads', html_text, re.I)
    if not dl_match:
        dl_match = re.search(r'([0-9][0-9,.]*[KMB]?\+)\s*(?:<[^>]+>\s*)*Downloads', html_text, re.I)
    if dl_match:
        downloads_badge = re.sub(r"\s+", "", dl_match.group(1))

    age_descriptors: list[str] = []
    known_descriptors = (
        "Simulated Gambling",
        "Real-Money Gambling",
        "Users Interact",
        "Shares Info",
        "Shares Location",
        "Digital Purchases",
        "In-Game Purchases",
    )
    for m in re.finditer(r'alt="Content rating"', html_text):
        rating_window = re.sub(r"<[^>]+>", " ", html_text[m.start() : m.start() + 1800])
        for desc in known_descriptors:
            if desc not in age_descriptors and re.search(re.escape(desc), rating_window, re.IGNORECASE):
                age_descriptors.append(desc)

    contains_ads = bool(re.search(r">\s*Contains ads\s*<", html_text, re.IGNORECASE))
    in_app_purchases = bool(re.search(r">\s*In-app purchases\s*<", html_text, re.IGNORECASE))

    note = None
    if content_rating:
        desc_note = f" ({', '.join(age_descriptors)})" if age_descriptors else ""
        note = f"Public Google Play Store shows Age Rating '{content_rating}'{desc_note}."

    return {
        "public_live": True,
        "content_rating": content_rating,
        "category": category,
        "age_descriptors": age_descriptors,
        "contains_ads": contains_ads,
        "in_app_purchases": in_app_purchases,
        "downloads_badge": downloads_badge,
        "rating_value": rating_value,
        "rating_count": rating_count,
        "icon_url": icon_url,
        "developer_name": developer_name,
        "note": note,
    }


def _fetch_public_store_info(http_client: httpx.Client, package_name: str) -> dict[str, Any]:
    """Best-effort fetch of public Google Play Store page (falls back cleanly for unpublished/test apps)."""
    url = f"{PLAY_STORE_WEB_URL}?id={quote(package_name, safe='')}&hl=en&gl=us"
    try:
        resp = http_client.get(url, timeout=8.0, follow_redirects=True)
    except httpx.HTTPError:
        return {
            "public_live": False,
            "note": "Could not reach public Play Store page; private IARC & App Content answers remain console-only.",
        }

    if resp.status_code != 200:
        return {
            "public_live": False,
            "note": "App is not publicly listed on Google Play yet (beta/draft/review). Private IARC Age Rating & App Content forms cannot be read via Google API.",
        }

    return _parse_public_store_html(resp.text)


def _fetch_play_console_metadata(
    http_client: httpx.Client,
    package_name: str,
    access_token: str,
    client_email: str,
    project_id: str,
) -> dict[str, Any]:
    """Fetch tracks, details, listings, countries, bundles/apks, reviews, subscriptions, and public rating."""
    encoded_pkg = quote(package_name, safe="")
    app_base = f"{PLAY_PUBLISHER_BASE}/applications/{encoded_pkg}"
    edit = _request_google_json(
        http_client,
        "POST",
        f"{app_base}/edits",
        access_token,
        client_email,
        project_id,
        json={},
    )
    edit_id = edit.get("id")
    if not edit_id:
        raise PlayConsoleApiError(502, "Google Play Android Developer API did not return an edit ID.")

    try:
        tracks_data = _optional_publisher_get(
            http_client, f"{app_base}/edits/{edit_id}/tracks", access_token, client_email, project_id
        ) or {}
        details_data = _optional_publisher_get(
            http_client, f"{app_base}/edits/{edit_id}/details", access_token, client_email, project_id
        )
        listings_data = _optional_publisher_get(
            http_client, f"{app_base}/edits/{edit_id}/listings", access_token, client_email, project_id
        ) or {}
        bundles_data = _optional_publisher_get(
            http_client, f"{app_base}/edits/{edit_id}/bundles", access_token, client_email, project_id
        ) or {}
        apks_data = _optional_publisher_get(
            http_client, f"{app_base}/edits/{edit_id}/apks", access_token, client_email, project_id
        ) or {}
        tracks = tracks_data.get("tracks") or []
        country_availability = _fetch_country_availability(
            http_client, app_base, edit_id, tracks, access_token, client_email, project_id
        )
    finally:
        try:
            http_client.delete(
                f"{app_base}/edits/{edit_id}",
                headers={"Authorization": f"Bearer {access_token}"},
            )
        except httpx.HTTPError:
            pass

    listings = listings_data.get("listings") or []
    bundles = bundles_data.get("bundles") or []
    apks = apks_data.get("apks") or []

    reviews_data = _optional_publisher_get(
        http_client, f"{app_base}/reviews?maxResults=10", access_token, client_email, project_id
    ) or {}
    reviews_list: list[dict[str, Any]] = []
    for rev in (reviews_data.get("reviews") or [])[:10]:
        if not isinstance(rev, dict):
            continue
        comments = rev.get("comments") or []
        user_comment = (comments[0].get("userComment") or {}) if comments and isinstance(comments[0], dict) else {}
        dev_comment = {}
        for cm in comments[1:]:
            if isinstance(cm, dict) and isinstance(cm.get("developerComment"), dict):
                dev_comment = cm["developerComment"]
                break
        if user_comment:
            reviews_list.append(
                {
                    "review_id": rev.get("reviewId"),
                    "author": rev.get("authorName") or "Play User",
                    "rating": user_comment.get("starRating"),
                    "text": str(user_comment.get("text") or "").strip()[:280],
                    "developer_reply": str(dev_comment.get("text") or "").strip()[:280] or None,
                }
            )

    subs_data = _optional_publisher_get(
        http_client, f"{app_base}/subscriptions", access_token, client_email, project_id
    )
    subscriptions_count = (
        len((subs_data or {}).get("subscriptions") or []) if subs_data is not None else None
    )
    public_store = _fetch_public_store_info(http_client, package_name)
    target_vc = _pick_target_version_code(tracks, bundles, apks)

    primary_listing = listings[0] if listings else {}
    listing_summary = {
        "title": primary_listing.get("title"),
        "short_description": primary_listing.get("shortDescription"),
        "full_description": (primary_listing.get("fullDescription") or "")[:600] or None,
        "default_language": (details_data or {}).get("defaultLanguage") or primary_listing.get("language"),
        "contact_email": (details_data or {}).get("contactEmail"),
        "contact_website": (details_data or {}).get("contactWebsite"),
        "languages": [str(item.get("language")) for item in listings if item.get("language")],
        "country_availability": country_availability,
        "public_store": public_store,
    }

    return {
        "tracks": tracks,
        "details_data": details_data,
        "listings": listings,
        "target_vc": target_vc,
        "country_availability": country_availability,
        "reviews_list": reviews_list,
        "subscriptions_count": subscriptions_count,
        "public_store": public_store,
        "listing_summary": listing_summary,
    }


def _build_policy_report(
    meta: dict[str, Any],
    apk_report: dict[str, Any] | None,
    apk_note: str | None,
    preserved_binary_findings: list[dict[str, Any]] | None = None,
    preserved_summary: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build complete policy audit payload from Play Console metadata and APK analysis."""
    tracks = meta["tracks"]
    listings = meta["listings"]
    details_data = meta["details_data"]
    country_availability = meta["country_availability"]
    public_store = meta["public_store"]
    subscriptions_count = meta["subscriptions_count"]
    reviews_list = meta["reviews_list"]
    target_vc = meta["target_vc"]

    if apk_report is not None:
        findings = list(apk_report.get("findings") or [])
        manifest = apk_report.get("manifest") or {}
        permissions = list(manifest.get("permissions") or [])
        detected_sdks = list(apk_report.get("detected_sdks") or [])
        abis = apk_report.get("abis") or []
        certificates = apk_report.get("certificates") or []
        version_name = manifest.get("version_name")
        min_sdk = manifest.get("min_sdk")
        target_sdk = manifest.get("target_sdk")
        apk_inspected = True
    elif preserved_summary is not None:
        findings = list(preserved_binary_findings or [])
        permissions = list(preserved_summary.get("permissions") or [])
        detected_sdks = list(preserved_summary.get("detected_sdks") or [])
        abis = list(preserved_summary.get("abis") or [])
        certificates = list(preserved_summary.get("certificates") or [])
        version_name = preserved_summary.get("version_name")
        min_sdk = preserved_summary.get("min_sdk")
        target_sdk = preserved_summary.get("target_sdk")
        apk_inspected = True
    else:
        findings = []
        permissions = []
        detected_sdks = []
        abis = []
        certificates = []
        version_name = None
        min_sdk = None
        target_sdk = None
        apk_inspected = False

    sensitive_perms = evaluate_permissions_and_listing(
        permissions,
        listings,
        details_data,
        tracks,
        findings,
        detected_sdks=detected_sdks,
        country_availability=country_availability,
        public_store=public_store,
        subscriptions_count=subscriptions_count,
    )
    listing_corpus = "\n".join(
        f"{item.get('title') or ''} {item.get('shortDescription') or ''} {item.get('fullDescription') or ''}"
        for item in listings
    )
    compliance_clues = build_compliance_clues(
        listing_corpus,
        detected_sdks=detected_sdks,
        country_availability=country_availability,
        public_store=public_store,
        subscriptions_count=subscriptions_count,
    )
    verdict, risk_score, counts = compute_verdict_and_score(findings)

    summary = {
        "version_name": version_name,
        "min_sdk": min_sdk,
        "target_sdk": target_sdk,
        "permissions": permissions,
        "sensitive_permissions": sensitive_perms,
        "abis": abis,
        "certificates": certificates,
        "detected_sdks": detected_sdks,
        "reviews": reviews_list,
        "compliance_clues": compliance_clues,
    }

    return {
        "audited_version_code": str(target_vc) if target_vc is not None else None,
        "apk_inspected": apk_inspected,
        "tracks": _summarize_tracks(tracks),
        "listing_summary": meta["listing_summary"],
        "summary": summary,
        "findings": findings,
        "verdict": verdict,
        "risk_score": risk_score,
        "critical_count": counts["CRITICAL"],
        "high_count": counts["HIGH"],
        "medium_count": counts["MEDIUM"],
        "low_count": counts["LOW"],
        "publisher_note": apk_note,
    }


def probe_play_console_app_state(
    package_name: str,
    *,
    preserved_binary_findings: list[dict[str, Any]] | None = None,
    preserved_summary: dict[str, Any] | None = None,
    preserved_note: str | None = None,
    client: httpx.Client | None = None,
    publisher_token: str | None = None,
) -> dict[str, Any]:
    """Fast Play Console metadata/tracks/countries check (reuses previous APK scan if build hasn't changed)."""
    metadata, access_token = _resolve_auth_context(publisher_token, scopes=[PLAY_PUBLISHER_SCOPE])
    client_email = metadata["client_email"]
    project_id = metadata["project_id"]

    def _run_probe(http_client: httpx.Client) -> dict[str, Any]:
        meta = _fetch_play_console_metadata(
            http_client, package_name, access_token, client_email, project_id
        )
        return _build_policy_report(
            meta,
            apk_report=None,
            apk_note=preserved_note,
            preserved_binary_findings=preserved_binary_findings,
            preserved_summary=preserved_summary,
        )

    if client is not None:
        return _run_probe(client)

    with httpx.Client(timeout=30.0) as managed_client:
        return _run_probe(managed_client)


def verify_play_console_app_and_policy(
    package_name: str,
    client: httpx.Client | None = None,
    publisher_token: str | None = None,
) -> dict[str, Any]:
    """Inspect Play Console tracks, store listing, country targeting, and uploaded APK for Play Policy risks."""
    metadata, access_token = _resolve_auth_context(publisher_token, scopes=[PLAY_PUBLISHER_SCOPE])
    client_email = metadata["client_email"]
    project_id = metadata["project_id"]

    def _run_verify(http_client: httpx.Client) -> dict[str, Any]:
        meta = _fetch_play_console_metadata(
            http_client, package_name, access_token, client_email, project_id
        )
        target_vc = meta["target_vc"]
        apk_report: dict[str, Any] | None = None
        apk_note: str | None = None
        if target_vc is not None:
            apk_report, apk_note = _download_and_inspect_generated_apk(
                http_client, access_token, client_email, project_id, package_name, target_vc
            )
        else:
            apk_note = "No uploaded bundle or APK versionCode found on Play Console tracks yet."

        return _build_policy_report(meta, apk_report=apk_report, apk_note=apk_note)

    if client is not None:
        return _run_verify(client)

    with httpx.Client(timeout=60.0) as managed_client:
        return _run_verify(managed_client)


def fetch_full_store_listing(
    package_name: str,
    language: str | None = None,
    client: httpx.Client | None = None,
    publisher_token: str | None = None,
) -> dict[str, Any]:
    """Read untruncated store listing and support contact fields for safe dashboard editing."""
    metadata, access_token = _resolve_auth_context(publisher_token, scopes=[PLAY_PUBLISHER_SCOPE])
    client_email = metadata["client_email"]
    project_id = metadata["project_id"]
    encoded_pkg = quote(package_name, safe="")
    app_base = f"{PLAY_PUBLISHER_BASE}/applications/{encoded_pkg}"

    def _run_fetch(http_client: httpx.Client) -> dict[str, Any]:
        edit = _request_google_json(
            http_client, "POST", f"{app_base}/edits", access_token, client_email, project_id, json={}
        )
        edit_id = edit.get("id")
        if not edit_id:
            raise PlayConsoleApiError(502, "Google Play Android Developer API did not return an edit ID.")
        try:
            listings_data = _optional_publisher_get(
                http_client, f"{app_base}/edits/{edit_id}/listings", access_token, client_email, project_id
            ) or {}
            details_data = _optional_publisher_get(
                http_client, f"{app_base}/edits/{edit_id}/details", access_token, client_email, project_id
            ) or {}
        finally:
            try:
                http_client.delete(
                    f"{app_base}/edits/{edit_id}",
                    headers={"Authorization": f"Bearer {access_token}"},
                )
            except httpx.HTTPError:
                pass

        listings = listings_data.get("listings") or []
        available_langs = [str(item.get("language")) for item in listings if item.get("language")]
        target_lang = language or details_data.get("defaultLanguage") or (available_langs[0] if available_langs else "en-US")
        chosen = next((item for item in listings if item.get("language") == target_lang), None)
        if chosen is None and listings:
            chosen = listings[0]
            target_lang = str(chosen.get("language") or target_lang)

        return {
            "package_name": package_name,
            "language": target_lang,
            "available_languages": available_langs or [target_lang],
            "title": str((chosen or {}).get("title") or ""),
            "short_description": str((chosen or {}).get("shortDescription") or ""),
            "full_description": str((chosen or {}).get("fullDescription") or ""),
            "contact_email": details_data.get("contactEmail"),
            "contact_website": details_data.get("contactWebsite"),
        }

    if client is not None:
        return _run_fetch(client)

    with httpx.Client(timeout=30.0) as managed_client:
        return _run_fetch(managed_client)


def update_store_listing_and_commit(
    package_name: str,
    *,
    language: str,
    title: str,
    short_description: str,
    full_description: str,
    contact_email: str | None = None,
    contact_website: str | None = None,
    changes_not_sent_for_review: bool = False,
    client: httpx.Client | None = None,
    publisher_token: str | None = None,
) -> dict[str, Any]:
    """Patch localized Play Store listing / contact details, validate, and commit edit to Google Play."""
    metadata, access_token = _resolve_auth_context(publisher_token, scopes=[PLAY_PUBLISHER_SCOPE])
    client_email = metadata["client_email"]
    project_id = metadata["project_id"]
    encoded_pkg = quote(package_name, safe="")
    app_base = f"{PLAY_PUBLISHER_BASE}/applications/{encoded_pkg}"

    def _run_update(http_client: httpx.Client) -> dict[str, Any]:
        edit = _request_google_json(
            http_client, "POST", f"{app_base}/edits", access_token, client_email, project_id, json={}
        )
        edit_id = edit.get("id")
        if not edit_id:
            raise PlayConsoleApiError(502, "Google Play Android Developer API did not return an edit ID.")

        committed = False
        try:
            encoded_lang = quote(language, safe="")
            listing_body = {
                "language": language,
                "title": title.strip(),
                "shortDescription": short_description.strip(),
                "fullDescription": full_description.strip(),
            }
            updated_listing = _request_google_json(
                http_client,
                "PATCH",
                f"{app_base}/edits/{edit_id}/listings/{encoded_lang}",
                access_token,
                client_email,
                project_id,
                json=listing_body,
            )

            details_payload: dict[str, Any] = {}
            if contact_email is not None:
                details_payload["contactEmail"] = contact_email.strip()
            if contact_website is not None:
                details_payload["contactWebsite"] = contact_website.strip()
            if details_payload:
                _request_google_json(
                    http_client,
                    "PATCH",
                    f"{app_base}/edits/{edit_id}/details",
                    access_token,
                    client_email,
                    project_id,
                    json=details_payload,
                )

            _request_google_json(
                http_client,
                "POST",
                f"{app_base}/edits/{edit_id}:validate",
                access_token,
                client_email,
                project_id,
            )

            commit_params: dict[str, str] = {
                "changesInReviewBehavior": "ERROR_IF_IN_REVIEW",
                "changesNotSentForReview": "true" if changes_not_sent_for_review else "false",
            }
            _request_google_json(
                http_client,
                "POST",
                f"{app_base}/edits/{edit_id}:commit",
                access_token,
                client_email,
                project_id,
                params=commit_params,
            )
            committed = True
            return {
                "package_name": package_name,
                "language": language,
                "title": updated_listing.get("title") or title.strip(),
                "short_description": updated_listing.get("shortDescription") or short_description.strip(),
                "full_description": updated_listing.get("fullDescription") or full_description.strip(),
            }
        finally:
            if not committed:
                try:
                    http_client.delete(
                        f"{app_base}/edits/{edit_id}",
                        headers={"Authorization": f"Bearer {access_token}"},
                    )
                except httpx.HTTPError:
                    pass

    if client is not None:
        return _run_update(client)

    with httpx.Client(timeout=30.0) as managed_client:
        return _run_update(managed_client)


def upload_aab_release(
    package_name: str,
    bundle_path: Path,
    *,
    track: str,
    release_name: str,
    release_notes: str,
    language: str,
    submit_for_review: bool,
    rollout_percent: int,
) -> dict[str, Any]:
    """Upload an AAB, add it to a Play track, validate, and commit one edit."""
    metadata, access_token = _resolve_auth_context(None, scopes=[PLAY_PUBLISHER_SCOPE])
    client_email = metadata["client_email"]
    project_id = metadata["project_id"]
    encoded_pkg = quote(package_name, safe="")
    app_base = f"{PLAY_PUBLISHER_BASE}/applications/{encoded_pkg}"

    with httpx.Client(timeout=httpx.Timeout(300.0, connect=30.0)) as http_client:
        edit = _request_google_json(
            http_client, "POST", f"{app_base}/edits", access_token, client_email, project_id, json={}
        )
        edit_id = edit.get("id")
        if not edit_id:
            raise PlayConsoleApiError(502, "Google Play Android Developer API did not return an edit ID.")

        committed = False
        try:
            upload_url = f"https://androidpublisher.googleapis.com/upload/androidpublisher/v3/applications/{encoded_pkg}/edits/{quote(str(edit_id), safe='')}/bundles"

            def chunks():
                with bundle_path.open("rb") as bundle_file:
                    while chunk := bundle_file.read(1024 * 1024):
                        yield chunk

            try:
                upload_response = http_client.post(
                    upload_url,
                    params={"uploadType": "media"},
                    headers={
                        "Authorization": f"Bearer {access_token}",
                        "Accept": "application/json",
                        "Content-Type": "application/octet-stream",
                        "Content-Length": str(bundle_path.stat().st_size),
                    },
                    content=chunks(),
                )
            except httpx.HTTPError as exc:
                raise PlayConsoleApiError(
                    502,
                    f"Network error uploading the app bundle to Google Play: {exc}",
                    remediation_hint="Check the connection and retry. If Google received the bundle, verify the release before uploading again.",
                    reason="BUNDLE_UPLOAD_NETWORK_ERROR",
                ) from exc

            if upload_response.status_code >= 400:
                raise _parse_google_error(upload_response, client_email, project_id)
            try:
                uploaded_bundle = upload_response.json()
            except ValueError as exc:
                raise PlayConsoleApiError(502, "Google Play returned an unreadable bundle upload response.") from exc
            version_code = uploaded_bundle.get("versionCode")
            if version_code is None:
                raise PlayConsoleApiError(502, "Google Play accepted the upload but did not return a version code.")

            track_response = _request_google_json(
                http_client,
                "GET",
                f"{app_base}/edits/{edit_id}/tracks",
                access_token,
                client_email,
                project_id,
            )
            current_track = next(
                (item for item in track_response.get("tracks", []) or [] if item.get("track") == track),
                {"track": track, "releases": []},
            )
            releases = list(current_track.get("releases") or [])
            release_status = "draft"
            if submit_for_review:
                release_status = "inProgress" if track == "production" and rollout_percent < 100 else "completed"

            release: dict[str, Any] = {
                "name": release_name.strip() or f"PlayGuard {version_code}",
                "versionCodes": [int(version_code)],
                "status": release_status,
            }
            if release_notes.strip():
                release["releaseNotes"] = [{"language": language, "text": release_notes.strip()}]
            if release_status == "inProgress":
                release["userFraction"] = rollout_percent / 100
            releases.append(release)

            _request_google_json(
                http_client,
                "PUT",
                f"{app_base}/edits/{edit_id}/tracks/{quote(track, safe='')}",
                access_token,
                client_email,
                project_id,
                json={"track": track, "releases": releases},
            )
            _request_google_json(
                http_client,
                "POST",
                f"{app_base}/edits/{edit_id}:validate",
                access_token,
                client_email,
                project_id,
            )
            _request_google_json(
                http_client,
                "POST",
                f"{app_base}/edits/{edit_id}:commit",
                access_token,
                client_email,
                project_id,
                params={
                    "changesInReviewBehavior": "ERROR_IF_IN_REVIEW",
                    "changesNotSentForReview": "false" if submit_for_review else "true",
                },
            )
            committed = True
            return {
                "package_name": package_name,
                "track": track,
                "release_name": release["name"],
                "version_code": int(version_code),
                "status": release_status,
                "rollout_percent": rollout_percent if release_status == "inProgress" else None,
                "submitted_for_review": submit_for_review,
            }
        finally:
            if not committed:
                try:
                    http_client.delete(
                        f"{app_base}/edits/{edit_id}",
                        headers={"Authorization": f"Bearer {access_token}"},
                    )
                except httpx.HTTPError:
                    pass


def fetch_reporting_30d_series(
    package_name: str,
    days: int = 30,
    client: httpx.Client | None = None,
    token: str | None = None,
) -> list[dict[str, Any]]:
    """Fetch daily active users (distinctUsers), crash rate, and ANR rate for up to 90 days."""
    metadata, access_token = _resolve_auth_context(token, scopes=[PLAY_REPORTING_SCOPE])
    client_email = metadata["client_email"]
    project_id = metadata["project_id"]
    encoded_pkg = quote(package_name, safe="")
    clamped_days = max(1, min(days, 90))

    def _run_fetch(http_client: httpx.Client) -> list[dict[str, Any]]:
        by_day: dict[str, dict[str, Any]] = {}
        for mset, metric_names in (
            ("crashRateMetricSet", ["crashRate", "crashRate7dUserWeighted", "distinctUsers"]),
            ("anrRateMetricSet", ["anrRate", "anrRate7dUserWeighted", "distinctUsers"]),
        ):
            url = f"{PLAY_REPORTING_BASE}/apps/{encoded_pkg}/{mset}"
            try:
                meta = _request_google_json(http_client, "GET", url, access_token, client_email, project_id)
            except PlayConsoleApiError as exc:
                if exc.status_code in (400, 403, 404):
                    continue
                raise
            latest_end = _extract_daily_latest_end_time(meta)
            if latest_end is None:
                continue
            start_day = latest_end - timedelta(days=clamped_days)
            try:
                res = _request_google_json(
                    http_client,
                    "POST",
                    f"{url}:query",
                    access_token,
                    client_email,
                    project_id,
                    json={
                        "timelineSpec": {
                            "aggregationPeriod": "DAILY",
                            "startTime": _date_to_google_datetime(start_day),
                            "endTime": _date_to_google_datetime(latest_end),
                        },
                        "metrics": metric_names,
                        "pageSize": 100,
                    },
                )
            except PlayConsoleApiError as exc:
                if exc.status_code in (400, 403, 404):
                    continue
                raise

            for row in res.get("rows") or []:
                if not isinstance(row, dict):
                    continue
                st = row.get("startTime") or {}
                if not all(k in st for k in ("year", "month", "day")):
                    continue
                try:
                    d_str = date(int(st["year"]), int(st["month"]), int(st["day"])).isoformat()
                except (TypeError, ValueError):
                    continue
                bucket = by_day.setdefault(
                    d_str,
                    {"date": d_str, "active_users": None, "crash_rate": None, "anr_rate": None},
                )
                for entry in row.get("metrics") or row.get("metricValues") or []:
                    if not isinstance(entry, dict) or not entry.get("metric"):
                        continue
                    mname = str(entry["metric"])
                    val = _parse_metric_number(entry)
                    if mname == "distinctUsers" and val is not None and bucket["active_users"] is None:
                        bucket["active_users"] = int(val)
                    elif mname == "crashRate" and val is not None:
                        bucket["crash_rate"] = val
                    elif mname == "anrRate" and val is not None:
                        bucket["anr_rate"] = val

        return [by_day[k] for k in sorted(by_day.keys())]

    if client is not None:
        return _run_fetch(client)

    with httpx.Client(timeout=20.0) as managed_client:
        return _run_fetch(managed_client)


def reply_to_review(
    package_name: str,
    review_id: str,
    reply_text: str,
    client: httpx.Client | None = None,
    token: str | None = None,
) -> dict[str, Any]:
    """Post a developer reply to a Play Store user review via androidpublisher reviews:reply."""
    metadata, access_token = _resolve_auth_context(token, scopes=[PLAY_PUBLISHER_SCOPE])
    client_email = metadata["client_email"]
    project_id = metadata["project_id"]
    encoded_pkg = quote(package_name, safe="")
    encoded_rev = quote(review_id, safe="")
    url = f"{PLAY_PUBLISHER_BASE}/applications/{encoded_pkg}/reviews/{encoded_rev}:reply"

    def _run_reply(http_client: httpx.Client) -> dict[str, Any]:
        payload = _request_google_json(
            http_client,
            "POST",
            url,
            access_token,
            client_email,
            project_id,
            json={"replyText": reply_text.strip()},
        )
        result = payload.get("result") if isinstance(payload, dict) else {}
        return {
            "review_id": review_id,
            "reply_text": (result or {}).get("replyText") or reply_text.strip(),
            "last_edited": (result or {}).get("lastEdited"),
        }

    if client is not None:
        return _run_reply(client)

    with httpx.Client(timeout=20.0) as managed_client:
        return _run_reply(managed_client)
