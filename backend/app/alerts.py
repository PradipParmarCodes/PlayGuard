import json
from pathlib import Path
import subprocess
import sys
from typing import Any

import httpx

from app.config import settings
from app.models import AppAlert, AppVitalsSnapshot, NotificationSettings, PlayPolicyAudit

COLOR_HEX_MAP = {
    "red": "#DC3545",
    "amber": "#E0861B",
    "blue": "#2563EB",
    "green": "#167956",
}


def classify_alert_risk(
    *,
    risk_score: int,
    verdict: str | None,
    score_delta: int = 0,
    has_critical_change: bool = False,
    has_high_or_med_change: bool = False,
    is_small_metadata_change: bool = False,
) -> tuple[str, str]:
    """Return (risk_level, color) tuple for consistent risk-wise notifications."""
    if has_critical_change or verdict == "BLOCK_UPLOAD" or risk_score >= 50 or score_delta >= 20:
        return "high", "red"
    if score_delta < 0 and risk_score < 50:
        return "safe", "green"
    if has_high_or_med_change or score_delta > 0 or verdict == "REVIEW_REQUIRED" or risk_score >= 15:
        return "medium", "amber"
    if is_small_metadata_change:
        return "low", "blue"
    return "safe", "green"


def snapshot_from_orm_audit(audit: PlayPolicyAudit | None) -> dict[str, Any] | None:
    """Deserialize ORM PlayPolicyAudit row into comparable dictionary."""
    if audit is None:
        return None
    return {
        "audited_version_code": audit.audited_version_code,
        "verdict": audit.verdict,
        "risk_score": audit.risk_score,
        "tracks": json.loads(audit.tracks_json) if audit.tracks_json else [],
        "listing_summary": json.loads(audit.listing_json) if audit.listing_json else {},
        "summary": json.loads(audit.summary_json) if audit.summary_json else {},
        "findings": json.loads(audit.findings_json) if audit.findings_json else [],
    }


def snapshot_from_orm_vitals(snapshot: AppVitalsSnapshot | None) -> dict[str, Any] | None:
    """Convert ORM AppVitalsSnapshot row into comparable dictionary."""
    if snapshot is None:
        return None
    return {
        "crash_rate": snapshot.crash_rate,
        "crash_rate_7d": snapshot.crash_rate_7d,
        "anr_rate": snapshot.anr_rate,
        "anr_rate_7d": snapshot.anr_rate_7d,
        "distinct_users": snapshot.distinct_users,
        "open_error_issues": snapshot.open_error_issues,
    }


def _track_signature(tracks: list[dict[str, Any]]) -> dict[str, tuple[str, tuple[str, ...], float | None, tuple[str, ...]]]:
    sig: dict[str, tuple[str, tuple[str, ...], float | None, tuple[str, ...]]] = {}
    for t in tracks or []:
        tname = str(t.get("track") or "")
        sig[tname] = (
            str(t.get("status") or ""),
            tuple(str(v) for v in (t.get("version_codes") or [])),
            t.get("user_fraction"),
            tuple(str(n) for n in (t.get("release_notes") or [])),
        )
    return sig


def detect_audit_changes(
    prev: dict[str, Any] | None,
    curr: dict[str, Any],
    *,
    app_name: str,
    package_name: str,
    notify_on_small_changes: bool = True,
) -> dict[str, Any] | None:
    """Compare previous vs current Play Console audit snapshot and describe every change."""
    curr_score = int(curr.get("risk_score") or 0)
    curr_verdict = str(curr.get("verdict") or "PASS")
    curr_vc = curr.get("audited_version_code")

    if prev is None:
        risk_level, color = classify_alert_risk(
            risk_score=curr_score,
            verdict=curr_verdict,
            has_critical_change=curr_verdict == "BLOCK_UPLOAD",
            has_high_or_med_change=curr_verdict == "REVIEW_REQUIRED",
        )
        return {
            "package_name": package_name,
            "app_name": app_name,
            "risk_level": risk_level,
            "color": color,
            "change_type": "initial_scan",
            "title": f"{app_name}: First scan complete (Risk {curr_score}/100)",
            "message": f"Play Console scan finished with Risk Score {curr_score}/100 ({curr_verdict}).",
            "details": [f"Build versionCode: {curr_vc or 'none'}"],
            "risk_score": curr_score,
            "score_delta": 0,
        }

    changes: list[str] = []
    has_critical_change = False
    has_high_or_med_change = False
    primary_type = "small_change"

    prev_vc = prev.get("audited_version_code")
    if prev_vc != curr_vc:
        changes.append(f"New build versionCode: {prev_vc or 'none'} → {curr_vc or 'none'}")
        primary_type = "build_changed"

    prev_tracks = _track_signature(prev.get("tracks") or [])
    curr_tracks = _track_signature(curr.get("tracks") or [])
    if prev_tracks != curr_tracks:
        for tname in sorted(set(prev_tracks) | set(curr_tracks)):
            if tname not in prev_tracks:
                changes.append(f"Release track added: {tname} ({curr_tracks[tname][0]})")
            elif tname not in curr_tracks:
                changes.append(f"Release track removed: {tname}")
            elif prev_tracks[tname] != curr_tracks[tname]:
                p_st, p_vc, p_uf, p_rn = prev_tracks[tname]
                c_st, c_vc, c_uf, c_rn = curr_tracks[tname]
                if p_st != c_st:
                    changes.append(f"Track '{tname}' status: {p_st} → {c_st}")
                if p_vc != c_vc:
                    changes.append(f"Track '{tname}' versionCodes: {list(p_vc)} → {list(c_vc)}")
                if p_uf != c_uf:
                    changes.append(f"Track '{tname}' rollout fraction: {p_uf} → {c_uf}")
                if p_rn != c_rn:
                    changes.append(f"Track '{tname}' release notes updated")
        if primary_type == "small_change":
            primary_type = "track_changed"

    prev_listing = prev.get("listing_summary") or {}
    curr_listing = curr.get("listing_summary") or {}
    for field, label in (
        ("title", "Store title"),
        ("short_description", "Short description"),
        ("full_description", "Full description"),
        ("contact_email", "Support email"),
        ("contact_website", "Support website"),
        ("languages", "Store languages"),
    ):
        if prev_listing.get(field) != curr_listing.get(field):
            changes.append(f"{label} updated")

    prev_ca = prev_listing.get("country_availability") or {}
    curr_ca = curr_listing.get("country_availability") or {}
    if (
        prev_ca.get("country_count") != curr_ca.get("country_count")
        or prev_ca.get("rest_of_world") != curr_ca.get("rest_of_world")
        or set(prev_ca.get("countries") or []) != set(curr_ca.get("countries") or [])
    ):
        prev_set = {str(c) for c in (prev_ca.get("countries") or [])}
        curr_set = {str(c) for c in (curr_ca.get("countries") or [])}
        added = sorted(curr_set - prev_set)
        removed = sorted(prev_set - curr_set)
        if removed:
            changes.append(f"Countries removed ({len(removed)}): {', '.join(removed[:8])}")
        if added:
            changes.append(f"Countries added ({len(added)}): {', '.join(added[:8])}")
            has_high_or_med_change = True
        if prev_ca.get("rest_of_world") != curr_ca.get("rest_of_world"):
            changes.append(
                f"Rest of World: {'On' if prev_ca.get('rest_of_world') else 'Off'} → {'On' if curr_ca.get('rest_of_world') else 'Off'}"
            )
        if not removed and not added and prev_ca.get("country_count") != curr_ca.get("country_count"):
            changes.append(f"Target country count: {prev_ca.get('country_count')} → {curr_ca.get('country_count')}")
        if primary_type == "small_change":
            primary_type = "country_changed"

    prev_ps = prev_listing.get("public_store") or {}
    curr_ps = curr_listing.get("public_store") or {}
    if (
        prev_ps.get("public_live") != curr_ps.get("public_live")
        or prev_ps.get("content_rating") != curr_ps.get("content_rating")
        or prev_ps.get("age_descriptors") != curr_ps.get("age_descriptors")
        or prev_ps.get("contains_ads") != curr_ps.get("contains_ads")
    ):
        changes.append(
            f"Public Store rating/status changed: {curr_ps.get('content_rating') or ('Live' if curr_ps.get('public_live') else 'Private')}"
        )

    prev_findings = {str(f.get("rule_id")): f for f in (prev.get("findings") or []) if f.get("rule_id")}
    curr_findings = {str(f.get("rule_id")): f for f in (curr.get("findings") or []) if f.get("rule_id")}
    for rid, item in curr_findings.items():
        if rid not in prev_findings:
            sev = str(item.get("severity") or "INFO")
            changes.append(f"New issue [{sev}]: {item.get('title')}")
            if sev == "CRITICAL":
                has_critical_change = True
            elif sev in ("HIGH", "MEDIUM"):
                has_high_or_med_change = True
            primary_type = "risk_changed"
        elif prev_findings[rid].get("severity") != item.get("severity"):
            changes.append(
                f"Severity changed for {item.get('title')}: {prev_findings[rid].get('severity')} → {item.get('severity')}"
            )
            primary_type = "risk_changed"

    for rid, item in prev_findings.items():
        if rid not in curr_findings:
            changes.append(f"Resolved: {item.get('title')}")
            if primary_type == "small_change":
                primary_type = "issue_resolved"

    prev_summary = prev.get("summary") or {}
    curr_summary = curr.get("summary") or {}
    prev_perms = set(prev_summary.get("permissions") or [])
    curr_perms = set(curr_summary.get("permissions") or [])
    if prev_perms != curr_perms:
        added_p = sorted(p.split(".")[-1] for p in (curr_perms - prev_perms))
        removed_p = sorted(p.split(".")[-1] for p in (prev_perms - curr_perms))
        if added_p:
            changes.append(f"Permissions added: {', '.join(added_p[:5])}")
        if removed_p:
            changes.append(f"Permissions removed: {', '.join(removed_p[:5])}")

    prev_sdks = set(prev_summary.get("detected_sdks") or [])
    curr_sdks = set(curr_summary.get("detected_sdks") or [])
    if prev_sdks != curr_sdks:
        changes.append(f"Detected SDKs updated: {', '.join(sorted(curr_sdks)) or 'None'}")

    prev_reviews = prev_summary.get("reviews") or []
    curr_reviews = curr_summary.get("reviews") or []
    if prev_reviews != curr_reviews and curr_reviews:
        top_rev = curr_reviews[0]
        changes.append(f"New/updated review ({top_rev.get('rating', '?')}★) by {top_rev.get('author', 'User')}")

    prev_score = int(prev.get("risk_score") or 0)
    score_delta = curr_score - prev_score
    if score_delta != 0:
        changes.insert(0, f"Risk Score changed: {prev_score} → {curr_score} ({score_delta:+d})")
        primary_type = "risk_changed"
    elif prev.get("verdict") != curr_verdict:
        changes.insert(0, f"Status changed: {prev.get('verdict')} → {curr_verdict}")
        primary_type = "risk_changed"

    if not changes:
        return None

    is_major = (
        score_delta != 0
        or has_critical_change
        or has_high_or_med_change
        or prev_vc != curr_vc
        or prev_tracks != curr_tracks
    )
    if not notify_on_small_changes and not is_major:
        return None

    risk_level, color = classify_alert_risk(
        risk_score=curr_score,
        verdict=curr_verdict,
        score_delta=score_delta,
        has_critical_change=has_critical_change,
        has_high_or_med_change=has_high_or_med_change,
        is_small_metadata_change=not is_major,
    )

    if score_delta > 0:
        title = f"{app_name}: Risk increased {prev_score} → {curr_score}/100"
    elif score_delta < 0:
        title = f"{app_name}: Risk dropped {prev_score} → {curr_score}/100"
    elif len(changes) == 1:
        title = f"{app_name}: {changes[0]}"
    else:
        title = f"{app_name}: {len(changes)} change(s) detected"

    return {
        "package_name": package_name,
        "app_name": app_name,
        "risk_level": risk_level,
        "color": color,
        "change_type": primary_type,
        "title": title[:250],
        "message": " | ".join(changes[:4]),
        "details": changes,
        "risk_score": curr_score,
        "score_delta": score_delta,
    }


def detect_vitals_changes(
    prev: dict[str, Any] | None,
    curr: dict[str, Any],
    *,
    app_name: str,
    package_name: str,
    current_risk_score: int,
    notify_on_small_changes: bool = True,
) -> dict[str, Any] | None:
    """Detect changes in crash/ANR rates or open Play Developer Reporting error issues."""
    if prev is None:
        return None

    changes: list[str] = []
    has_critical = False
    has_med = False

    prev_crash = prev.get("crash_rate")
    curr_crash = curr.get("crash_rate")
    if prev_crash is not None and curr_crash is not None and abs(curr_crash - prev_crash) >= 0.0005:
        changes.append(f"Crash rate: {prev_crash * 100:.2f}% → {curr_crash * 100:.2f}%")
        if curr_crash > prev_crash and curr_crash >= 0.01:
            has_critical = True
        elif curr_crash > prev_crash:
            has_med = True

    prev_anr = prev.get("anr_rate")
    curr_anr = curr.get("anr_rate")
    if prev_anr is not None and curr_anr is not None and abs(curr_anr - prev_anr) >= 0.0005:
        changes.append(f"ANR rate: {prev_anr * 100:.2f}% → {curr_anr * 100:.2f}%")
        if curr_anr > prev_anr:
            has_med = True

    prev_err = int(prev.get("open_error_issues") or 0)
    curr_err = int(curr.get("open_error_issues") or 0)
    if prev_err != curr_err:
        changes.append(f"Open error issues: {prev_err} → {curr_err}")
        if curr_err > prev_err:
            has_med = True

    if not changes:
        return None

    if not notify_on_small_changes and not has_critical and not has_med:
        return None

    risk_level, color = classify_alert_risk(
        risk_score=current_risk_score,
        verdict=None,
        has_critical_change=has_critical,
        has_high_or_med_change=has_med,
        is_small_metadata_change=not (has_critical or has_med),
    )
    return {
        "package_name": package_name,
        "app_name": app_name,
        "risk_level": risk_level,
        "color": color,
        "change_type": "vitals_changed",
        "title": f"{app_name}: App vitals changed",
        "message": " | ".join(changes),
        "details": changes,
        "risk_score": current_risk_score,
        "score_delta": 0,
    }


def _send_macos_banner(title: str, subtitle: str, message: str) -> None:
    """Show a native macOS Notification Center banner without shell interpolation."""
    if sys.platform != "darwin" or not settings.enable_mac_desktop_notify:
        return
    osa = Path("/usr/bin/osascript")
    if not osa.exists():
        return
    script = "on run argv\ndisplay notification (item 3 of argv) with title (item 1 of argv) subtitle (item 2 of argv)\nend run"
    try:
        subprocess.run(
            [str(osa), "-e", script, title[:80], subtitle[:80], message[:200]],
            timeout=3,
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except OSError:
        pass


def _send_webhook(webhook_url: str, alert: AppAlert) -> None:
    """Send a risk-colored webhook payload compatible with Slack, Discord, and generic JSON listeners."""
    hex_color = COLOR_HEX_MAP.get(alert.color, "#2563EB")
    payload = {
        "app_name": alert.app_name,
        "package_name": alert.package_name,
        "risk_level": alert.risk_level,
        "color": alert.color,
        "color_hex": hex_color,
        "risk_score": alert.risk_score,
        "score_delta": alert.score_delta,
        "title": alert.title,
        "message": alert.message,
        "text": f"[{alert.risk_level.upper()}] {alert.title} — {alert.message}",
        "attachments": [{"color": hex_color, "title": alert.title, "text": alert.message}],
        "embeds": [{"title": alert.title, "description": alert.message, "color": int(hex_color.lstrip("#"), 16)}],
    }
    try:
        with httpx.Client(timeout=4.0) as client:
            client.post(webhook_url, json=payload)
    except httpx.HTTPError:
        pass


def dispatch_direct_notifications(alerts: list[AppAlert], cfg: NotificationSettings) -> None:
    """Deliver newly created alerts via configured macOS desktop banner and optional webhook."""
    for alert in alerts:
        if cfg.mac_desktop_alerts:
            badge = {
                "red": "HIGH RISK",
                "amber": "MEDIUM RISK",
                "blue": "SMALL CHANGE",
                "green": "SAFE",
            }.get(alert.color, alert.risk_level.upper())
            _send_macos_banner(f"PlayGuard · {badge}", alert.title, alert.message)
        if cfg.webhook_url and cfg.webhook_url.strip():
            _send_webhook(cfg.webhook_url.strip(), alert)
