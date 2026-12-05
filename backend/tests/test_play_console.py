from datetime import date
import io
import json
import os
from pathlib import Path
import stat
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from fastapi.testclient import TestClient
import httpx
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

BACKEND_ROOT = Path(__file__).resolve().parent.parent
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.alerts import detect_audit_changes, detect_vitals_changes
from app.apk_auditor import (
    build_compliance_clues,
    compute_verdict_and_score,
    evaluate_permissions_and_listing,
    inspect_apk_file,
    parse_axml_manifest,
)
from app.config import settings
from app.database import Base, get_db
from app.main import app
from app.play_console import (
    PlayConsoleApiError,
    PlayConsoleConfigError,
    fetch_app_vitals,
    fetch_full_store_listing,
    parse_service_account_json,
    resolve_credentials_path,
    save_service_account_json,
    update_store_listing_and_commit,
    verify_and_list_apps,
    verify_play_console_app_and_policy,
)


VALID_SA = {
    "type": "service_account",
    "project_id": "playguard-test-proj",
    "private_key_id": "key-123",
    "private_key": "-----BEGIN PRIVATE KEY-----\nFAKEKEYFORUNITTEST\n-----END PRIVATE KEY-----\n",
    "client_email": "playguard-reader@playguard-test-proj.iam.gserviceaccount.com",
    "client_id": "1234567890",
    "token_uri": "https://oauth2.googleapis.com/token",
}


def _build_test_axml(
    *,
    package: str = "com.parmar.alpha",
    version_code: int = 5,
    version_name: str = "1.0.5",
    min_sdk: int = 24,
    target_sdk: int = 31,
    debuggable: bool = True,
    permissions: tuple[str, ...] = ("android.permission.READ_SMS",),
) -> bytes:
    """Build a minimal valid Android binary AXML manifest buffer for unit tests."""
    strings: list[str] = []

    def sid(text: str) -> int:
        if text not in strings:
            strings.append(text)
        return strings.index(text)

    # Pre-register strings and build element chunks
    xml_chunks = bytearray()

    def start_elem(tag: str, attrs: list[tuple[int, str, int, int]]):
        # attrs: (ns_idx, attr_name, data_type, data_val)
        attr_bytes = bytearray()
        for ns_i, aname, dtype, dval in attrs:
            aname_i = sid(aname)
            raw_i = dval if dtype == 0x03 else -1
            attr_bytes += struct.pack("<iiiHBBI", ns_i, aname_i, raw_i, 8, 0, dtype, dval)
        ext = struct.pack("<iiHHHHHH", -1, sid(tag), 20, 20, len(attrs), 0, 0, 0) + attr_bytes
        total = 16 + len(ext)
        xml_chunks.extend(struct.pack("<HHIII", 0x0102, 16, total, 1, 0xFFFFFFFF))
        xml_chunks.extend(ext)

    def end_elem(tag: str):
        ext = struct.pack("<ii", -1, sid(tag))
        xml_chunks.extend(struct.pack("<HHIII", 0x0103, 16, 16 + len(ext), 1, 0xFFFFFFFF))
        xml_chunks.extend(ext)

    android_ns = sid("http://schemas.android.com/apk/res/android")
    start_elem(
        "manifest",
        [
            (-1, "package", 0x03, sid(package)),
            (android_ns, "versionCode", 0x10, version_code),
            (android_ns, "versionName", 0x03, sid(version_name)),
        ],
    )
    start_elem(
        "uses-sdk",
        [
            (android_ns, "minSdkVersion", 0x10, min_sdk),
            (android_ns, "targetSdkVersion", 0x10, target_sdk),
        ],
    )
    end_elem("uses-sdk")

    for perm in permissions:
        start_elem("uses-permission", [(android_ns, "name", 0x03, sid(perm))])
        end_elem("uses-permission")

    start_elem("application", [(android_ns, "debuggable", 0x12, 1 if debuggable else 0)])
    start_elem("activity", [(android_ns, "name", 0x03, sid(".MainActivity")), (android_ns, "exported", 0x12, 1)])
    start_elem("intent-filter", [])
    start_elem("action", [(android_ns, "name", 0x03, sid("android.intent.action.MAIN"))])
    end_elem("action")
    start_elem("category", [(android_ns, "name", 0x03, sid("android.intent.category.LAUNCHER"))])
    end_elem("category")
    end_elem("intent-filter")
    end_elem("activity")
    end_elem("application")
    end_elem("manifest")

    # Build UTF-8 string pool chunk
    offsets = []
    pool_data = bytearray()
    for s in strings:
        offsets.append(len(pool_data))
        raw = s.encode("utf-8")
        pool_data.append(len(s) & 0x7F)
        pool_data.append(len(raw) & 0x7F)
        pool_data.extend(raw)
        pool_data.append(0)
    while len(pool_data) % 4 != 0:
        pool_data.append(0)

    strings_start = 28 + len(strings) * 4
    pool_size = strings_start + len(pool_data)
    pool_chunk = bytearray(
        struct.pack("<HHIIIIII", 0x0001, 28, pool_size, len(strings), 0, 0x100, strings_start, 0)
    )
    for off in offsets:
        pool_chunk.extend(struct.pack("<I", off))
    pool_chunk.extend(pool_data)

    total_len = 8 + len(pool_chunk) + len(xml_chunks)
    return struct.pack("<HHI", 0x0003, 8, total_len) + bytes(pool_chunk) + bytes(xml_chunks)


def _build_test_apk_bytes(axml: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", axml)
        zf.writestr("classes.dex", b"dex\n035\x00Ldalvik/system/DexClassLoader;com/google/android/gms/adsAKIAIOSFODNN7EXAMPLE")
        zf.writestr("lib/armeabi-v7a/libnative.so", b"\x7fELF")
        zf.writestr("assets/hidden.apk", b"PK\x03\x04")
    return buf.getvalue()


class PlayConsoleClientTests(unittest.TestCase):
    def test_rejects_oauth_client_json(self):
        oauth_payload = json.dumps({"installed": {"client_id": "abc", "project_id": "p"}}).encode("utf-8")
        with self.assertRaises(PlayConsoleConfigError) as ctx:
            parse_service_account_json(oauth_payload)
        self.assertIn("OAuth Client ID", str(ctx.exception))

    def test_saves_and_prioritizes_fixed_env_json(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.object(settings, "secrets_dir", tmpdir):
                meta = save_service_account_json(json.dumps(VALID_SA).encode("utf-8"))
                self.assertEqual(meta["client_email"], VALID_SA["client_email"])
                saved_path = Path(tmpdir) / "play-console-service-account.json"
                self.assertEqual(stat.S_IMODE(os.stat(saved_path).st_mode), 0o600)

            fixed_path = Path(tmpdir) / "fixed-sa.json"
            fixed_path.write_text(json.dumps(VALID_SA), encoding="utf-8")
            with patch.object(settings, "google_play_service_account_file", str(fixed_path)):
                resolved, source = resolve_credentials_path()
                self.assertEqual(resolved, fixed_path)
                self.assertEqual(source, "env_file")

    def test_verify_paginates_apps_search(self):
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.params.get("pageToken") == "page2":
                return httpx.Response(
                    200,
                    json={"apps": [{"name": "apps/com.example.two", "packageName": "com.example.two", "displayName": "App Two"}]},
                )
            return httpx.Response(
                200,
                json={
                    "apps": [{"name": "apps/com.example.one", "packageName": "com.example.one", "displayName": "App One"}],
                    "nextPageToken": "page2",
                },
            )

        client = httpx.Client(transport=httpx.MockTransport(handler))
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.object(settings, "secrets_dir", tmpdir), patch.object(
                settings, "google_play_service_account_file", None
            ):
                save_service_account_json(json.dumps(VALID_SA).encode("utf-8"))
                res = verify_and_list_apps(client=client, token="fake-token")
                self.assertTrue(res["verified"])
                self.assertEqual(len(res["apps"]), 2)

    def test_verify_surfaces_androidpublisher_disabled_remediation(self):
        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                403,
                json={
                    "error": {
                        "code": 403,
                        "message": "Google Play Android Developer API has not been used in project 629149709398 before or it is disabled.",
                        "status": "PERMISSION_DENIED",
                        "details": [{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "SERVICE_DISABLED"}],
                    }
                },
            )

        client = httpx.Client(transport=httpx.MockTransport(handler))
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.object(settings, "secrets_dir", tmpdir), patch.object(
                settings, "google_play_service_account_file", None
            ):
                save_service_account_json(json.dumps(VALID_SA).encode("utf-8"))
                with self.assertRaises(PlayConsoleApiError) as ctx:
                    verify_play_console_app_and_policy("com.example.one", client=client, publisher_token="fake-token")
                self.assertIn("androidpublisher.googleapis.com", ctx.exception.remediation_hint or "")

    def test_fetch_app_vitals_adds_privacy_floor_note_for_10_users(self):
        def handler(request: httpx.Request) -> httpx.Response:
            url = str(request.url)
            if url.endswith("/crashRateMetricSet"):
                return httpx.Response(
                    200,
                    json={"freshnessInfo": {"freshnesses": [{"aggregationPeriod": "DAILY", "latestEndTime": {"year": 2026, "month": 12, "day": 1}}]}},
                )
            if url.endswith("/crashRateMetricSet:query"):
                return httpx.Response(
                    200,
                    json={
                        "rows": [
                            {
                                "startTime": {"year": 2026, "month": 11, "day": 30},
                                "metrics": [
                                    {"metric": "crashRate", "decimalValue": {"value": "0.0000"}},
                                    {"metric": "crashRate7dUserWeighted", "decimalValue": {"value": "0.0000"}},
                                    {"metric": "distinctUsers", "decimalValue": {"value": "10"}},
                                ],
                            }
                        ]
                    },
                )
            if url.endswith("/anrRateMetricSet"):
                return httpx.Response(404, json={"error": {"message": "Not found"}})
            if "/errorIssues:search" in url:
                return httpx.Response(200, json={})
            raise AssertionError(f"Unexpected URL: {url}")

        client = httpx.Client(transport=httpx.MockTransport(handler))
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.object(settings, "secrets_dir", tmpdir), patch.object(
                settings, "google_play_service_account_file", None
            ):
                save_service_account_json(json.dumps(VALID_SA).encode("utf-8"))
                vitals = fetch_app_vitals("com.example.one", client=client, token="fake-token")
                self.assertEqual(vitals["distinct_users"], 10)
                self.assertIn("10 or fewer daily users", vitals["note"] or "")


class ApkAuditorTests(unittest.TestCase):
    def test_axml_and_apk_inspection_detects_policy_and_security_blockers(self):
        axml = _build_test_axml(
            package="com.parmar.alpha",
            version_code=9,
            version_name="2.1.0",
            min_sdk=24,
            target_sdk=31,
            debuggable=True,
            permissions=("android.permission.READ_SMS", "android.permission.REQUEST_INSTALL_PACKAGES"),
        )
        parsed = parse_axml_manifest(axml)
        self.assertEqual(parsed["package_name"], "com.parmar.alpha")
        self.assertEqual(parsed["version_code"], "9")
        self.assertEqual(parsed["target_sdk"], 31)
        self.assertTrue(parsed["debuggable"])
        self.assertTrue(parsed["has_launcher"])
        self.assertEqual(
            parsed["permissions"],
            ["android.permission.READ_SMS", "android.permission.REQUEST_INSTALL_PACKAGES"],
        )

        apk_bytes = _build_test_apk_bytes(axml)
        with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as tf:
            tf.write(apk_bytes)
            apk_path = Path(tf.name)
        try:
            res = inspect_apk_file(apk_path, expected_package="com.parmar.alpha")
        finally:
            apk_path.unlink(missing_ok=True)

        findings = res["findings"]
        evaluate_permissions_and_listing(
            res["manifest"]["permissions"],
            [{"language": "en-US", "title": "Best #1 Free Casino", "shortDescription": "Guaranteed win", "fullDescription": "Real money slot"}],
            {"contactEmail": ""},
            [{"track": "internal", "releases": [{"status": "inProgress", "versionCodes": ["9"]}]}],
            findings,
        )
        verdict, _score, counts = compute_verdict_and_score(findings)
        self.assertEqual(verdict, "BLOCK_UPLOAD")
        self.assertGreater(counts["CRITICAL"], 0)
        rule_ids = {f["rule_id"] for f in findings}
        self.assertIn("MANIFEST_DEBUGGABLE", rule_ids)
        self.assertIn("TARGET_SDK_OUTDATED", rule_ids)
        self.assertIn("MISSING_64BIT_ABI", rule_ids)
        self.assertIn("HIDDEN_EXECUTABLE_ASSET", rule_ids)
        self.assertIn("DEX_DYNAMIC_LOADER", rule_ids)
        self.assertIn("DEX_AWS_OR_STRIPE_SECRET", rule_ids)
        self.assertIn("PERM_READ_SMS", rule_ids)
        self.assertIn("LISTING_MISSING_CONTACT_EMAIL", rule_ids)
        self.assertIn("LISTING_PROMO_OR_SPAM_TERMS", rule_ids)
        self.assertIn("POLICY_GAMBLING_LISTING", rule_ids)
        self.assertIn("AdMob / Google Mobile Ads", res["detected_sdks"])


class PlayConsoleEndpointTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        db_file = Path(self.tmpdir.name) / "test.db"
        self.engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
        self.TestingSession = sessionmaker(bind=self.engine, autoflush=False, autocommit=False)
        Base.metadata.create_all(bind=self.engine)
        self._mac_patch = patch.object(settings, "enable_mac_desktop_notify", False)
        self._mac_patch.start()

        def override_get_db():
            db = self.TestingSession()
            try:
                yield db
            finally:
                db.close()

        app.dependency_overrides[get_db] = override_get_db

    def tearDown(self):
        self._mac_patch.stop()
        app.dependency_overrides.clear()
        self.engine.dispose()
        self.tmpdir.cleanup()

    def test_fixed_key_auto_loads_apps_and_verify_policy_endpoint(self):
        fixed_key = Path(self.tmpdir.name) / "fixed-play-key.json"
        fixed_key.write_text(json.dumps(VALID_SA), encoding="utf-8")

        mock_verify_payload = {
            "verified": True,
            "client_email": VALID_SA["client_email"],
            "project_id": VALID_SA["project_id"],
            "apps": [{"name": "apps/com.parmar.alpha", "package_name": "com.parmar.alpha", "display_name": "Alpha"}],
            "message": "Verified Play Console connection (1 accessible app).",
        }

        axml = _build_test_axml(
            package="com.parmar.alpha",
            version_code=12,
            target_sdk=35,
            debuggable=False,
            permissions=("android.permission.INTERNET",),
        )
        clean_apk = io.BytesIO()
        with zipfile.ZipFile(clean_apk, "w") as zf:
            zf.writestr("AndroidManifest.xml", axml)
        clean_apk_bytes = clean_apk.getvalue()
        deleted_edits: list[str] = []

        def publisher_handler(request: httpx.Request) -> httpx.Response:
            host = request.url.host
            path = request.url.path
            if host == "play.google.com" and path == "/store/apps/details":
                return httpx.Response(
                    200,
                    text=(
                        '<script type="application/ld+json">'
                        '{"@type":"SoftwareApplication","contentRating":"Everyone","applicationCategory":"TOOLS"}'
                        "</script>"
                        '<img alt="Content rating" /> Everyone <span>Contains ads</span>'
                    ),
                )
            if request.method == "POST" and path.endswith("/edits"):
                return httpx.Response(200, json={"id": "edit-99"})
            if request.method == "GET" and path.endswith("/edits/edit-99/tracks"):
                return httpx.Response(
                    200,
                    json={"tracks": [{"track": "production", "releases": [{"status": "completed", "versionCodes": ["12"]}]}]},
                )
            if request.method == "GET" and path.endswith("/edits/edit-99/countryAvailability/production"):
                return httpx.Response(
                    200,
                    json={
                        "countries": [{"countryCode": "US"}, {"countryCode": "GB"}, {"countryCode": "DE"}],
                        "restOfWorld": False,
                    },
                )
            if request.method == "GET" and path.endswith("/edits/edit-99/details"):
                return httpx.Response(200, json={"defaultLanguage": "en-US", "contactEmail": "support@parmar.example"})
            if request.method == "GET" and path.endswith("/edits/edit-99/listings"):
                return httpx.Response(
                    200,
                    json={"listings": [{"language": "en-US", "title": "Alpha App", "shortDescription": "Utility app", "fullDescription": "Clean description"}]},
                )
            if request.method == "GET" and path.endswith("/edits/edit-99/bundles"):
                return httpx.Response(200, json={"bundles": [{"versionCode": 12}]})
            if request.method == "GET" and path.endswith("/edits/edit-99/apks"):
                return httpx.Response(200, json={"apks": []})
            if request.method == "GET" and path.endswith("/subscriptions"):
                return httpx.Response(200, json={"subscriptions": []})
            if request.method == "GET" and path.endswith("/reviews"):
                return httpx.Response(
                    200,
                    json={"reviews": [{"authorName": "Rohan", "comments": [{"userComment": {"starRating": 5, "text": "Great app!"}}]}]},
                )
            if request.method == "DELETE" and path.endswith("/edits/edit-99"):
                deleted_edits.append("edit-99")
                return httpx.Response(204)
            if request.method == "GET" and path.endswith("/generatedApks/12"):
                return httpx.Response(
                    200,
                    json={"generatedApks": [{"generatedUniversalApk": {"downloadId": "dl-12"}}]},
                )
            if request.method == "GET" and path.endswith("/downloads/dl-12:download"):
                return httpx.Response(200, content=clean_apk_bytes)
            raise AssertionError(f"Unexpected request: {request.method} {host}{path}")

        mock_client = httpx.Client(transport=httpx.MockTransport(publisher_handler))
        mock_vitals = {
            "crash_rate": 0.001,
            "crash_rate_7d": 0.002,
            "anr_rate": 0.0,
            "anr_rate_7d": 0.0,
            "distinct_users": 240,
            "open_error_issues": 0,
            "latest_freshness_date": "2026-12-01",
            "error_issues": [],
            "note": None,
        }
        with patch.object(settings, "google_play_service_account_file", str(fixed_key)), patch(
            "app.main.ensure_schema"
        ), patch("app.main.SessionLocal", side_effect=self.TestingSession), patch(
            "app.main.verify_and_list_apps", return_value=mock_verify_payload
        ):
            with TestClient(app) as client:
                apps_resp = client.get("/api/v1/apps")
                self.assertEqual(apps_resp.status_code, 200)
                app_id = apps_resp.json()[0]["id"]

                def run_mock_verify(pkg: str):
                    return verify_play_console_app_and_policy(
                        pkg, client=mock_client, publisher_token="fake-pub-token"
                    )

                with patch("app.main.verify_play_console_app_and_policy", side_effect=run_mock_verify), patch(
                    "app.main.fetch_app_vitals", return_value=mock_vitals
                ):
                    policy_resp = client.post(f"/api/v1/apps/{app_id}/full-check")
                    self.assertEqual(policy_resp.status_code, 200)
                    app_data = policy_resp.json()
                    self.assertEqual(app_data["status"], "policy_pass")
                    audit = app_data["latest_policy_audit"]
                    self.assertIsNotNone(audit)
                    self.assertEqual(audit["verdict"], "PASS")
                    self.assertTrue(audit["apk_inspected"])
                    self.assertEqual(audit["listing_summary"]["short_description"], "Utility app")
                    self.assertEqual(audit["listing_summary"]["country_availability"]["country_count"], 3)
                    self.assertIn("IN", audit["listing_summary"]["country_availability"]["regulated_excluded"])
                    self.assertEqual(audit["listing_summary"]["public_store"]["content_rating"], "Everyone")
                    self.assertTrue(audit["listing_summary"]["public_store"]["contains_ads"])
                    self.assertEqual(audit["summary"]["reviews"][0]["author"], "Rohan")
                    self.assertEqual(app_data["latest_vitals"]["distinct_users"], 240)
                    self.assertEqual(deleted_edits, ["edit-99"])

    def test_gambling_age_mismatch_and_real_money_payment_detection(self):
        findings: list[dict] = []
        evaluate_permissions_and_listing(
            ["android.permission.INTERNET"],
            [
                {
                    "language": "en-US",
                    "title": "Lucky Slots",
                    "shortDescription": "18+ social casino demo; no real money.",
                    "fullDescription": "Spin slots for virtual coins only.",
                }
            ],
            {"contactEmail": "dev@example.com"},
            [],
            findings,
            detected_sdks=["Paytm / PhonePe / UPI"],
            country_availability={
                "track": "beta",
                "country_count": 3,
                "rest_of_world": False,
                "countries": ["US", "AE", "SA"],
                "regulated_excluded": ["IN", "KR"],
            },
            public_store={
                "public_live": True,
                "content_rating": "Teen",
                "age_descriptors": ["Simulated Gambling"],
            },
            subscriptions_count=0,
        )
        by_id = {f["rule_id"]: f for f in findings}
        self.assertNotIn("POLICY_REAL_MONEY_PAYMENT_GAMBLING", by_id)
        self.assertIn("POLICY_PAYMENT_SDK_REVIEW", by_id)
        self.assertEqual(by_id["POLICY_PAYMENT_SDK_REVIEW"]["severity"], "INFO")
        self.assertIn("POLICY_AGE_RATING_MISMATCH", by_id)
        self.assertIn("POLICY_GAMBLING_LISTING", by_id)
        self.assertEqual(by_id["POLICY_GAMBLING_LISTING"]["severity"], "INFO")
        self.assertNotIn("United Arab Emirates", by_id["POLICY_GAMBLING_LISTING"]["evidence"] or "")
        clues = build_compliance_clues(
            "Lucky Slots 18+ social casino demo; no real money. Spin slots for virtual coins only.",
            detected_sdks=["Paytm / PhonePe / UPI"],
            country_availability={"countries": ["US", "AE", "SA"]},
            public_store={"public_live": True, "age_descriptors": ["Simulated Gambling"]},
        )
        self.assertEqual(clues["classification"], "simulated_gambling")
        self.assertEqual(clues["countries_to_remove"], [])

        cleared_findings: list[dict] = []
        evaluate_permissions_and_listing(
            ["android.permission.INTERNET"],
            [
                {
                    "language": "en-US",
                    "title": "Lucky Slots",
                    "shortDescription": "Social casino demo; no real money.",
                    "fullDescription": "Spin slots for virtual coins only.",
                }
            ],
            {"contactEmail": "dev@example.com"},
            [],
            cleared_findings,
            detected_sdks=["Firebase SDK"],
            country_availability={
                "track": "beta",
                "country_count": 3,
                "rest_of_world": False,
                "countries": ["US", "GB", "DE"],
                "regulated_excluded": ["IN", "KR"],
            },
            public_store={
                "public_live": True,
                "content_rating": "Teen",
                "age_descriptors": ["Simulated Gambling"],
            },
            subscriptions_count=0,
        )
        verdict, risk_score, _counts = compute_verdict_and_score(cleared_findings)
        self.assertEqual(verdict, "PASS")
        self.assertEqual(risk_score, 0)

    def test_ambiguous_game_words_do_not_trigger_country_removal(self):
        clues = build_compliance_clues(
            "Circus on the Stones. Match colorful stones, earn points, unlock levels, and enjoy a fun casual puzzle challenge.",
            detected_sdks=["Firebase SDK"],
            country_availability={
                "track": "production",
                "country_count": 170,
                "rest_of_world": True,
                "countries": ["US", "IN", "AE", "TR"],
            },
        )
        self.assertFalse(clues["is_real_money_signal"])
        self.assertEqual(clues["countries_to_remove"], [])
        self.assertEqual(clues["country_recommendation"], "no_automatic_country_removal")

        findings: list[dict] = []
        evaluate_permissions_and_listing(
            ["android.permission.INTERNET"],
            [
                {
                    "language": "en-US",
                    "title": "Circus on the Stones",
                    "shortDescription": "A casual puzzle adventure with colorful stones.",
                    "fullDescription": "Complete levels, collect virtual points, and play offline. No real money, cash prizes, wagers, or withdrawals.",
                }
            ],
            {"contactEmail": "dev@example.com"},
            [],
            findings,
            detected_sdks=["Firebase SDK"],
            country_availability={
                "track": "production",
                "country_count": 170,
                "rest_of_world": True,
                "countries": ["US", "IN", "AE", "TR"],
            },
        )
        gambling_finding = next(item for item in findings if item["rule_id"] == "POLICY_GAMBLING_LISTING")
        self.assertEqual(gambling_finding["severity"], "INFO")
        self.assertNotIn("Remove countries", gambling_finding.get("evidence") or "")

    def test_explicit_real_money_context_requires_manual_review(self):
        clues = build_compliance_clues(
            "Play for real money, pay an entry fee, and cash out winnings.",
            country_availability={"countries": ["US", "IN", "AE"]},
        )
        self.assertTrue(clues["is_real_money_signal"])
        self.assertEqual(clues["countries_to_remove"], [])
        self.assertEqual(clues["country_recommendation"], "no_automatic_country_removal")
        rated = build_compliance_clues(
            "Play for real money, pay an entry fee, and cash out winnings.",
            country_availability={"countries": ["US", "IN", "AE"]},
            public_store={"public_live": True, "age_descriptors": ["Real-Money Gambling"]},
        )
        self.assertEqual(rated["country_recommendation"], "manual_country_review")
        self.assertIn("India", rated["countries_for_manual_review"])
        self.assertEqual(rated["countries_to_remove"], [])

    def test_change_alerts_risk_colors_and_settings_endpoints(self):
        base_audit = {
            "audited_version_code": "10",
            "verdict": "PASS",
            "risk_score": 0,
            "tracks": [{"track": "production", "status": "completed", "version_codes": ["10"], "release_notes": []}],
            "listing_summary": {
                "title": "Demo App",
                "short_description": "Old tagline",
                "country_availability": {"country_count": 170, "rest_of_world": False, "countries": ["US", "GB", "AE"]},
                "public_store": {"public_live": True, "content_rating": "Everyone", "age_descriptors": []},
            },
            "summary": {"permissions": ["android.permission.INTERNET"], "detected_sdks": [], "reviews": []},
            "findings": [],
        }
        small_edit = json.loads(json.dumps(base_audit))
        small_edit["listing_summary"]["short_description"] = "New tagline v2"
        small_alert = detect_audit_changes(
            base_audit, small_edit, app_name="Demo", package_name="com.demo.app", notify_on_small_changes=True
        )
        self.assertIsNotNone(small_alert)
        self.assertEqual(small_alert["color"], "blue")
        self.assertEqual(small_alert["risk_level"], "low")
        self.assertIn("Short description updated", small_alert["details"])

        risky = json.loads(json.dumps(base_audit))
        risky["verdict"] = "BLOCK_UPLOAD"
        risky["risk_score"] = 55
        risky["findings"] = [{"rule_id": "PERM_READ_SMS", "severity": "CRITICAL", "title": "Restricted permission: READ_SMS"}]
        high_alert = detect_audit_changes(base_audit, risky, app_name="Demo", package_name="com.demo.app")
        self.assertEqual(high_alert["color"], "red")
        self.assertEqual(high_alert["risk_level"], "high")

        improved = detect_audit_changes(risky, base_audit, app_name="Demo", package_name="com.demo.app")
        self.assertEqual(improved["color"], "green")
        self.assertEqual(improved["risk_level"], "safe")

        vitals_spike = detect_vitals_changes(
            {"crash_rate": 0.001, "anr_rate": 0.0, "open_error_issues": 0},
            {"crash_rate": 0.015, "anr_rate": 0.0, "open_error_issues": 2},
            app_name="Demo",
            package_name="com.demo.app",
            current_risk_score=10,
        )
        self.assertIsNotNone(vitals_spike)
        self.assertEqual(vitals_spike["color"], "red")

        with patch("app.main.ensure_schema"), patch("app.main.SessionLocal", side_effect=self.TestingSession), patch(
            "app.main.read_configured_metadata", return_value=(None, "none", None)
        ):
            with TestClient(app) as client:
                cfg_res = client.put(
                    "/api/v1/notification-settings",
                    json={"watch_interval_seconds": 45, "notify_on_small_changes": True, "webhook_url": ""},
                )
                self.assertEqual(cfg_res.status_code, 200)
                self.assertEqual(cfg_res.json()["watch_interval_seconds"], 45)

                test_res = client.post("/api/v1/alerts/test")
                self.assertEqual(test_res.status_code, 200)
                created = test_res.json()
                self.assertEqual({a["color"] for a in created}, {"red", "amber", "blue", "green"})

                list_res = client.get("/api/v1/alerts")
                self.assertEqual(len(list_res.json()), 4)
                first_id = created[0]["id"]
                poll_res = client.get(f"/api/v1/alerts?after_id={first_id}")
                self.assertEqual(len(poll_res.json()), 3)

                read_res = client.post("/api/v1/alerts/read-all")
                self.assertEqual(read_res.json()["marked_read"], 4)

    def test_store_listing_editor_and_commit_drops_risk(self):
        state = {
            "title": "Fruit Tower",
            "shortDescription": "18+ social casino style game.",
            "fullDescription": "Full long description preserved completely " * 25,
            "contactEmail": "dev@example.com",
        }
        committed_calls: list[dict] = []

        def handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            if request.method == "POST" and path.endswith("/edits"):
                return httpx.Response(200, json={"id": "edit-55"})
            if request.method == "GET" and path.endswith("/edits/edit-55/listings"):
                return httpx.Response(
                    200,
                    json={
                        "listings": [
                            {
                                "language": "en-US",
                                "title": state["title"],
                                "shortDescription": state["shortDescription"],
                                "fullDescription": state["fullDescription"],
                            }
                        ]
                    },
                )
            if request.method == "GET" and path.endswith("/edits/edit-55/details"):
                return httpx.Response(200, json={"defaultLanguage": "en-US", "contactEmail": state["contactEmail"]})
            if request.method == "PATCH" and path.endswith("/edits/edit-55/listings/en-US"):
                body = json.loads(request.content)
                state["title"] = body["title"]
                state["shortDescription"] = body["shortDescription"]
                state["fullDescription"] = body["fullDescription"]
                return httpx.Response(200, json=body)
            if request.method == "PATCH" and path.endswith("/edits/edit-55/details"):
                body = json.loads(request.content)
                if "contactEmail" in body:
                    state["contactEmail"] = body["contactEmail"]
                return httpx.Response(200, json=body)
            if request.method == "POST" and path.endswith("/edits/edit-55:validate"):
                return httpx.Response(200, json={"id": "edit-55"})
            if request.method == "POST" and path.endswith("/edits/edit-55:commit"):
                committed_calls.append(dict(request.url.params))
                return httpx.Response(200, json={"id": "edit-55"})
            if request.method == "DELETE" and path.endswith("/edits/edit-55"):
                return httpx.Response(204)
            raise AssertionError(f"Unexpected request: {request.method} {path}")

        mock_client = httpx.Client(transport=httpx.MockTransport(handler))
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.object(settings, "secrets_dir", tmpdir), patch.object(
                settings, "google_play_service_account_file", None
            ):
                save_service_account_json(json.dumps(VALID_SA).encode("utf-8"))
                fetched = fetch_full_store_listing("com.demo.tower", client=mock_client, publisher_token="tok")
                self.assertEqual(len(fetched["full_description"]), len(state["fullDescription"]))

                updated = update_store_listing_and_commit(
                    "com.demo.tower",
                    language="en-US",
                    title="Fruit Tower",
                    short_description="Fun fruit stacking puzzle.",
                    full_description="Stack fruits and beat levels.",
                    contact_email="dev@example.com",
                    changes_not_sent_for_review=True,
                    client=mock_client,
                    publisher_token="tok",
                )
                self.assertEqual(updated["short_description"], "Fun fruit stacking puzzle.")
                self.assertEqual(committed_calls[0]["changesNotSentForReview"], "true")

        # Also test FastAPI endpoint updating DB + generating green risk-drop alert
        with patch("app.main.ensure_schema"), patch("app.main.SessionLocal", side_effect=self.TestingSession), patch(
            "app.main.read_configured_metadata", return_value=(None, "none", None)
        ):
            with TestClient(app) as client:
                created = client.post("/api/v1/apps", json={"package_name": "com.demo.tower", "display_name": "Fruit Tower"}).json()
                app_id = created["id"]
                with patch("app.main.fetch_full_store_listing", return_value=fetched):
                    get_res = client.get(f"/api/v1/apps/{app_id}/store-listing")
                    self.assertEqual(get_res.status_code, 200)
                    self.assertEqual(get_res.json()["language"], "en-US")

                clean_report = {
                    "audited_version_code": "5",
                    "apk_inspected": True,
                    "tracks": [],
                    "listing_summary": {
                        "title": "Fruit Tower",
                        "short_description": "Fun fruit stacking puzzle.",
                        "full_description": "Stack fruits and beat levels.",
                        "default_language": "en-US",
                        "contact_email": "dev@example.com",
                        "contact_website": None,
                        "languages": ["en-US"],
                    },
                    "summary": {
                        "version_name": "1.0.5",
                        "min_sdk": 24,
                        "target_sdk": 35,
                        "permissions": ["android.permission.INTERNET"],
                        "sensitive_permissions": [],
                        "abis": ["arm64-v8a"],
                        "certificates": [],
                        "detected_sdks": [],
                        "reviews": [],
                    },
                    "findings": [],
                    "verdict": "PASS",
                    "risk_score": 0,
                    "critical_count": 0,
                    "high_count": 0,
                    "medium_count": 0,
                    "low_count": 0,
                    "publisher_note": None,
                }
                with patch("app.main.update_store_listing_and_commit", return_value={}), patch(
                    "app.main._run_smart_policy_probe", return_value=clean_report
                ):
                    put_res = client.put(
                        f"/api/v1/apps/{app_id}/store-listing",
                        json={
                            "language": "en-US",
                            "title": "Fruit Tower",
                            "short_description": "Fun fruit stacking puzzle.",
                            "full_description": "Stack fruits and beat levels.",
                            "contact_email": "dev@example.com",
                            "changes_not_sent_for_review": True,
                        },
                    )
                    self.assertEqual(put_res.status_code, 200)
                    self.assertEqual(put_res.json()["latest_policy_audit"]["verdict"], "PASS")
                    self.assertEqual(put_res.json()["latest_policy_audit"]["risk_score"], 0)

    def test_public_store_enrichment_and_reports_csv_dashboard(self):
        from app.play_console import _parse_public_store_html
        from app.play_reports import sync_gcs_bucket_reports

        html = """
        <html><head>
        <script type="application/ld+json">
        {"@type": "SoftwareApplication", "contentRating": "Everyone", "applicationCategory": "GAME_PUZZLE",
         "image": "https://play-lh.googleusercontent.com/icon123",
         "author": {"name": "Parmar Studio"},
         "aggregateRating": {"ratingValue": "4.6", "ratingCount": "1240"}}
        </script></head>
        <body><div>10K+</div><div>Downloads</div></body></html>
        """
        parsed_html = _parse_public_store_html(html)
        self.assertEqual(parsed_html["downloads_badge"], "10K+")
        self.assertEqual(parsed_html["rating_value"], 4.6)
        self.assertEqual(parsed_html["rating_count"], 1240)
        self.assertEqual(parsed_html["icon_url"], "https://play-lh.googleusercontent.com/icon123")
        self.assertEqual(parsed_html["developer_name"], "Parmar Studio")

        with patch("app.main.ensure_schema"), patch("app.main.SessionLocal", side_effect=self.TestingSession), patch(
            "app.main.read_configured_metadata", return_value=(None, "none", None)
        ):
            with TestClient(app) as client:
                create_res = client.post(
                    "/api/v1/apps",
                    json={"package_name": "com.example.growth", "display_name": "Growth App"},
                )
                self.assertEqual(create_res.status_code, 201)
                app_id = create_res.json()["id"]

                # Simulate Google Play UTF-16 overview CSV
                overview_csv = (
                    "Date,Package Name,Daily Device Installs,Daily Device Uninstalls,Daily Device Upgrades,"
                    "Active Device Installs,Install events,Update events,Uninstall events,Daily User Installs,Daily User Uninstalls\n"
                    "2026-11-30,com.example.growth,80,5,12,410,95,12,6,75,4\n"
                    "2026-12-01,com.example.growth,110,8,20,490,125,20,8,100,6\n"
                ).encode("utf-16")
                up1 = client.post(
                    "/api/v1/reports/upload-csv",
                    files={"file": ("installs_com.example.growth_202612_overview.csv", overview_csv, "text/csv")},
                )
                self.assertEqual(up1.status_code, 200)
                self.assertEqual(up1.json()["report_kind"], "overview")
                self.assertEqual(up1.json()["rows_imported"], 2)

                # Simulate Google Play UTF-8 country CSV
                country_csv = (
                    "Date,Package Name,Country,Daily Device Installs,Daily User Installs,Active Device Installs,Install events\n"
                    "2026-12-01,com.example.growth,IN,70,65,300,80\n"
                    "2026-12-01,com.example.growth,US,40,35,190,45\n"
                ).encode("utf-8")
                up2 = client.post(
                    "/api/v1/reports/upload-csv",
                    files={"file": ("installs_com.example.growth_202612_country.csv", country_csv, "text/csv")},
                )
                self.assertEqual(up2.status_code, 200)
                self.assertEqual(up2.json()["report_kind"], "country")

                dash = client.get("/api/v1/reports/dashboard?days=30")
                self.assertEqual(dash.status_code, 200)
                body = dash.json()
                self.assertTrue(body["totals"]["has_exact_stats"])
                self.assertEqual(body["totals"]["downloads_total"], 220)
                self.assertEqual(body["totals"]["new_users_total"], 175)
                self.assertEqual(body["totals"]["active_users_latest"], 490)
                self.assertEqual(body["totals"]["uninstalls_total"], 10)
                self.assertEqual(len(body["country_breakdown"]), 2)
                self.assertEqual(body["country_breakdown"][0]["country"], "India (IN)")

                csv_exp = client.get("/api/v1/reports/export.csv?days=30")
                self.assertEqual(csv_exp.status_code, 200)
                self.assertIn("Growth App", csv_exp.text)
                self.assertIn("2026-12-01", csv_exp.text)

                # Review reply test
                with patch(
                    "app.main.reply_to_review",
                    return_value={"review_id": "rev-99", "reply_text": "Thanks for playing!", "last_edited": None},
                ):
                    rep = client.post(
                        f"/api/v1/apps/{app_id}/reviews/rev-99/reply",
                        json={"reply_text": "Thanks for playing!"},
                    )
                    self.assertEqual(rep.status_code, 200)
                    self.assertEqual(rep.json()["reply_text"], "Thanks for playing!")

        # Test GCS bulk sync parsing with MockTransport
        month_tag = date.today().strftime("%Y%m")
        gcs_obj = f"stats/installs/installs_com.example.growth_{month_tag}_overview.csv"
        gcs_csv = (
            "Date,Package Name,Daily Device Installs,Active Device Installs,Install events,Daily User Installs,Daily User Uninstalls\n"
            f"{date.today().isoformat()},com.example.growth,50,250,60,48,2\n"
        ).encode("utf-16")

        def gcs_handler(request: httpx.Request) -> httpx.Response:
            if request.url.path.endswith("/o") and request.url.params.get("prefix") == "stats/installs/":
                return httpx.Response(200, json={"items": [{"name": gcs_obj}]})
            if request.url.path.endswith("/o"):
                return httpx.Response(200, json={"items": []})
            if gcs_obj.replace("/", "%2F") in str(request.url):
                return httpx.Response(200, content=gcs_csv)
            return httpx.Response(404)

        with self.TestingSession() as db_sess:
            from app.models import Application

            apps = list(db_sess.scalars(select(Application)).all())
            gcs_res = sync_gcs_bucket_reports(
                db_sess,
                apps,
                "gs://pubsite_prod_rev_1234567890",
                client=httpx.Client(transport=httpx.MockTransport(gcs_handler)),
                token="tok",
            )
            self.assertEqual(gcs_res["bucket_id"], "pubsite_prod_rev_1234567890")
            self.assertEqual(gcs_res["files_synced"], 1)
            self.assertEqual(gcs_res["rows_saved"], 1)


if __name__ == "__main__":
    unittest.main()
