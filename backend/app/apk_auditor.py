from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import re
import struct
from typing import Any
import zipfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import pkcs7

MAX_APK_UNCOMPRESSED_BYTES = 350 * 1024 * 1024  # 350 MB safety cap
MAX_APK_FILES = 15000
MAX_DEX_SCAN_BYTES = 64 * 1024 * 1024

SEVERITY_WEIGHTS = {"CRITICAL": 35, "HIGH": 20, "MEDIUM": 10, "LOW": 3, "INFO": 0}


@dataclass(frozen=True)
class BytePatternRule:
    """Declarative static binary/DEX byte inspection rule."""

    rule_id: str
    severity: str
    category: str
    title: str
    pattern: re.Pattern[bytes]
    description: str
    remediation: str


RESTRICTED_PERMISSIONS: dict[str, tuple[str, str, str, str, str]] = {
    "READ_SMS": (
        "CRITICAL",
        "Restricted SMS/Call Log Policy",
        "Restricted permission: READ_SMS",
        "Google Play bans apps requesting READ_SMS unless the app is the default SMS handler with an approved declaration.",
        "Remove READ_SMS or switch to the SMS Retriever / SMS User Consent API before production review.",
    ),
    "RECEIVE_SMS": (
        "CRITICAL",
        "Restricted SMS/Call Log Policy",
        "Restricted permission: RECEIVE_SMS",
        "RECEIVE_SMS triggers Google Play SMS/Call Log policy rejection unless explicitly exempted.",
        "Remove RECEIVE_SMS and use Google Play Services SMS User Consent API.",
    ),
    "SEND_SMS": (
        "CRITICAL",
        "Restricted SMS/Call Log Policy",
        "Restricted permission: SEND_SMS",
        "SEND_SMS requires an approved Play Console Permissions Declaration and is rejected for general apps.",
        "Remove SEND_SMS and use an ACTION_SENDTO intent instead.",
    ),
    "READ_CALL_LOG": (
        "CRITICAL",
        "Restricted SMS/Call Log Policy",
        "Restricted permission: READ_CALL_LOG",
        "Google Play strictly prohibits READ_CALL_LOG outside default Phone/Caller ID applications.",
        "Remove READ_CALL_LOG before submitting to Play Store review.",
    ),
    "WRITE_CALL_LOG": (
        "CRITICAL",
        "Restricted SMS/Call Log Policy",
        "Restricted permission: WRITE_CALL_LOG",
        "WRITE_CALL_LOG is prohibited outside approved default dialer apps.",
        "Remove WRITE_CALL_LOG.",
    ),
    "PROCESS_OUTGOING_CALLS": (
        "CRITICAL",
        "Restricted SMS/Call Log Policy",
        "Restricted permission: PROCESS_OUTGOING_CALLS",
        "Triggers automatic Play Console Call Log policy rejection.",
        "Remove PROCESS_OUTGOING_CALLS.",
    ),
    "REQUEST_INSTALL_PACKAGES": (
        "CRITICAL",
        "Malware & Dropper Policy",
        "Restricted permission: REQUEST_INSTALL_PACKAGES",
        "REQUEST_INSTALL_PACKAGES enables APK sideloading and triggers Device & Network Abuse rejections unless the app's core purpose is a file/device manager.",
        "Remove REQUEST_INSTALL_PACKAGES.",
    ),
    "BIND_ACCESSIBILITY_SERVICE": (
        "CRITICAL",
        "Accessibility API Policy",
        "Accessibility Service usage declared",
        "Google Play rejects AccessibilityService apps unless accessibility is the primary user-facing purpose with an approved declaration.",
        "Remove the AccessibilityService unless officially approved.",
    ),
    "BIND_DEVICE_ADMIN": (
        "HIGH",
        "Device Admin Policy",
        "Device Administrator permission declared",
        "Device Admin receivers require enterprise justification and prominent disclosure.",
        "Remove BIND_DEVICE_ADMIN if not building an enterprise MDM app.",
    ),
    "QUERY_ALL_PACKAGES": (
        "HIGH",
        "Package Visibility Policy",
        "Broad package visibility: QUERY_ALL_PACKAGES",
        "QUERY_ALL_PACKAGES requires Play Console declaration approval and is rejected if narrower <queries> intents work.",
        "Replace QUERY_ALL_PACKAGES with specific <queries> entries.",
    ),
    "MANAGE_EXTERNAL_STORAGE": (
        "HIGH",
        "All Files Access Policy",
        "Restricted storage permission: MANAGE_EXTERNAL_STORAGE",
        "Rejected unless the app's core purpose is a file manager, backup tool, or antivirus.",
        "Use Scoped Storage (MediaStore / Photo Picker / SAF) instead.",
    ),
    "ACCESS_BACKGROUND_LOCATION": (
        "HIGH",
        "Location Policy",
        "Background location permission: ACCESS_BACKGROUND_LOCATION",
        "Requires prominent in-app disclosure, privacy policy entry, and Play Console approval.",
        "Drop background location unless continuous tracking is essential and disclosed.",
    ),
    "SYSTEM_ALERT_WINDOW": (
        "HIGH",
        "Overlay & Ad Fraud Policy",
        "Draw over other apps: SYSTEM_ALERT_WINDOW",
        "Overlay permissions are closely reviewed for deceptive UI, tapjacking, or out-of-context ads.",
        "Remove SYSTEM_ALERT_WINDOW unless floating overlays are essential to core functionality.",
    ),
    "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS": (
        "MEDIUM",
        "Power Policy",
        "Battery optimization exemption requested",
        "Restricted by Google Play to eligible messaging/health/automation categories.",
        "Remove if standard WorkManager or FCM handles background tasks.",
    ),
    "AD_ID": (
        "INFO",
        "Advertising & Families Policy",
        "Advertising ID permission (com.google.android.gms.permission.AD_ID)",
        "Requires matching Advertising ID & Data Safety declarations in Play Console (prohibited in Families-only apps).",
        "Confirm App Content → Advertising ID matches this build.",
    ),
}

SENSITIVE_USER_PERMISSIONS = {
    "ACCESS_FINE_LOCATION",
    "ACCESS_COARSE_LOCATION",
    "CAMERA",
    "RECORD_AUDIO",
    "READ_CONTACTS",
    "WRITE_CONTACTS",
    "READ_CALENDAR",
    "READ_PHONE_STATE",
    "READ_PHONE_NUMBERS",
    "READ_MEDIA_IMAGES",
    "READ_MEDIA_VIDEO",
    "READ_MEDIA_AUDIO",
    "READ_EXTERNAL_STORAGE",
    "WRITE_EXTERNAL_STORAGE",
    "POST_NOTIFICATIONS",
}

DEX_RISK_RULES: tuple[BytePatternRule, ...] = (
    BytePatternRule(
        rule_id="DEX_DYNAMIC_LOADER",
        severity="MEDIUM",
        category="Code & SDK Review",
        title="Dynamic code loader (DexClassLoader) found inside app binary",
        pattern=re.compile(rb"(Ldalvik/system/DexClassLoader;|Ldalvik/system/InMemoryDexClassLoader;)"),
        description="Note: Google Mobile Ads / Play Services and Expo often include DexClassLoader internally. Only illegal if your own app downloads external APKs or code at runtime.",
        remediation="Confirm your developer did not add custom code-downloading logic outside Google Play.",
    ),
    BytePatternRule(
        rule_id="DEX_SSL_TRUST_ALL",
        severity="HIGH",
        category="Play Security Rejection",
        title="Insecure SSL certificate bypass found in app code",
        pattern=re.compile(rb"(ALLOW_ALL_HOSTNAME_VERIFIER|AllowAllHostnameVerifier|TrustAllCerts)"),
        description="Bypassing HTTPS/TLS certificate checks causes Google Play security rejections.",
        remediation="Use standard HTTPS certificate verification.",
    ),
    BytePatternRule(
        rule_id="DEX_SU_OR_EXEC",
        severity="MEDIUM",
        category="Code & SDK Review",
        title="Root check string (/system/bin/su or /system/xbin/su) found",
        pattern=re.compile(rb"(/system/bin/su|/system/xbin/su)"),
        description="Often used by security/ad SDKs to check if a phone is rooted, or by unsafe apps running root commands.",
        remediation="Verify this is only a passive root check inside a standard SDK and not running shell commands.",
    ),
    BytePatternRule(
        rule_id="DEX_PRIVATE_KEY_LEAK",
        severity="CRITICAL",
        category="Leaked Credentials",
        title="Private key material embedded in compiled binary",
        pattern=re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        description="Private keys bundled into the compiled APK can be extracted by anyone.",
        remediation="Remove the private key immediately, rotate it, and keep secrets server-side.",
    ),
    BytePatternRule(
        rule_id="DEX_AWS_OR_STRIPE_SECRET",
        severity="CRITICAL",
        category="Leaked Credentials",
        title="Hardcoded AWS or Stripe live secret key in compiled binary",
        pattern=re.compile(rb"(AKIA[0-9A-Z]{16}|[sr]k_live_[0-9a-zA-Z]{16,})"),
        description="Production API secret keys are hardcoded inside the compiled app.",
        remediation="Rotate the exposed secret key and move privileged API calls to your backend.",
    ),
)

DEX_SDK_MARKERS: dict[str, tuple[bytes, str]] = {
    "AdMob / Google Mobile Ads": (rb"com/google/android/gms/ads", "Declare 'Contains ads' & Advertising ID in Play Console."),
    "Firebase SDK": (rb"com/google/firebase", "Ensure Firebase data collection matches Play Console Data Safety."),
    "Google Play Billing": (rb"com/android/billingclient", "Verify Play Billing compliance for digital purchases."),
    "Meta / Facebook SDK": (rb"com/facebook/(appevents|FacebookSdk)", "Declare Meta SDK data sharing in Play Console Data Safety."),
    "Unity Ads / AppLovin / IronSource": (rb"(com/unity3d/ads|com/applovin|com/ironsource)", "Verify third-party ad SDK compliance with Families & Data Safety policies."),
    "Razorpay / Cashfree / Stripe": (rb"(com/razorpay|com/cashfree|com/stripe/android)", "Ensure payment SDKs comply with Play Payments policy."),
    "Paytm / PhonePe / UPI": (rb"(com/paytm|com/phonepe|upi://pay)", "External UPI/wallet SDKs require Play Payments & Real-Money Gambling compliance."),
}

LISTING_SPAM_PATTERN = re.compile(
    r"\b(guaranteed\s+win|100%\s+free|instant\s+cash|instant\s+loan|real\s+money\s+earn|hack|cheat|mod\s+apk|crack|#1\s+best)\b",
    re.IGNORECASE,
)

GAMBLING_CONTENT_PATTERN = re.compile(
    r"\b(real[\s_-]?money|cash[\s_-]?out|withdraw|slot(?:s)?|casino|roulette|teen[\s_-]?patti|"
    r"rummy|poker|bingo|lottery|sports[\s_-]?(?:book|betting)|betting|wagering|jackpot)\b",
    re.IGNORECASE,
)

SIMULATED_GAMBLING_PATTERN = re.compile(
    r"\b(social[\s_-]?casino|simulated[\s_-]?gambling|(?:no|not|without)\s+real[\s_-]?money|"
    r"(?:no|not|without)\s+cash\s+(?:prizes?|rewards?|payouts?)|(?:no|not|without)\s+(?:wagering|betting)|"
    r"for\s+entertainment\s+only|virtual\s+coins?|in[\s_-]?game\s+points?)\b",
    re.IGNORECASE,
)

# These are deliberately contextual. A standalone "deposit", "withdraw", "win",
# "reward", or "jackpot" can describe ordinary game/UI language and must not
# cause country-removal advice. This pattern only accepts explicit money/value
# language or a money transaction paired with a financial object.
REAL_MONEY_CONTENT_PATTERN = re.compile(
    r"\b(?:real[\s_-]?money|real[\s_-]?world\s+(?:money|value)|"
    r"cash[\s_-]?(?:out|prize|reward|rewards|winnings?|payouts?)|"
    r"(?:withdraw(?:al)?|cash[\s_-]?out|payout|wager(?:ed|ing)?|stake(?:d|s)?|bet(?:ting)?|deposit)"
    r"\s+(?:real[\s_-]?)?(?:money|cash|funds|winnings?|prizes?|payouts?|payment|wallet|currency)|"
    r"(?:money|cash|funds|winnings?|prizes?|payouts?|payment|wallet|currency)\s+"
    r"(?:withdraw(?:al)?|cash[\s_-]?out|payout|wager(?:ed|ing)?|stake(?:d|s)?|bet(?:ting)?|deposit)|"
    r"entry\s+fee|buy[\s_-]?in|monetary\s+prize|prize\s+money|"
    r"paid\s+(?:entry|tournament|contest)|cash\s+reward(?:s)?)\b",
    re.IGNORECASE,
)

LISTING_AGE_18_PATTERN = re.compile(
    r"(?<!\d)(?:18|21)\+|adults?\s*only\b",
    re.IGNORECASE,
)

REAL_MONEY_PAYMENT_SDKS = {"Razorpay / Cashfree / Stripe", "Paytm / PhonePe / UPI"}

GAMBLING_RESTRICTED_COUNTRIES: dict[str, str] = {
    "IN": "India",
    "KR": "South Korea",
    "AE": "United Arab Emirates",
    "SA": "Saudi Arabia",
    "QA": "Qatar",
    "KW": "Kuwait",
    "BH": "Bahrain",
    "OM": "Oman",
    "IR": "Iran",
    "ID": "Indonesia",
    "MY": "Malaysia",
    "SG": "Singapore",
    "TH": "Thailand",
    "VN": "Vietnam",
    "CN": "China",
    "PK": "Pakistan",
    "BD": "Bangladesh",
    "TR": "Türkiye",
}

LOAN_CONTENT_PATTERN = re.compile(
    r"\b(instant[\s_-]?loan|personal[\s_-]?loan|payday[\s_-]?loan|loan[\s_-]?approval|credit[\s_-]?line)\b",
    re.IGNORECASE,
)


def _add_finding(
    findings: list[dict[str, Any]],
    *,
    rule_id: str,
    severity: str,
    category: str,
    title: str,
    description: str,
    remediation: str,
    location: str | None = None,
    evidence: str | None = None,
) -> None:
    findings.append(
        {
            "rule_id": rule_id,
            "severity": severity,
            "category": category,
            "title": title,
            "description": description,
            "remediation": remediation,
            "file_path": location,
            "evidence": evidence,
        }
    )


def _read_utf8_len(data: bytes, offset: int) -> tuple[int, int]:
    first = data[offset]
    if first & 0x80:
        second = data[offset + 1]
        return ((first & 0x7F) << 8) | second, offset + 2
    return first, offset + 1


def _read_utf16_len(data: bytes, offset: int) -> tuple[int, int]:
    first = struct.unpack_from("<H", data, offset)[0]
    if first & 0x8000:
        second = struct.unpack_from("<H", data, offset + 2)[0]
        return ((first & 0x7FFF) << 16) | second, offset + 4
    return first, offset + 2


def _parse_string_pool(data: bytes, chunk_start: int, chunk_size: int) -> list[str]:
    string_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from(
        "<IIIII", data, chunk_start + 8
    )
    is_utf8 = bool(flags & 0x100)
    offsets_base = chunk_start + 28
    strings_abs_base = chunk_start + strings_start
    result: list[str] = []

    for i in range(string_count):
        rel_off = struct.unpack_from("<I", data, offsets_base + i * 4)[0]
        pos = strings_abs_base + rel_off
        if pos >= chunk_start + chunk_size:
            result.append("")
            continue
        if is_utf8:
            _, pos = _read_utf8_len(data, pos)
            byte_len, pos = _read_utf8_len(data, pos)
            raw = data[pos : pos + byte_len]
            result.append(raw.decode("utf-8", errors="replace"))
        else:
            char_len, pos = _read_utf16_len(data, pos)
            raw = data[pos : pos + char_len * 2]
            result.append(raw.decode("utf-16-le", errors="replace"))
    return result


def parse_axml_manifest(data: bytes) -> dict[str, Any]:
    """Parse Android binary AndroidManifest.xml (AXML) without external tools."""
    if len(data) < 8:
        raise ValueError("AndroidManifest.xml is too small to be valid AXML.")

    file_type, header_size, total_size = struct.unpack_from("<HHI", data, 0)
    if file_type != 0x0003:
        raise ValueError(f"Unsupported AndroidManifest.xml format (chunk type 0x{file_type:04x}).")

    strings: list[str] = []
    pos = header_size
    end_limit = min(total_size, len(data))

    manifest_meta: dict[str, Any] = {
        "package_name": None,
        "version_code": None,
        "version_name": None,
        "min_sdk": None,
        "target_sdk": None,
        "debuggable": False,
        "test_only": False,
        "uses_cleartext_traffic": False,
        "allow_backup": False,
        "permissions": [],
        "has_launcher": False,
        "unprotected_exported": [],
        "accessibility_services": [],
    }

    current_component: dict[str, Any] | None = None
    in_intent_filter = False
    filter_actions: set[str] = set()
    filter_categories: set[str] = set()

    def _str_at(idx: int) -> str | None:
        if 0 <= idx < len(strings):
            return strings[idx]
        return None

    while pos + 8 <= end_limit:
        chunk_type, chunk_header_size, chunk_size = struct.unpack_from("<HHI", data, pos)
        if chunk_size < 8 or pos + chunk_size > len(data):
            break

        if chunk_type == 0x0001:  # RES_STRING_POOL_TYPE
            strings = _parse_string_pool(data, pos, chunk_size)
        elif chunk_type == 0x0102:  # RES_XML_START_ELEMENT_TYPE
            ext_off = pos + chunk_header_size
            if ext_off + 20 <= pos + chunk_size:
                _ns_idx, name_idx, attr_start, attr_size, attr_count, *_ = struct.unpack_from(
                    "<iiHHHHHH", data, ext_off
                )
                tag_name = _str_at(name_idx) or ""
                attrs: dict[str, Any] = {}
                attr_pos = ext_off + attr_start
                for _ in range(attr_count):
                    if attr_pos + 20 > pos + chunk_size:
                        break
                    _ans, aname_idx, raw_val_idx, _vsize, _res0, data_type, val_data = struct.unpack_from(
                        "<iiiHBBI", data, attr_pos
                    )
                    attr_name = _str_at(aname_idx)
                    if attr_name:
                        if data_type == 0x03:  # STRING
                            attrs[attr_name] = _str_at(val_data) or _str_at(raw_val_idx) or ""
                        elif data_type == 0x12:  # BOOLEAN
                            attrs[attr_name] = val_data != 0
                        elif data_type in (0x10, 0x11):  # INT_DEC / INT_HEX
                            attrs[attr_name] = struct.unpack("<i", struct.pack("<I", val_data))[0]
                        elif raw_val_idx >= 0:
                            attrs[attr_name] = _str_at(raw_val_idx)
                    attr_pos += max(attr_size, 20)

                if tag_name == "manifest":
                    manifest_meta["package_name"] = attrs.get("package") or manifest_meta["package_name"]
                    if attrs.get("versionCode") is not None:
                        manifest_meta["version_code"] = str(attrs["versionCode"])
                    if attrs.get("versionName") is not None:
                        manifest_meta["version_name"] = str(attrs["versionName"])
                elif tag_name == "uses-sdk":
                    if isinstance(attrs.get("minSdkVersion"), int):
                        manifest_meta["min_sdk"] = attrs["minSdkVersion"]
                    if isinstance(attrs.get("targetSdkVersion"), int):
                        manifest_meta["target_sdk"] = attrs["targetSdkVersion"]
                elif tag_name in ("uses-permission", "uses-permission-sdk-23"):
                    perm = attrs.get("name")
                    if isinstance(perm, str) and perm and perm not in manifest_meta["permissions"]:
                        manifest_meta["permissions"].append(perm)
                elif tag_name == "application":
                    manifest_meta["debuggable"] = bool(attrs.get("debuggable", False))
                    manifest_meta["test_only"] = bool(attrs.get("testOnly", False))
                    manifest_meta["uses_cleartext_traffic"] = bool(attrs.get("usesCleartextTraffic", False))
                    manifest_meta["allow_backup"] = bool(attrs.get("allowBackup", False))
                elif tag_name in ("activity", "activity-alias", "service", "receiver", "provider"):
                    comp_name = str(attrs.get("name") or tag_name)
                    exported = bool(attrs.get("exported", False))
                    perm_guard = attrs.get("permission")
                    if tag_name == "service" and perm_guard == "android.permission.BIND_ACCESSIBILITY_SERVICE":
                        manifest_meta["accessibility_services"].append(comp_name)
                    current_component = {
                        "tag": tag_name,
                        "name": comp_name,
                        "exported": exported,
                        "permission": perm_guard,
                        "is_launcher": False,
                    }
                elif tag_name == "intent-filter" and current_component is not None:
                    in_intent_filter = True
                    filter_actions = set()
                    filter_categories = set()
                elif tag_name == "action" and in_intent_filter and attrs.get("name"):
                    filter_actions.add(str(attrs["name"]))
                elif tag_name == "category" and in_intent_filter and attrs.get("name"):
                    filter_categories.add(str(attrs["name"]))

        elif chunk_type == 0x0103:  # RES_XML_END_ELEMENT_TYPE
            ext_off = pos + chunk_header_size
            if ext_off + 8 <= pos + chunk_size:
                _ns_idx, name_idx = struct.unpack_from("<ii", data, ext_off)
                end_tag = _str_at(name_idx) or ""
                if end_tag == "intent-filter" and in_intent_filter:
                    if (
                        "android.intent.action.MAIN" in filter_actions
                        and "android.intent.category.LAUNCHER" in filter_categories
                        and current_component is not None
                    ):
                        manifest_meta["has_launcher"] = True
                        current_component["is_launcher"] = True
                    in_intent_filter = False
                elif end_tag in ("activity", "activity-alias", "service", "receiver", "provider") and current_component is not None:
                    if (
                        current_component["exported"]
                        and not current_component["is_launcher"]
                        and not current_component["permission"]
                    ):
                        manifest_meta["unprotected_exported"].append(
                            f"{current_component['tag']}:{current_component['name']}"
                        )
                    current_component = None

        pos += chunk_size

    return manifest_meta


def _inspect_apk_certificates(
    zf: zipfile.ZipFile,
    cert_entries: list[str],
    findings: list[dict[str, Any]],
) -> list[dict[str, str]]:
    certs_info: list[dict[str, str]] = []
    now = datetime.now(timezone.utc)

    for entry_name in cert_entries[:3]:
        try:
            raw_sig = zf.read(entry_name)
            parsed_certs = pkcs7.load_der_pkcs7_certificates(raw_sig)
        except Exception:
            continue

        for cert in parsed_certs:
            if not isinstance(cert, x509.Certificate):
                continue
            subject = cert.subject.rfc4514_string()
            issuer = cert.issuer.rfc4514_string()
            sha256 = cert.fingerprint(hashes.SHA256()).hex(":").upper()
            certs_info.append(
                {
                    "file": entry_name,
                    "subject": subject,
                    "issuer": issuer,
                    "sha256": sha256,
                    "expires_at": cert.not_valid_after_utc.isoformat(),
                }
            )
            if "Android Debug" in subject or "Android Debug" in issuer:
                _add_finding(
                    findings,
                    rule_id="APK_DEBUG_CERTIFICATE",
                    severity="CRITICAL",
                    category="Signing & Release Safety",
                    title="APK signed with Android Debug certificate",
                    description="Google Play Console rejects builds signed with a debug certificate.",
                    remediation="Sign the release AAB/APK with your release upload keystore.",
                    location=entry_name,
                    evidence=subject,
                )
            if cert.not_valid_after_utc < now:
                _add_finding(
                    findings,
                    rule_id="APK_EXPIRED_CERTIFICATE",
                    severity="CRITICAL",
                    category="Signing & Release Safety",
                    title="APK signing certificate is expired",
                    description="Expired certificates fail verification during Play Store release review.",
                    remediation="Rotate or re-sign with a valid Play App Signing upload key.",
                    location=entry_name,
                    evidence=cert.not_valid_after_utc.isoformat(),
                )
    return certs_info


def inspect_apk_file(apk_path: Path, expected_package: str | None = None) -> dict[str, Any]:
    """Statically inspect an APK downloaded from Play Console without executing any code."""
    findings: list[dict[str, Any]] = []
    detected_sdks: set[str] = set()
    manifest: dict[str, Any] = {
        "package_name": None,
        "version_code": None,
        "version_name": None,
        "min_sdk": None,
        "target_sdk": None,
        "permissions": [],
    }
    abis: set[str] = set()
    certs_info: list[dict[str, str]] = []
    dex_hits_seen: set[str] = set()

    with zipfile.ZipFile(apk_path, "r") as zf:
        infos = zf.infolist()
        if len(infos) > MAX_APK_FILES:
            raise ValueError("APK contains too many archive entries to inspect safely.")
        total_uncompressed = sum(info.file_size for info in infos)
        if total_uncompressed > MAX_APK_UNCOMPRESSED_BYTES:
            raise ValueError("APK uncompressed size exceeds 350 MB inspection safety limit.")

        cert_entries: list[str] = []
        for info in infos:
            name = info.filename
            lower = name.lower()

            if name.startswith("lib/") and name.count("/") >= 2:
                abis.add(name.split("/")[1])

            if name.startswith("META-INF/") and lower.endswith((".rsa", ".dsa", ".ec")):
                cert_entries.append(name)

            if (name.startswith("assets/") or name.startswith("res/raw/")) and lower.endswith(
                (".apk", ".dex", ".jar", ".sh", ".bat", ".exe")
            ):
                _add_finding(
                    findings,
                    rule_id="HIDDEN_EXECUTABLE_ASSET",
                    severity="CRITICAL",
                    category="Device & Network Abuse",
                    title=f"Hidden executable/archive inside Play APK assets ({name})",
                    description="Shipping .apk, .dex, .jar, or executable scripts inside assets/ or res/raw/ triggers Google Play Malware / Device & Network Abuse bans.",
                    remediation="Remove dynamic/hidden binaries from assets/ and res/raw/ before submitting to review.",
                    location=name,
                )

            if name.startswith("assets/") and "service_account" in lower and lower.endswith(".json"):
                _add_finding(
                    findings,
                    rule_id="SERVICE_ACCOUNT_IN_ASSETS",
                    severity="CRITICAL",
                    category="Leaked Credentials",
                    title=f"Service account JSON inside APK assets ({name})",
                    description="Credentials bundled inside the APK can be extracted by anyone.",
                    remediation="Remove the JSON key from assets and rotate it immediately.",
                    location=name,
                )

            if re.fullmatch(r"classes\d*\.dex", name) and info.file_size <= MAX_DEX_SCAN_BYTES:
                dex_bytes = zf.read(name)
                for rule in DEX_RISK_RULES:
                    if rule.rule_id in dex_hits_seen:
                        continue
                    m = rule.pattern.search(dex_bytes)
                    if m:
                        dex_hits_seen.add(rule.rule_id)
                        _add_finding(
                            findings,
                            rule_id=rule.rule_id,
                            severity=rule.severity,
                            category=rule.category,
                            title=rule.title,
                            description=rule.description,
                            remediation=rule.remediation,
                            location=name,
                            evidence=m.group(0).decode("utf-8", errors="replace")[:80],
                        )
                for sdk_name, (sdk_marker, _) in DEX_SDK_MARKERS.items():
                    if re.search(sdk_marker, dex_bytes):
                        detected_sdks.add(sdk_name)

        if "AndroidManifest.xml" in zf.namelist():
            axml_bytes = zf.read("AndroidManifest.xml")
            manifest = parse_axml_manifest(axml_bytes)

            if expected_package and manifest["package_name"] and manifest["package_name"] != expected_package:
                _add_finding(
                    findings,
                    rule_id="PACKAGE_NAME_MISMATCH",
                    severity="CRITICAL",
                    category="Release Integrity",
                    title=f"APK package '{manifest['package_name']}' != '{expected_package}'",
                    description="Manifest package name does not match the Play Console listing.",
                    remediation="Rebuild with the matching applicationId.",
                    location="AndroidManifest.xml",
                )

            if manifest["debuggable"]:
                _add_finding(
                    findings,
                    rule_id="MANIFEST_DEBUGGABLE",
                    severity="CRITICAL",
                    category="Play Store Technical Gate",
                    title="android:debuggable='true' in Play APK manifest",
                    description="Google Play Console rejects debuggable builds.",
                    remediation="Build a release bundle with debuggable disabled.",
                    location="AndroidManifest.xml",
                )

            if manifest["test_only"]:
                _add_finding(
                    findings,
                    rule_id="MANIFEST_TEST_ONLY",
                    severity="CRITICAL",
                    category="Play Store Technical Gate",
                    title="android:testOnly='true' in Play APK manifest",
                    description="Google Play Console rejects testOnly APKs.",
                    remediation="Remove testOnly from the manifest.",
                    location="AndroidManifest.xml",
                )

            if manifest["uses_cleartext_traffic"]:
                _add_finding(
                    findings,
                    rule_id="MANIFEST_CLEARTEXT_TRAFFIC",
                    severity="HIGH",
                    category="Network Security",
                    title="android:usesCleartextTraffic='true' enabled in APK",
                    description="Allows unencrypted HTTP traffic app-wide, increasing MITM and Play security review rejection risk.",
                    remediation="Disable cleartext traffic and enforce HTTPS.",
                    location="AndroidManifest.xml",
                )

            if manifest["allow_backup"]:
                _add_finding(
                    findings,
                    rule_id="MANIFEST_ALLOW_BACKUP",
                    severity="LOW",
                    category="Data Protection",
                    title="android:allowBackup='true' enabled in APK",
                    description="App data can be backed up unless restricted via dataExtractionRules.",
                    remediation="Set allowBackup='false' or configure strict backup exclusion rules.",
                    location="AndroidManifest.xml",
                )

            for svc in manifest.get("accessibility_services", []):
                _add_finding(
                    findings,
                    rule_id="ACCESSIBILITY_SERVICE_DECLARED",
                    severity="CRITICAL",
                    category="Accessibility API Policy",
                    title=f"AccessibilityService declared ({svc})",
                    description="Google Play strictly audits AccessibilityService declarations and rejects non-accessibility uses.",
                    remediation="Remove the AccessibilityService unless approved by Google Play.",
                    location="AndroidManifest.xml",
                )

            if not manifest.get("has_launcher", True):
                _add_finding(
                    findings,
                    rule_id="NO_LAUNCHER_ACTIVITY",
                    severity="HIGH",
                    category="Deceptive Behavior Policy",
                    title="No MAIN/LAUNCHER activity declared in APK",
                    description="Apps without a launcher icon risk Deceptive / Hidden App rejection.",
                    remediation="Declare a MAIN/LAUNCHER activity.",
                    location="AndroidManifest.xml",
                )

            unprotected = manifest.get("unprotected_exported", [])
            if unprotected:
                _add_finding(
                    findings,
                    rule_id="UNPROTECTED_EXPORTED_COMPONENTS",
                    severity="MEDIUM",
                    category="Component Security",
                    title=f"{len(unprotected)} exported component(s) without permission guard",
                    description="Exported components without android:permission can be triggered by third-party apps.",
                    remediation="Set exported='false' or add android:permission.",
                    location="AndroidManifest.xml",
                    evidence=", ".join(unprotected[:5]),
                )

            target_sdk = manifest.get("target_sdk")
            if isinstance(target_sdk, int):
                if target_sdk < 34:
                    _add_finding(
                        findings,
                        rule_id="TARGET_SDK_OUTDATED",
                        severity="CRITICAL",
                        category="Play Store Technical Gate",
                        title=f"targetSdkVersion {target_sdk} is below Google Play minimum (34+)",
                        description="Google Play Console rejects builds targeting below API 34 (35 for latest requirements).",
                        remediation="Update targetSdkVersion to 35.",
                        location="AndroidManifest.xml",
                        evidence=f"targetSdk={target_sdk}",
                    )
                elif target_sdk == 34:
                    _add_finding(
                        findings,
                        rule_id="TARGET_SDK_UPGRADE_RECOMMENDED",
                        severity="LOW",
                        category="Play Store Technical Gate",
                        title="targetSdkVersion is 34 (API 35 recommended)",
                        description="New Play Store updates target Android 15 (API 35).",
                        remediation="Target API 35 in your next release.",
                        location="AndroidManifest.xml",
                    )

        if abis and ("armeabi-v7a" in abis or "x86" in abis) and "arm64-v8a" not in abis:
            _add_finding(
                findings,
                rule_id="MISSING_64BIT_ABI",
                severity="CRITICAL",
                category="Play Store Technical Gate",
                title="Missing 64-bit native library ABI (arm64-v8a)",
                description="Google Play rejects native apps lacking 64-bit arm64-v8a libraries.",
                remediation="Build with arm64-v8a included.",
                location="lib/",
                evidence=", ".join(sorted(abis)),
            )

        certs_info = _inspect_apk_certificates(zf, cert_entries, findings)

    return {
        "manifest": manifest,
        "abis": sorted(abis),
        "certificates": certs_info,
        "detected_sdks": sorted(detected_sdks),
        "findings": findings,
    }


def build_compliance_clues(
    listing_corpus: str,
    detected_sdks: list[str] | None = None,
    country_availability: dict[str, Any] | None = None,
    public_store: dict[str, Any] | None = None,
    subscriptions_count: int | None = None,
) -> dict[str, Any]:
    """Summarize verifiable simulated-vs-real-money, age rating, and country targeting clues."""
    sdks = detected_sdks or []
    corpus = listing_corpus or ""
    keywords = sorted({m.group(0).lower() for m in GAMBLING_CONTENT_PATTERN.finditer(corpus)})
    has_sim_disclaimer = bool(SIMULATED_GAMBLING_PATTERN.search(corpus))
    # Mask explicit simulated/no-real-money phrases before looking for real-money
    # evidence. This prevents "no real money" from being classified as real money.
    unmasked_real_money_corpus = SIMULATED_GAMBLING_PATTERN.sub(" ", corpus)
    real_money_keywords = sorted({m.group(0).lower() for m in REAL_MONEY_CONTENT_PATTERN.finditer(unmasked_real_money_corpus)})
    mentions_18_plus = bool(LISTING_AGE_18_PATTERN.search(listing_corpus or ""))
    real_money_sdks = [s for s in sdks if s in REAL_MONEY_PAYMENT_SDKS]
    has_play_billing = "Google Play Billing" in sdks

    public_live = bool((public_store or {}).get("public_live"))
    public_rating = (public_store or {}).get("content_rating")
    age_descriptors = list((public_store or {}).get("age_descriptors") or [])
    has_public_sim_gambling = any("simulated gambling" in d.lower() for d in age_descriptors)
    has_public_real_gambling = any("real" in d.lower() and "gambling" in d.lower() for d in age_descriptors)

    is_real_money_signal = bool(real_money_keywords or has_public_real_gambling)
    is_gambling_related = bool(keywords or has_public_sim_gambling or has_public_real_gambling)
    if not is_gambling_related:
        classification = "not_gambling"
    elif is_real_money_signal:
        classification = "real_money_signals"
    elif has_public_sim_gambling or has_sim_disclaimer:
        classification = "simulated_gambling"
    else:
        classification = "gambling_unclassified"

    if has_public_real_gambling or len(real_money_keywords) >= 2:
        detection_confidence = "high"
    elif real_money_keywords:
        detection_confidence = "medium"
    elif has_sim_disclaimer or has_public_sim_gambling:
        detection_confidence = "high"
    elif keywords:
        detection_confidence = "low"
    else:
        detection_confidence = "none"

    if is_real_money_signal:
        country_recommendation = "review_restricted_countries"
    else:
        country_recommendation = "no_automatic_country_removal"

    api_limitation_note: str | None = None
    if not public_live:
        api_limitation_note = (
            "Google Play API hides private Play Console Age Rating & App Content forms before an app goes live."
        )
    else:
        api_limitation_note = (
            "Public Play Store age rating fetched; double-check Play Console App Content declarations match."
        )

    ca_count = (country_availability or {}).get("country_count")
    ca_track = (country_availability or {}).get("track")
    ca_row = (country_availability or {}).get("rest_of_world")

    countries_to_remove: list[str] = []
    already_removed_countries: list[str] = []
    # The country-removal list is only valid for real-money evidence. A
    # simulated/social game may need age-rating or local classification review,
    # but this scan must not tell the developer to remove all these countries.
    if is_real_money_signal and country_availability:
        raw_codes = country_availability.get("countries")
        if isinstance(raw_codes, list):
            code_set = {str(c).upper() for c in raw_codes}
            for code, cname in GAMBLING_RESTRICTED_COUNTRIES.items():
                if code in code_set:
                    countries_to_remove.append(cname)
                else:
                    already_removed_countries.append(cname)
        else:
            for code in country_availability.get("regulated_excluded") or []:
                uc = str(code).upper()
                country_name = GAMBLING_RESTRICTED_COUNTRIES.get(uc)
                if country_name:
                    already_removed_countries.append(country_name)

    return {
        "is_gambling_related": is_gambling_related,
        "is_real_money_signal": is_real_money_signal,
        "gambling_keywords": keywords,
        "real_money_keywords": real_money_keywords,
        "has_simulated_disclaimer": has_sim_disclaimer,
        "mentions_18_plus": mentions_18_plus,
        "real_money_payment_sdks": real_money_sdks,
        "has_play_billing": has_play_billing,
        "subscriptions_count": subscriptions_count,
        "public_live": public_live,
        "public_content_rating": public_rating,
        "public_age_descriptors": age_descriptors,
        "country_count": ca_count,
        "country_track": ca_track,
        "rest_of_world": ca_row,
        "countries_to_remove": countries_to_remove,
        "already_removed_countries": already_removed_countries,
        "classification": classification,
        "detection_confidence": detection_confidence,
        "country_recommendation": country_recommendation,
        "api_limitation_note": api_limitation_note,
    }


def _evaluate_gambling_and_age(
    listing_corpus: str,
    findings: list[dict[str, Any]],
    detected_sdks: list[str] | None,
    country_availability: dict[str, Any] | None,
    public_store: dict[str, Any] | None,
    subscriptions_count: int | None,
) -> None:
    """Evaluate gambling, payment SDK, age rating, and country distribution evidence."""
    clues = build_compliance_clues(
        listing_corpus,
        detected_sdks=detected_sdks,
        country_availability=country_availability,
        public_store=public_store,
        subscriptions_count=subscriptions_count,
    )
    if not clues["is_gambling_related"]:
        return

    real_money_sdks: list[str] = clues["real_money_payment_sdks"]
    if real_money_sdks and clues["is_real_money_signal"]:
        _add_finding(
            findings,
            rule_id="POLICY_REAL_MONEY_PAYMENT_GAMBLING",
            severity="CRITICAL",
            category="Gambling & Payments",
            title="Casino/gambling app contains external payment or UPI SDK",
            description=(
                f"Found {', '.join(real_money_sdks)} inside the APK alongside gambling words in the Store listing."
            ),
            remediation="Remove external payment/UPI SDKs for a social casino game, or upload valid real-money gambling licenses in Play Console.",
            location="APK Code + Play Store Listing",
            evidence=", ".join(real_money_sdks),
        )
    elif real_money_sdks and clues["is_gambling_related"]:
        _add_finding(
            findings,
            rule_id="POLICY_PAYMENT_SDK_REVIEW",
            severity="INFO",
            category="Gambling & Payments",
            title="Payment SDK detected, but no unnegated real-money evidence was found",
            description=(
                f"Found {', '.join(real_money_sdks)} in a gambling-themed listing, but the listing also contains simulated/no-real-money wording."
            ),
            remediation="Confirm the SDK is not used for wagers, deposits, cash-out, or prizes of real-world value. No country removal is recommended by this scan alone.",
            location="APK Code + Play Store Listing",
            evidence=", ".join(real_money_sdks),
        )

    public_rating = clues["public_content_rating"]
    if clues["mentions_18_plus"] and public_rating in {"Everyone", "Everyone 10+", "Teen"}:
        _add_finding(
            findings,
            rule_id="POLICY_AGE_RATING_MISMATCH",
            severity="HIGH",
            category="Age Rating Mismatch",
            title=f"Store description says '18+' but Play Store Age Rating is '{public_rating}'",
            description=(
                f"Your Store listing mentions 18+ / Adults Only, while Google Play shows Age Rating '{public_rating}'."
            ),
            remediation="Either remove '18+' from your Store Short & Full Description in Play Console → Store listing, OR update Play Console → App content → Content ratings for an 18+ rating.",
            location="Play Console Store Listing & Content Rating",
            evidence=f"Store rating: {public_rating}",
        )

    to_remove: list[str] = clues["countries_to_remove"]
    rest_of_world = bool(clues["rest_of_world"])
    track_label = clues["country_track"] or "production/beta"
    has_sim_badge = any("simulated gambling" in d.lower() for d in clues["public_age_descriptors"])

    evidence_parts: list[str] = []
    if clues["gambling_keywords"]:
        evidence_parts.append(f"Listing words: {', '.join(clues['gambling_keywords'][:5])}")
    if to_remove:
        evidence_parts.append(f"Remove countries: {', '.join(to_remove)}")
    if clues["already_removed_countries"]:
        evidence_parts.append(f"Already excluded: {', '.join(clues['already_removed_countries'][:8])}")

    if real_money_sdks and clues["is_real_money_signal"]:
        severity = "HIGH"
        title = "Gambling listing + external payment SDK needs country & license review"
        description = f"APK contains {', '.join(real_money_sdks)} and targets {clues['country_count'] or '?'} countries."
        remediation = (
            f"Remove {', '.join(real_money_sdks)} if this is a free social game, or restrict Countries/regions strictly to countries where you hold a gambling license."
        )
    elif clues["classification"] == "simulated_gambling":
        severity = "INFO"
        title = "Simulated gambling detected — no automatic country removal"
        description = (
            "The listing appears to describe simulated/social gambling, but this scan found no unnegated real-money wording or public real-money rating."
        )
        remediation = (
            "Do not remove countries based on this scan alone. Confirm the Play Console Content Rating / IARC answers and check any local age-rating requirements for the countries you target."
        )
        evidence_parts.append("Simulated/no-real-money indicators found; no country list generated.")
    elif clues["is_real_money_signal"] and (to_remove or rest_of_world):
        severity = "HIGH"
        if to_remove:
            title = f"Remove {len(to_remove)} restricted countries for casino/slot apps"
            remove_text = ", ".join(to_remove)
            row_note = " Turn OFF 'Add new countries automatically (Rest of World)' as well." if rest_of_world else ""
            description = (
                f"Your store listing uses casino/slot words ({', '.join(clues['gambling_keywords'][:3])}), "
                f"and track '{track_label}' is still enabled in {len(to_remove)} strict anti-gambling/licensing countries ({clues['country_count']} total)."
            )
            remediation = (
                f"Go to Play Console → {track_label} track → Countries / regions and REMOVE: {remove_text}.{row_note} "
                "Or, if this is not a casino game, remove casino/slot words from your Store Description."
            )
        else:
            title = "Turn off 'Rest of World' for casino-themed app"
            description = "Automatic 'Rest of World' rollout can publish casino listings into restricted markets automatically."
            remediation = f"In Play Console → {track_label} track → Countries / regions, turn OFF 'Rest of World' coverage."
    elif not clues["is_real_money_signal"]:
        severity = "INFO"
        title = "Gambling-like wording found — no automatic country removal"
        description = (
            "The listing contains game or gambling-themed words, but this scan found no explicit real-money transaction evidence."
        )
        remediation = (
            "Do not disable countries based on isolated words such as jackpot, slot, reward, deposit, or withdraw. "
            "Confirm the app uses only virtual items or points; if it accepts real money, add clear payment/wagering evidence and complete the Play Console gambling declarations."
        )
        evidence_parts.append("No explicit real-money transaction evidence; country list not generated.")
    elif clues["public_live"] and has_sim_badge and clues["has_simulated_disclaimer"]:
        severity = "INFO"
        title = "Casino safeguards & restricted country exclusions look good"
        description = (
            f"All checked restricted countries are excluded ({clues['country_count']} countries allowed, Rest of World Off), "
            "0 external payment SDKs found, and Play Store declares 'Simulated Gambling'."
        )
        remediation = "No country changes needed; keep Play Console → App content → Gambling set to Simulated."
    else:
        severity = "LOW"
        title = "Restricted countries removed — confirm App Content form before launch"
        description = (
            f"APK has 0 external payment/UPI SDKs and restricted countries checked are excluded ({clues['country_count'] or '?'} allowed)."
        )
        remediation = (
            "Confirm Play Console → App content → Gambling is marked Simulated Gambling and IARC Age Rating is completed."
        )

    _add_finding(
        findings,
        rule_id="POLICY_GAMBLING_LISTING",
        severity=severity,
        category="Countries & Gambling Policy",
        title=title,
        description=description,
        remediation=remediation,
        location=f"Play Console → {track_label} → Countries / regions",
        evidence=" | ".join(evidence_parts) if evidence_parts else None,
    )


def evaluate_permissions_and_listing(
    permissions: list[str],
    listings: list[dict[str, Any]],
    details: dict[str, Any] | None,
    tracks: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    *,
    detected_sdks: list[str] | None = None,
    country_availability: dict[str, Any] | None = None,
    public_store: dict[str, Any] | None = None,
    subscriptions_count: int | None = None,
) -> list[str]:
    """Run Play policy checks on permissions, store listing metadata, and release tracks."""
    sensitive_found: list[str] = []
    for perm in permissions:
        short = perm.split(".")[-1]
        if short in RESTRICTED_PERMISSIONS:
            severity, category, title, desc, remediation = RESTRICTED_PERMISSIONS[short]
            _add_finding(
                findings,
                rule_id=f"PERM_{short}",
                severity=severity,
                category=category,
                title=title,
                description=desc,
                remediation=remediation,
                location="AndroidManifest.xml",
                evidence=perm,
            )
        if short in SENSITIVE_USER_PERMISSIONS:
            sensitive_found.append(short)

    if details is not None and not (details.get("contactEmail") or "").strip():
        _add_finding(
            findings,
            rule_id="LISTING_MISSING_CONTACT_EMAIL",
            severity="HIGH",
            category="Store Listing Policy",
            title="Play Console contact email is missing",
            description="Google Play requires a valid developer support email address on store details.",
            remediation="Set a support contact email under Play Console → Store settings.",
            location="Play Console Store Details",
        )

    listing_corpus_parts: list[str] = []
    for listing in listings:
        title = str(listing.get("title") or "")
        short_desc = str(listing.get("shortDescription") or "")
        full_desc = str(listing.get("fullDescription") or "")
        lang = str(listing.get("language") or "default")
        listing_corpus_parts.extend([title, short_desc, full_desc])

        spam_match = LISTING_SPAM_PATTERN.search(f"{title} {short_desc} {full_desc}")
        if spam_match:
            _add_finding(
                findings,
                rule_id="LISTING_PROMO_OR_SPAM_TERMS",
                severity="HIGH",
                category="Metadata & Store Listing Policy",
                title=f"High-risk promotional/policy claim in {lang} store listing",
                description="Words like 'guaranteed win', 'instant cash', '#1 best', or '100% free' frequently trigger Play Metadata Policy rejections.",
                remediation="Rewrite store listing title/descriptions to accurately describe app features without exaggerated claims.",
                location=f"Store listing ({lang})",
                evidence=spam_match.group(0),
            )

    listing_corpus = "\n".join(listing_corpus_parts)
    _evaluate_gambling_and_age(
        listing_corpus,
        findings,
        detected_sdks=detected_sdks,
        country_availability=country_availability,
        public_store=public_store,
        subscriptions_count=subscriptions_count,
    )
    if listing_corpus and LOAN_CONTENT_PATTERN.search(listing_corpus):
        bad_loan_perms = [
            p for p in permissions if p.split(".")[-1] in {"READ_CONTACTS", "READ_SMS", "READ_CALL_LOG", "READ_MEDIA_IMAGES", "ACCESS_FINE_LOCATION"}
        ]
        if bad_loan_perms:
            _add_finding(
                findings,
                rule_id="POLICY_PREDATORY_LOAN_PERMS",
                severity="CRITICAL",
                category="Personal Loans Policy",
                title="Loan listing paired with banned user-data permissions",
                description="Google Play strictly prohibits personal loan apps from requesting contacts, SMS, call logs, photos, or precise location.",
                remediation="Remove restricted permissions immediately to avoid account suspension.",
                location="Play Console Listing + Manifest",
                evidence=", ".join(bad_loan_perms),
            )

    for track in tracks:
        tname = str(track.get("track") or "unknown")
        for rel in track.get("releases") or []:
            if rel.get("status") == "halted":
                _add_finding(
                    findings,
                    rule_id=f"TRACK_HALTED_{tname}",
                    severity="MEDIUM",
                    category="Release Status",
                    title=f"Halted release detected on '{tname}' track",
                    description="A previously halted release exists on this Play Console track.",
                    remediation="Review why the rollout was halted before submitting a new version.",
                    location=f"Track: {tname}",
                    evidence=", ".join(str(v) for v in (rel.get("versionCodes") or [])),
                )

    return sorted(set(sensitive_found))


def compute_verdict_and_score(findings: list[dict[str, Any]]) -> tuple[str, int, dict[str, int]]:
    """Compute PASS / REVIEW_REQUIRED / BLOCK_UPLOAD verdict and severity counts."""
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for item in findings:
        sev = item.get("severity", "INFO")
        if sev in counts:
            counts[sev] += 1

    if counts["CRITICAL"] > 0:
        verdict = "BLOCK_UPLOAD"
    elif counts["HIGH"] > 0 or counts["MEDIUM"] > 0:
        verdict = "REVIEW_REQUIRED"
    else:
        verdict = "PASS"

    risk_score = min(100, sum(SEVERITY_WEIGHTS.get(item.get("severity", "INFO"), 0) for item in findings))
    return verdict, risk_score, counts
