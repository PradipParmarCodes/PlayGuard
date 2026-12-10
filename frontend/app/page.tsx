"use client";

import { FormEvent, useEffect, useMemo, useRef, useState } from "react";

type NavTab = "overview" | "analytics" | "apps" | "billing" | "policy" | "releases" | "alerts" | "vitals" | "settings";

type ErrorIssueSummary = {
  type: string;
  error_issue_id: string | null;
  location: string | null;
  cause: string | null;
};

type AppVitals = {
  crash_rate: number | null;
  crash_rate_7d: number | null;
  anr_rate: number | null;
  anr_rate_7d: number | null;
  distinct_users: number | null;
  open_error_issues: number;
  latest_freshness_date: string | null;
  error_issues: ErrorIssueSummary[];
  note: string | null;
  fetched_at: string;
};

type PolicyFinding = {
  rule_id: string;
  severity: string;
  category: string;
  title: string;
  description: string;
  remediation: string;
  file_path: string | null;
  evidence: string | null;
};

type TrackSummary = {
  track: string;
  status: string;
  name: string | null;
  version_codes: string[];
  user_fraction: number | null;
  release_notes?: string[];
};

type ReviewSummary = {
  review_id?: string | null;
  author: string;
  rating: number | null;
  text: string;
  developer_reply?: string | null;
};

type CountryAvailabilitySummary = {
  track?: string | null;
  country_count: number;
  rest_of_world: boolean;
  sync_with_production?: boolean | null;
  countries: string[];
  regulated_included: string[];
  regulated_excluded: string[];
};

type PublicStoreSummary = {
  public_live: boolean;
  content_rating?: string | null;
  category?: string | null;
  age_descriptors: string[];
  contains_ads?: boolean | null;
  in_app_purchases?: boolean | null;
  downloads_badge?: string | null;
  rating_value?: number | null;
  rating_count?: number | null;
  icon_url?: string | null;
  developer_name?: string | null;
  note?: string | null;
};

type ComplianceCluesSummary = {
  is_gambling_related: boolean;
  is_real_money_signal?: boolean;
  gambling_keywords: string[];
  real_money_keywords?: string[];
  has_simulated_disclaimer: boolean;
  mentions_18_plus: boolean;
  real_money_payment_sdks: string[];
  has_play_billing: boolean;
  subscriptions_count?: number | null;
  public_live: boolean;
  public_content_rating?: string | null;
  public_age_descriptors: string[];
  country_count?: number | null;
  country_track?: string | null;
  rest_of_world?: boolean | null;
  countries_to_remove?: string[];
  countries_for_manual_review?: string[];
  already_removed_countries?: string[];
  classification: string;
  detection_confidence?: string;
  country_recommendation?: string;
  api_limitation_note?: string | null;
};

type AIReview = {
  classification: string;
  confidence: string;
  explanation: string;
  problems: { issue: string; evidence: string; action: string }[];
  missing_evidence: string[];
  country_action: string;
  source: string;
};

type PlayPolicyAudit = {
  audited_version_code: string | null;
  apk_inspected: boolean;
  verdict: "PASS" | "REVIEW_REQUIRED" | "BLOCK_UPLOAD";
  risk_score: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  tracks: TrackSummary[];
  listing_summary: {
    title: string | null;
    short_description?: string | null;
    full_description?: string | null;
    default_language: string | null;
    contact_email: string | null;
    contact_website: string | null;
    languages: string[];
    country_availability?: CountryAvailabilitySummary | null;
    public_store?: PublicStoreSummary | null;
  };
  summary: {
    version_name: string | null;
    min_sdk: number | null;
    target_sdk: number | null;
    permissions: string[];
    sensitive_permissions: string[];
    abis: string[];
    certificates: { file: string; subject: string; issuer: string; sha256: string; expires_at: string }[];
    detected_sdks: string[];
    reviews?: ReviewSummary[];
    compliance_clues?: ComplianceCluesSummary | null;
  };
  findings: PolicyFinding[];
  publisher_note: string | null;
  audited_at: string;
};

type AppRecord = {
  id: number;
  package_name: string;
  display_name: string | null;
  source: string;
  status: string;
  play_resource_name: string | null;
  play_verified_at: string | null;
  created_at: string;
  latest_vitals: AppVitals | null;
  latest_policy_audit: PlayPolicyAudit | null;
};

type PlayReleaseResult = {
  package_name: string;
  track: string;
  release_name: string;
  version_code: number;
  status: string;
  rollout_percent: number | null;
  submitted_for_review: boolean;
};

type ReleasePreview = {
  filename: string;
  version_name: string | null;
  previous_version_name: string | null;
  added_permissions: string[];
  removed_permissions: string[];
  sensitive_permissions_added: string[];
  added_sdks: string[];
  removed_sdks: string[];
  verdict: string;
  risk_score: number;
  findings: PolicyFinding[];
  recommendations: string[];
  previous_scan_available: boolean;
};

type CurrentUser = {
  id: number;
  username: string;
  display_name: string;
  role: "master_admin" | "client_admin" | "client_viewer";
  is_active: boolean;
  application_ids: number[];
};

type AdminUser = CurrentUser;

type BillingPayment = {
  week_start: string;
  amount: number;
  paid: boolean;
  paid_on: string | null;
  usd_to_inr: number | null;
  note: string | null;
};

type BillingRecord = {
  application_id: number;
  package_name: string;
  app_name: string | null;
  configured: boolean;
  client_name: string | null;
  live_date: string | null;
  transfer_only: boolean;
  weekly_amount: number | null;
  first_live_paid_amount: number | null;
  first_live_paid: boolean;
  first_live_paid_on: string | null;
  first_live_usd_to_inr: number | null;
  currency: string;
  notes: string | null;
  current_week_start: string | null;
  current_week_paid: boolean;
  current_week_amount: number;
  current_week_paid_on: string | null;
  current_week_usd_to_inr: number | null;
  current_week_note: string | null;
  recent_payments: BillingPayment[];
};

type BillingSummary = {
  app_count: number;
  paid_this_week_count: number;
  unpaid_this_week_count: number;
  weekly_paid_total: number;
  weekly_unpaid_total: number;
  first_live_paid_count: number;
  first_live_paid_total: number;
  usd_to_inr_rate: number;
};

type BillingDraft = {
  client_name: string;
  live_date: string;
  transfer_only: boolean;
  weekly_amount: string;
  first_live_paid_amount: string;
  currency: string;
  notes: string;
};

function billingTotalsByCurrency(
  records: BillingRecord[],
  kind: "paid" | "unpaid" | "firstLive",
  currentRate: number,
  displayCurrency: "INR" | "USD",
): string {
  let total = 0;
  for (const record of records) {
    if (record.transfer_only && kind !== "firstLive") continue;
    if (kind === "paid" && !record.current_week_paid) continue;
    if (kind === "unpaid" && record.current_week_paid) continue;
    if (kind === "firstLive" && !record.first_live_paid) continue;
    const amount = kind === "paid" ? record.current_week_amount : kind === "unpaid" ? record.weekly_amount || 0 : record.first_live_paid_amount || 0;
    const rate = kind === "paid"
      ? record.current_week_usd_to_inr
      : kind === "firstLive" ? record.first_live_usd_to_inr : null;
    if (record.currency === displayCurrency) {
      total += amount;
    } else if (displayCurrency === "INR") {
      total += amount * (rate || currentRate);
    } else {
      total += amount / (rate || currentRate);
    }
  }
  return `${displayCurrency === "INR" ? "₹" : "$"} ${total.toFixed(2)}`;
}

type PlayConsoleStatus = {
  configured: boolean;
  key_source: string;
  key_file_name: string | null;
  client_email: string | null;
  project_id: string | null;
  verified: boolean;
  last_verified_at: string | null;
  discovered_app_count: number;
  status_message: string | null;
};

type PlayConsoleVerifyResponse = {
  configured: boolean;
  verified: boolean;
  key_file_name: string | null;
  client_email: string | null;
  project_id: string | null;
  discovered_app_count: number;
  apps: { name: string; package_name: string; display_name: string | null }[];
  message: string;
  remediation_hint: string | null;
};

type AppAlert = {
  id: number;
  application_id: number | null;
  package_name: string;
  app_name: string;
  risk_level: "high" | "medium" | "low" | "safe";
  color: "red" | "amber" | "blue" | "green";
  change_type: string;
  title: string;
  message: string;
  details: string[];
  risk_score: number;
  score_delta: number;
  is_read: boolean;
  created_at: string;
};

type NotificationSettings = {
  auto_watch_enabled: boolean;
  watch_interval_seconds: number;
  notify_on_small_changes: boolean;
  mac_desktop_alerts: boolean;
  webhook_url: string | null;
  last_watch_at: string | null;
  last_watch_summary: string | null;
};

type WatchRunResponse = {
  checked_apps: number;
  changes_detected: number;
  alerts_created: AppAlert[];
  checked_at: string;
  summary: string;
};

type StoreListingEditorData = {
  package_name: string;
  language: string;
  available_languages: string[];
  title: string;
  short_description: string;
  full_description: string;
  contact_email: string | null;
  contact_website: string | null;
};

type StoreListingDraft = {
  language: string;
  title: string;
  short_description: string;
  full_description: string;
  contact_email: string;
  contact_website: string;
  changes_not_sent_for_review: boolean;
};

const LISTING_EDITABLE_RULES = new Set([
  "POLICY_AGE_RATING_MISMATCH",
  "POLICY_GAMBLING_LISTING",
  "LISTING_MISSING_CONTACT_EMAIL",
  "LISTING_PROMO_OR_SPAM_TERMS",
]);

function cleanListingTextPreview(text: string, mode: "age18" | "casino" | "spam"): string {
  let updated = text;
  if (mode === "age18") {
    updated = updated
      .replace(/\b(?:ages?\s*)?18\s*\+/gi, "")
      .replace(/\b(?:only\s+for|for\s+ages?|adults?\s+only)\s*18(?:\s*(?:and\s+older|or\s+above|\+))?\b/gi, "")
      .replace(/\b18\s*(?:plus|years?\s*(?:and\s*)?(?:older|above)|or\s+older)\b/gi, "")
      .replace(/\badult(?:s)?\s+only\b/gi, "");
  } else if (mode === "casino") {
    updated = updated
      .replace(/\breal[-\s]+money(?:\s+gambling)?\b/gi, "virtual-coin fun")
      .replace(/\bcash\s+(?:prizes?|rewards?|winnings?|payouts?|withdrawals?)\b/gi, "in-game points")
      .replace(/\b(?:online\s+)?gambling\b/gi, "casual game")
      .replace(/\bbetting\b/gi, "playing")
      .replace(/\bjackpot(?:s)?\b/gi, "bonus score");
  } else if (mode === "spam") {
    updated = updated
      .replace(/\b(?:world'?s\s*)?#\s*1\b/gi, "")
      .replace(/\bbest\s+app\b/gi, "app")
      .replace(/\b100%\s*free\b/gi, "free to play")
      .replace(/\bdownload\s+now\b/gi, "");
  }
  return updated
    .replace(/[ \t]{2,}/g, " ")
    .replace(/[ \t]+([,.;:!?])/g, "$1")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

type DashboardReportsData = {
  days: number;
  package_name: string | null;
  totals: {
    total_apps: number;
    published_apps: number;
    exact_stats_apps: number;
    has_exact_stats: boolean;
    downloads_total: number | null;
    new_users_total: number | null;
    uninstalls_total: number | null;
    upgrades_total: number | null;
    store_visitors_total: number | null;
    conversion_rate_pct: number | null;
    public_downloads_floor: number;
    active_users_latest: number;
    is_privacy_floored: boolean;
    avg_crash_rate: number | null;
    avg_anr_rate: number | null;
    growth_7d_pct: number | null;
  };
  daily_series: {
    date: string;
    new_users: number | null;
    downloads: number | null;
    active_users: number;
    uninstalls: number | null;
    upgrades: number | null;
    store_visitors: number | null;
    crash_rate: number | null;
    anr_rate: number | null;
    source: string;
  }[];
  country_breakdown: {
    country: string;
    downloads: number;
    new_users: number;
    active_devices: number;
    uninstalls: number;
  }[];
  apps: {
    application_id: number;
    package_name: string;
    display_name: string;
    icon_url: string | null;
    public_live: boolean;
    downloads_badge: string | null;
    rating_value: number | null;
    rating_count: number | null;
    daily_active_users: number | null;
    is_privacy_floored: boolean;
    downloads_period: number | null;
    new_users_period: number | null;
    uninstalls_period: number | null;
    upgrades_period: number | null;
    crash_rate: number | null;
    anr_rate: number | null;
    risk_score: number | null;
    verdict: string;
    target_countries: number;
    reviews_count: number;
    has_exact_stats: boolean;
  }[];
  insights: string[];
  gcs_config: {
    bucket_id: string | null;
    configured: boolean;
    last_synced_at: string | null;
    last_sync_status: string | null;
  };
};

type ReportsSyncResponse = {
  reporting_rows_synced: number;
  gcs_files_synced: number;
  gcs_rows_saved: number;
  message: string;
};

function alertStyleMeta(color: string): { cardCls: string; tagCls: string; badgeCls: string; label: string } {
  if (color === "red") {
    return { cardCls: "alertRed", tagCls: "riskTagRed", badgeCls: "navBadgeWarn", label: "HIGH RISK" };
  }
  if (color === "amber") {
    return { cardCls: "alertAmber", tagCls: "riskTagAmber", badgeCls: "navBadgeAmber", label: "MEDIUM RISK" };
  }
  if (color === "green") {
    return { cardCls: "alertGreen", tagCls: "riskTagGreen", badgeCls: "navBadgeGreen", label: "SAFE / FIXED" };
  }
  return { cardCls: "alertBlue", tagCls: "riskTagBlue", badgeCls: "navBadgeBlue", label: "SMALL CHANGE" };
}

// Call the API directly for long Play Console checks; Next.js rewrites can drop
// these requests before Google finishes responding.
const API = (process.env.NEXT_PUBLIC_API_BASE_URL || "http://127.0.0.1:8001").replace(/\/$/, "");

const SEVERITY_POINTS: Record<string, number> = {
  CRITICAL: 35,
  HIGH: 20,
  MEDIUM: 10,
  LOW: 3,
  INFO: 0,
};

async function apiFetchJson<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers);
  if (typeof window !== "undefined") {
    const token = window.localStorage.getItem("playguard_token");
    if (token) headers.set("Authorization", `Bearer ${token}`);
  }
  const response = await fetch(`${API}${path}`, { cache: "no-store", ...init, headers });
  if (response.status === 204) return undefined as T;
  const text = await response.text();
  let payload: unknown = null;
  if (text) {
    try {
      payload = JSON.parse(text);
    } catch {
      // Proxies and crashed API workers sometimes return plain text or HTML.
      // Preserve that response so the UI can show the real HTTP error.
    }
  }
  if (!response.ok) {
    const errorPayload = payload && typeof payload === "object"
      ? payload as { detail?: unknown }
      : null;
    const detail = typeof errorPayload?.detail === "string"
      ? errorPayload.detail
      : Array.isArray(errorPayload?.detail)
      ? errorPayload.detail.map((item: { loc?: (string | number)[]; msg?: string }) => {
          const location = item.loc?.filter((part) => part !== "body").join(".") || "field";
          return `${location}: ${item.msg || "invalid value"}`;
        }).join("; ")
      : text.trim().slice(0, 400) || `Request failed (HTTP ${response.status}).`;
    throw new Error(detail);
  }
  if (text && payload === null) {
    throw new Error(`Server returned invalid JSON for ${path}.`);
  }
  return payload as T;
}

function formatPercent(ratio: number | null | undefined): string {
  if (ratio === null || ratio === undefined) return "—";
  return `${(ratio * 100).toFixed(2)}%`;
}

function formatTimestamp(iso: string | null | undefined): string {
  if (!iso) return "Not checked yet";
  return new Date(iso).toLocaleString();
}

function sortedActionableFindings(audit: PlayPolicyAudit | null): PolicyFinding[] {
  if (!audit) return [];
  return [...audit.findings]
    .filter((f) => (SEVERITY_POINTS[f.severity] ?? 0) > 0)
    .sort((a, b) => (SEVERITY_POINTS[b.severity] ?? 0) - (SEVERITY_POINTS[a.severity] ?? 0));
}

function riskMeta(audit: PlayPolicyAudit | null): {
  score: number;
  label: string;
  pillCls: string;
  textCls: string;
  fillCls: string;
  summary: string;
} {
  if (!audit) {
    return {
      score: 0,
      label: "Not Checked",
      pillCls: "pill pillMuted",
      textCls: "",
      fillCls: "riskLowFill",
      summary: "Click Re-check to scan Play Console listing, countries, and build.",
    };
  }

  const score = Math.min(100, Math.max(0, audit.risk_score ?? 0));
  const fixes = sortedActionableFindings(audit);

  if (audit.verdict === "BLOCK_UPLOAD" || score >= 50) {
    return {
      score,
      label: "High Risk",
      pillCls: "pill pillBlock",
      textCls: "riskHigh",
      fillCls: "riskHighFill",
      summary: fixes[0]
        ? `${fixes.length} fix(es) needed — start with: ${fixes[0].title}.`
        : "Critical Play Store policy issue found.",
    };
  }
  if (audit.verdict === "REVIEW_REQUIRED" || score >= 15) {
    return {
      score,
      label: "Needs Changes",
      pillCls: "pill pillWarn",
      textCls: "riskMed",
      fillCls: "riskMedFill",
      summary: fixes[0]
        ? `${fixes.length} fix(es) to lower risk — first: ${fixes[0].title}.`
        : "Review items below before releasing.",
    };
  }
  return {
    score,
    label: "Safe",
    pillCls: "pill pillPass",
    textCls: "riskLow",
    fillCls: "riskLowFill",
    summary: fixes.length === 0 ? "Safe — no Play Store blockers found." : `Low risk (${fixes.length} optional tip).`,
  };
}

function humanTrackStatus(status: string): { label: string; isReview: boolean } {
  if (status === "completed") return { label: "Live", isReview: false };
  if (status === "inProgress") return { label: "In Review / Rolling Out", isReview: true };
  if (status === "draft") return { label: "Draft", isReview: true };
  if (status === "halted") return { label: "Paused / Halted", isReview: true };
  return { label: status, isReview: false };
}

function friendlyLocation(filePath: string | null): string {
  if (!filePath) return "Google Play Console";
  if (filePath === "AndroidManifest.xml") return "App code → AndroidManifest.xml";
  if (filePath.endsWith(".dex")) return `App code / SDK (${filePath})`;
  return filePath;
}

function isInReviewOrDraft(app: AppRecord): boolean {
  return Boolean(
    app.latest_policy_audit?.tracks.some((t) => t.status === "inProgress" || t.status === "draft")
  );
}

export default function Home() {
  const [activeTab, setActiveTab] = useState<NavTab>("overview");
  const [apps, setApps] = useState<AppRecord[]>([]);
  const [playStatus, setPlayStatus] = useState<PlayConsoleStatus | null>(null);
  const [selectedAppId, setSelectedAppId] = useState<number | null>(null);
  const [aiReview, setAiReview] = useState<AIReview | null>(null);
  const [aiReviewAppId, setAiReviewAppId] = useState<number | null>(null);
  const [aiReviewLoading, setAiReviewLoading] = useState(false);
  const [authReady, setAuthReady] = useState(false);
  const [currentUser, setCurrentUser] = useState<CurrentUser | null>(null);
  const [loginUsername, setLoginUsername] = useState("");
  const [loginPassword, setLoginPassword] = useState("");
  const [loginBusy, setLoginBusy] = useState(false);
  const [adminUsers, setAdminUsers] = useState<AdminUser[]>([]);
  const [editingAccessUserId, setEditingAccessUserId] = useState<number | null>(null);
  const [editingAccessAppIds, setEditingAccessAppIds] = useState<number[]>([]);
  const [savingAccess, setSavingAccess] = useState(false);
  const [billingRecords, setBillingRecords] = useState<BillingRecord[]>([]);
  const [billingClientName, setBillingClientName] = useState("");
  const [billingAddCurrency, setBillingAddCurrency] = useState("INR");
  const [billingAddTransferOnly, setBillingAddTransferOnly] = useState(false);
  const [billingAppIds, setBillingAppIds] = useState<number[]>([]);
  const [billingAdding, setBillingAdding] = useState(false);
  const [billingSummary, setBillingSummary] = useState<BillingSummary | null>(null);
  const [billingTotalCurrency, setBillingTotalCurrency] = useState<"INR" | "USD">("INR");
  const [billingDrafts, setBillingDrafts] = useState<Partial<Record<number, BillingDraft>>>({});
  const [billingSavingId, setBillingSavingId] = useState<number | null>(null);
  const [billingPaymentId, setBillingPaymentId] = useState<number | null>(null);
  const [newUserUsername, setNewUserUsername] = useState("");
  const [newUserDisplayName, setNewUserDisplayName] = useState("");
  const [newUserPassword, setNewUserPassword] = useState("");
  const [newUserRole, setNewUserRole] = useState<"client_admin" | "client_viewer">("client_viewer");
  const [newUserAppIds, setNewUserAppIds] = useState("");

  const [searchQuery, setSearchQuery] = useState("");
  const [appFilter, setAppFilter] = useState<"all" | "live" | "safe" | "medium" | "high" | "in_review">("all");
  const [showDevDetails, setShowDevDetails] = useState(false);
  const [editingAppId, setEditingAppId] = useState<number | null>(null);
  const [editingListing, setEditingListing] = useState<StoreListingEditorData | null>(null);
  const [editorDraft, setEditorDraft] = useState<StoreListingDraft | null>(null);
  const [editorLoading, setEditorLoading] = useState(false);
  const [editorSaving, setEditorSaving] = useState(false);
  const [copiedCountries, setCopiedCountries] = useState(false);

  const [reportsData, setReportsData] = useState<DashboardReportsData | null>(null);
  const [reportsLoading, setReportsLoading] = useState(false);
  const [reportsSyncing, setReportsSyncing] = useState(false);
  const [reportsDays, setReportsDays] = useState<7 | 30 | 90>(30);
  const [reportsPkg, setReportsPkg] = useState("");
  const [chartMetric, setChartMetric] = useState<"downloads" | "new_users" | "active_users" | "uninstalls" | "crash_rate">("downloads");
  const [chartStyle, setChartStyle] = useState<"area" | "bars">("area");
  const [hoverChartIdx, setHoverChartIdx] = useState<number | null>(null);
  const [showDataConnect, setShowDataConnect] = useState(false);
  const [gcsBucketDraft, setGcsBucketDraft] = useState("");
  const [gcsSaving, setGcsSaving] = useState(false);
  const [copiedSummary, setCopiedSummary] = useState(false);
  const [simulatedFixes, setSimulatedFixes] = useState<Record<string, boolean>>({});
  const [replyDrafts, setReplyDrafts] = useState<Record<string, string>>({});
  const [replySavingId, setReplySavingId] = useState<string | null>(null);

  const [alerts, setAlerts] = useState<AppAlert[]>([]);
  const [toasts, setToasts] = useState<AppAlert[]>([]);
  const [notifSettings, setNotifSettings] = useState<NotificationSettings | null>(null);
  const [webhookDraft, setWebhookDraft] = useState("");
  const [alertColorFilter, setAlertColorFilter] = useState<"all" | "high" | "medium" | "low" | "safe">("all");
  const [browserPerm, setBrowserPerm] = useState<string>("default");
  const [watchingNow, setWatchingNow] = useState(false);
  const lastAlertIdRef = useRef<number>(0);

  const [packageName, setPackageName] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [showCreateApp, setShowCreateApp] = useState(false);
  const [showManualAppAdd, setShowManualAppAdd] = useState(false);
  const [showBillingAppAdd, setShowBillingAppAdd] = useState(false);
  const [showClientCreate, setShowClientCreate] = useState(false);
  const [showNotificationSettings, setShowNotificationSettings] = useState(false);
  const [createPackageName, setCreatePackageName] = useState("");
  const [createDisplayName, setCreateDisplayName] = useState("");
  const [createBuildFile, setCreateBuildFile] = useState<File | null>(null);
  const [createAppBusy, setCreateAppBusy] = useState(false);
  const [showReleaseForm, setShowReleaseForm] = useState(false);
  const [releaseAppId, setReleaseAppId] = useState("");
  const [releaseFile, setReleaseFile] = useState<File | null>(null);
  const [releaseTrack, setReleaseTrack] = useState("internal");
  const [releaseName, setReleaseName] = useState("");
  const [releaseNotes, setReleaseNotes] = useState("");
  const [releaseLanguage, setReleaseLanguage] = useState("en-US");
  const [releaseSubmit, setReleaseSubmit] = useState(false);
  const [releaseRollout, setReleaseRollout] = useState("10");
  const [releaseBusy, setReleaseBusy] = useState(false);
  const [previewFile, setPreviewFile] = useState<File | null>(null);
  const [previewAppId, setPreviewAppId] = useState("");
  const [releasePreview, setReleasePreview] = useState<ReleasePreview | null>(null);
  const [previewBusy, setPreviewBusy] = useState(false);
  const [notice, setNotice] = useState<{ kind: "success" | "warn" | "error"; title: string; detail?: string } | null>(null);
  const [loading, setLoading] = useState(true);
  const [checkingAll, setCheckingAll] = useState(false);
  const [checkingAppId, setCheckingAppId] = useState<number | null>(null);

  async function handleLogin(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setLoginBusy(true);
    setNotice(null);
    try {
      const result = await apiFetchJson<{ access_token: string; user: CurrentUser }>("/api/v1/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username: loginUsername.trim(), password: loginPassword }),
      });
      window.localStorage.setItem("playguard_token", result.access_token);
      setCurrentUser(result.user);
      setLoginPassword("");
    } catch (e) {
      setNotice({
        kind: "error",
        title: "Login failed",
        detail: e instanceof Error ? e.message : "Invalid username or password.",
      });
    } finally {
      setLoginBusy(false);
    }
  }

  function handleLogout() {
    window.localStorage.removeItem("playguard_token");
    setCurrentUser(null);
    setApps([]);
    setPlayStatus(null);
  }

  async function loadAdminUsers() {
    if (currentUser?.role !== "master_admin") return;
    try {
      setAdminUsers(await apiFetchJson<AdminUser[]>("/api/v1/admin/users"));
    } catch (e) {
      setNotice({ kind: "error", title: "Could not load client users", detail: e instanceof Error ? e.message : "Unknown error" });
    }
  }

  async function loadBilling() {
    const [records, summary] = await Promise.all([
      apiFetchJson<BillingRecord[]>("/api/v1/billing"),
      apiFetchJson<BillingSummary>("/api/v1/billing/summary"),
    ]);
    setBillingRecords(records);
    setBillingSummary(summary);
  }

  async function handleAddBillingApps(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const clientName = billingClientName.trim();
    if (billingAdding) return;
    if (!clientName || billingAppIds.length === 0) {
      setNotice({ kind: "warn", title: "Select a client and at least one app" });
      return;
    }
    setBillingAdding(true);
    const selectedCount = billingAppIds.length;
    try {
      for (const appId of billingAppIds) {
        const saved = await apiFetchJson<BillingRecord>(`/api/v1/billing/apps/${appId}`, {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ client_name: clientName, transfer_only: billingAddTransferOnly, currency: billingAddCurrency }),
        });
        setBillingAppIds((ids) => ids.filter((id) => id !== appId));
        setBillingRecords((records) => [...records.filter((record) => record.application_id !== appId), saved]);
      }
      setBillingClientName("");
      setBillingAddCurrency("INR");
      setBillingAddTransferOnly(false);
      setShowBillingAppAdd(false);
      await loadBilling();
      setNotice({ kind: "success", title: `${selectedCount} app(s) added to ${clientName}` });
    } catch (e) {
      setNotice({
        kind: "error",
        title: "Could not finish updating billing",
        detail: e instanceof Error ? e.message : "Unknown error",
      });
      await loadBilling().catch(() => {});
    } finally {
      setBillingAdding(false);
    }
  }

  function startBillingEdit(record: BillingRecord) {
    setBillingDrafts((previous) => ({
      ...previous,
      [record.application_id]: {
        client_name: record.client_name ?? "",
        live_date: record.live_date ?? "",
        transfer_only: record.transfer_only ?? false,
        weekly_amount: record.weekly_amount == null ? "" : String(record.weekly_amount),
        first_live_paid_amount: record.first_live_paid_amount == null ? "" : String(record.first_live_paid_amount),
        currency: record.currency || "USD",
        notes: record.notes ?? "",
      },
    }));
  }

  function updateBillingDraft<K extends keyof BillingDraft>(applicationId: number, field: K, value: BillingDraft[K]) {
    setBillingDrafts((previous) => {
      const draft = previous[applicationId];
      return draft ? { ...previous, [applicationId]: { ...draft, [field]: value } } : previous;
    });
  }

  function closeBillingEdit(applicationId: number) {
    setBillingDrafts((previous) => {
      const next = { ...previous };
      delete next[applicationId];
      return next;
    });
  }

  async function handleSaveBilling(record: BillingRecord) {
    if (currentUser?.role !== "master_admin") return;
    const draft = billingDrafts[record.application_id];
    if (!draft) return;
    setBillingSavingId(record.application_id);
    try {
      await apiFetchJson<BillingRecord>(`/api/v1/billing/apps/${record.application_id}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client_name: draft.client_name.trim() || null,
          live_date: draft.live_date || null,
          transfer_only: draft.transfer_only,
          weekly_amount: draft.transfer_only || draft.weekly_amount === "" ? null : Number(draft.weekly_amount),
          first_live_paid_amount: draft.first_live_paid_amount === "" ? null : Number(draft.first_live_paid_amount),
          first_live_paid: record.first_live_paid,
          first_live_paid_on: record.first_live_paid_on,
          currency: draft.currency.trim().toUpperCase() || "USD",
          notes: draft.notes.trim() || null,
        }),
      });
      await loadBilling();
      closeBillingEdit(record.application_id);
      setNotice({ kind: "success", title: `Billing notes saved for ${record.app_name || record.package_name}` });
    } catch (e) {
      setNotice({ kind: "error", title: "Could not save billing notes", detail: e instanceof Error ? e.message : "Unknown error" });
    } finally {
      setBillingSavingId(null);
    }
  }

  async function handleToggleFirstLivePayment(record: BillingRecord) {
    if (currentUser?.role !== "master_admin") return;
    setBillingSavingId(record.application_id);
    try {
      await apiFetchJson<BillingRecord>(`/api/v1/billing/apps/${record.application_id}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client_name: record.client_name,
          live_date: record.live_date,
          weekly_amount: record.weekly_amount,
          first_live_paid_amount: record.first_live_paid_amount,
          first_live_paid: !record.first_live_paid,
          first_live_paid_on: !record.first_live_paid ? new Date().toISOString().slice(0, 10) : null,
          currency: record.currency || "USD",
          notes: record.notes,
        }),
      });
      await loadBilling();
    } catch (e) {
      setNotice({ kind: "error", title: "Could not update first live payment", detail: e instanceof Error ? e.message : "Unknown error" });
    } finally {
      setBillingSavingId(null);
    }
  }

  async function handleTogglePayment(record: BillingRecord) {
    if (currentUser?.role !== "master_admin" || record.transfer_only || !record.current_week_start) return;
    setBillingPaymentId(record.application_id);
    try {
      await apiFetchJson<BillingRecord>(`/api/v1/billing/apps/${record.application_id}/payment`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          week_start: record.current_week_start,
          amount: record.current_week_amount || record.weekly_amount || 0,
          paid: !record.current_week_paid,
          paid_on: !record.current_week_paid ? new Date().toISOString().slice(0, 10) : null,
          note: record.current_week_note || null,
        }),
      });
      await loadBilling();
    } catch (e) {
      setNotice({ kind: "error", title: "Could not update payment status", detail: e instanceof Error ? e.message : "Unknown error" });
    } finally {
      setBillingPaymentId(null);
    }
  }

  async function handleCreateClientUser(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    try {
      const application_ids = newUserAppIds
        .split(",")
        .map((value) => Number(value.trim()))
        .filter((value) => Number.isInteger(value) && value > 0);
      await apiFetchJson<AdminUser>("/api/v1/admin/users", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: newUserUsername.trim(),
          display_name: newUserDisplayName.trim(),
          password: newUserPassword,
          role: newUserRole,
          application_ids,
        }),
      });
      setNewUserUsername("");
      setNewUserDisplayName("");
      setNewUserPassword("");
      setNewUserAppIds("");
      await loadAdminUsers();
      setShowClientCreate(false);
      setNotice({ kind: "success", title: "Client user created" });
    } catch (e) {
      setNotice({ kind: "error", title: "Could not create client user", detail: e instanceof Error ? e.message : "Unknown error" });
    }
  }

  function toggleNewUserApp(appId: number, checked: boolean) {
    const ids = new Set(
      newUserAppIds
        .split(",")
        .map((value) => Number(value.trim()))
        .filter((value) => Number.isInteger(value) && value > 0),
    );
    if (checked) ids.add(appId);
    else ids.delete(appId);
    setNewUserAppIds([...ids].sort((a, b) => a - b).join(","));
  }

  async function handleToggleClientUser(user: AdminUser) {
    try {
      await apiFetchJson<AdminUser>(`/api/v1/admin/users/${user.id}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ is_active: !user.is_active }),
      });
      await loadAdminUsers();
    } catch (e) {
      setNotice({ kind: "error", title: "Could not update user", detail: e instanceof Error ? e.message : "Unknown error" });
    }
  }

  async function handleResetClientPassword(user: AdminUser) {
    const password = window.prompt(`New password for ${user.username} (12+ characters):`);
    if (!password) return;
    try {
      await apiFetchJson<AdminUser>(`/api/v1/admin/users/${user.id}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password }),
      });
      setNotice({ kind: "success", title: `Password reset for ${user.username}` });
    } catch (e) {
      setNotice({ kind: "error", title: "Could not reset password", detail: e instanceof Error ? e.message : "Unknown error" });
    }
  }

  function handleEditClientAccess(user: AdminUser) {
    if (editingAccessUserId === user.id) {
      setEditingAccessUserId(null);
      return;
    }
    setEditingAccessUserId(user.id);
    setEditingAccessAppIds(user.application_ids);
  }

  async function handleSaveClientAccess(user: AdminUser) {
    setSavingAccess(true);
    try {
      await apiFetchJson<AdminUser>(`/api/v1/admin/users/${user.id}`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ application_ids: editingAccessAppIds }),
      });
      await loadAdminUsers();
      setEditingAccessUserId(null);
      setNotice({ kind: "success", title: `App access updated for ${user.username}` });
    } catch (e) {
      setNotice({ kind: "error", title: "Could not update app access", detail: e instanceof Error ? e.message : "Unknown error" });
    } finally {
      setSavingAccess(false);
    }
  }

  function showIncomingAlerts(incoming: AppAlert[]) {
    if (incoming.length === 0) return;
    const latestId = Math.max(...incoming.map((a) => a.id));
    if (latestId > lastAlertIdRef.current) {
      lastAlertIdRef.current = latestId;
    }
    setAlerts((prev) => {
      const seen = new Set(prev.map((a) => a.id));
      const fresh = [...incoming].reverse().filter((a) => !seen.has(a.id));
      return [...fresh, ...prev].slice(0, 80);
    });
    setToasts((prev) => {
      const seen = new Set(prev.map((a) => a.id));
      const fresh = incoming.filter((a) => !seen.has(a.id));
      return [...prev, ...fresh].slice(-4);
    });
    for (const item of incoming) {
      if (typeof window !== "undefined" && "Notification" in window && Notification.permission === "granted") {
        const tag = alertStyleMeta(item.color).label;
        try {
          const n = new Notification(`PlayGuard · ${tag}`, { body: `${item.title}\n${item.message}` });
          n.onclick = () => {
            window.focus();
            if (item.application_id) {
              setSelectedAppId(item.application_id);
              setActiveTab("policy");
            } else {
              setActiveTab("alerts");
            }
          };
        } catch {
          // Ignore browser desktop notification restrictions.
        }
      }
      setTimeout(() => {
        setToasts((curr) => curr.filter((t) => t.id !== item.id));
      }, 9500);
    }
  }

  async function pollNewAlerts() {
    try {
      const fresh = await apiFetchJson<AppAlert[]>(`/api/v1/alerts?after_id=${lastAlertIdRef.current}`);
      if (fresh.length > 0) {
        showIncomingAlerts(fresh);
        const appsData = await apiFetchJson<AppRecord[]>("/api/v1/apps");
        setApps(appsData);
      }
    } catch {
      // Ignore transient poll errors.
    }
  }

  async function refreshAll() {
    const [appsData, statusData, alertsData, cfgData] = await Promise.all([
      apiFetchJson<AppRecord[]>("/api/v1/apps"),
      apiFetchJson<PlayConsoleStatus>("/api/v1/play-console/status"),
      apiFetchJson<AppAlert[]>("/api/v1/alerts"),
      apiFetchJson<NotificationSettings>("/api/v1/notification-settings"),
    ]);
    setApps(appsData);
    setPlayStatus(statusData);
    setAlerts(alertsData);
    setNotifSettings(cfgData);
    setWebhookDraft(cfgData.webhook_url ?? "");
    const maxId = alertsData.reduce((acc, a) => Math.max(acc, a.id), 0);
    if (lastAlertIdRef.current === 0) {
      lastAlertIdRef.current = maxId;
    } else if (maxId > lastAlertIdRef.current) {
      showIncomingAlerts(alertsData.filter((a) => a.id > lastAlertIdRef.current).reverse());
    }
    setSelectedAppId((prev) => {
      if (prev && appsData.some((a) => a.id === prev)) return prev;
      const priority = appsData.find((a) => a.latest_policy_audit?.verdict !== "PASS");
      return (priority ?? appsData[0])?.id ?? null;
    });
  }

  useEffect(() => {
    const token = window.localStorage.getItem("playguard_token");
    if (!token) {
      setAuthReady(true);
      setLoading(false);
      return;
    }
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 10000);
    apiFetchJson<CurrentUser>("/api/v1/auth/me", { signal: controller.signal })
      .then(setCurrentUser)
      .catch((error) => {
        window.localStorage.removeItem("playguard_token");
        const message = error instanceof DOMException && error.name === "AbortError"
          ? "The session check timed out. Confirm the PlayGuard backend is running, then try again."
          : error instanceof Error ? error.message : "Unknown connection error.";
        if (!message.includes("HTTP 401") && !message.includes("HTTP 403")) {
          setNotice({ kind: "error", title: "Could not restore your session", detail: message });
        }
      })
      .finally(() => {
        window.clearTimeout(timeout);
        setAuthReady(true);
        setLoading(false);
      });
  }, []);

  useEffect(() => {
    if (!authReady || !currentUser) return;
    if (typeof window !== "undefined" && "Notification" in window) {
      setBrowserPerm(Notification.permission);
    }
    refreshAll()
      .catch((e) =>
        setNotice({
          kind: "error",
          title: "Cannot reach backend server",
          detail: e instanceof Error ? e.message : "Make sure the PlayGuard API is running.",
        })
      )
      .finally(() => setLoading(false));

    const timer = setInterval(() => {
      void pollNewAlerts();
    }, 5000);
    return () => clearInterval(timer);
  }, [authReady, currentUser]);

  useEffect(() => {
    if ((activeTab === "settings" || activeTab === "billing") && currentUser?.role === "master_admin") {
      void loadAdminUsers();
    }
    if (activeTab === "billing" && currentUser) {
      void loadBilling().catch((e) => {
        setNotice({ kind: "error", title: "Could not load billing notes", detail: e instanceof Error ? e.message : "Unknown error" });
      });
    }
  }, [activeTab, currentUser]);

  async function handleEnableBrowserNotifications() {
    if (typeof window === "undefined" || !("Notification" in window)) {
      setNotice({ kind: "warn", title: "Browser notifications are not supported here." });
      return;
    }
    const perm = await Notification.requestPermission();
    setBrowserPerm(perm);
    setNotice({
      kind: perm === "granted" ? "success" : "warn",
      title: perm === "granted" ? "Direct desktop browser alerts enabled!" : "Browser notifications were blocked or dismissed.",
    });
  }

  async function handleWatchNow() {
    setWatchingNow(true);
    setNotice(null);
    try {
      const res = await apiFetchJson<WatchRunResponse>("/api/v1/watch/run-now", { method: "POST" });
      await refreshAll();
      if (res.alerts_created.length > 0) {
        showIncomingAlerts(res.alerts_created);
      }
      setNotice({
        kind: res.changes_detected > 0 ? "warn" : "success",
        title: res.summary,
      });
    } catch (e) {
      setNotice({
        kind: "error",
        title: "Watch check failed",
        detail: e instanceof Error ? e.message : "Unknown error",
      });
    } finally {
      setWatchingNow(false);
    }
  }

  async function handleSendTestAlerts() {
    try {
      const created = await apiFetchJson<AppAlert[]>("/api/v1/alerts/test", { method: "POST" });
      showIncomingAlerts(created);
    } catch (e) {
      setNotice({
        kind: "error",
        title: "Could not send test alerts",
        detail: e instanceof Error ? e.message : "Unknown error",
      });
    }
  }

  async function handleUpdateNotifSettings(patch: Partial<NotificationSettings>) {
    try {
      const updated = await apiFetchJson<NotificationSettings>("/api/v1/notification-settings", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(patch),
      });
      setNotifSettings(updated);
      setWebhookDraft(updated.webhook_url ?? "");
      setNotice({ kind: "success", title: "Notification settings saved." });
    } catch (e) {
      setNotice({
        kind: "error",
        title: "Could not save settings",
        detail: e instanceof Error ? e.message : "Unknown error",
      });
    }
  }

  async function handleMarkAlertRead(alertId: number) {
    try {
      await apiFetchJson<AppAlert>(`/api/v1/alerts/${alertId}/read`, { method: "POST" });
      setAlerts((prev) => prev.map((a) => (a.id === alertId ? { ...a, is_read: true } : a)));
      setToasts((prev) => prev.filter((t) => t.id !== alertId));
    } catch {
      // Ignore transient error.
    }
  }

  async function handleMarkAllRead() {
    await apiFetchJson<{ marked_read: number }>("/api/v1/alerts/read-all", { method: "POST" });
    setAlerts((prev) => prev.map((a) => ({ ...a, is_read: true })));
    setToasts([]);
  }

  async function handleClearAlerts() {
    await apiFetchJson<void>("/api/v1/alerts", { method: "DELETE" });
    setAlerts([]);
    setToasts([]);
  }

  const selectedApp = useMemo(
    () => apps.find((a) => a.id === selectedAppId) ?? apps[0] ?? null,
    [apps, selectedAppId]
  );

  async function handleCheckAllApps() {
    if (currentUser?.role === "client_viewer") {
      setNotice({ kind: "warn", title: "Read-only access", detail: "Ask your PlayGuard administrator to run a new risk check." });
      return;
    }
    setCheckingAll(true);
    setNotice(null);
    try {
      const verify = currentUser?.role === "master_admin"
        ? await apiFetchJson<PlayConsoleVerifyResponse>("/api/v1/play-console/verify", { method: "POST" })
        : null;
      if (verify && !verify.verified) {
        setNotice({
          kind: "error",
          title: "Play Console connection failed",
          detail: [verify.message, verify.remediation_hint].filter(Boolean).join(" "),
        });
        return;
      }
      await refreshAll();
      const freshApps = await apiFetchJson<AppRecord[]>("/api/v1/apps");
      if (freshApps.length === 0) {
        setNotice({
          kind: "warn",
          title: "No apps available to check",
          detail: verify?.verified
            ? "Play Console connected, but returned no apps for this account. Check service account access in Play Console."
            : "No apps are assigned to this user. Ask the master admin to assign apps.",
        });
        return;
      }
      for (const app of freshApps) {
        setCheckingAppId(app.id);
        await apiFetchJson<AppRecord>(`/api/v1/apps/${app.id}/full-check`, { method: "POST" });
      }
      await refreshAll();
      setNotice({
        kind: "success",
        title: `Checked ${freshApps.length} assigned app(s)`,
        detail: "Risk scores, countries, age ratings, and build rules are up to date.",
      });
    } catch (e) {
      setNotice({
        kind: "error",
        title: "Check failed",
        detail: e instanceof Error ? e.message : "Unknown error",
      });
    } finally {
      setCheckingAppId(null);
      setCheckingAll(false);
    }
  }

  async function handleCheckSingleApp(appId: number) {
    setAiReview(null);
    setCheckingAppId(appId);
    setSelectedAppId(appId);
    setNotice(null);
    try {
      const updated = await apiFetchJson<AppRecord>(`/api/v1/apps/${appId}/full-check`, {
        method: "POST",
      });
      await refreshAll();
      const rm = riskMeta(updated.latest_policy_audit);
      setNotice({
        kind: rm.label === "Safe" ? "success" : "warn",
        title: `${updated.display_name || updated.package_name}: Risk Score ${rm.score}/100 (${rm.label})`,
        detail: rm.summary,
      });
    } catch (e) {
      setNotice({
        kind: "error",
        title: "Check failed",
        detail: e instanceof Error ? e.message : "Unknown error",
      });
    } finally {
      setCheckingAppId(null);
    }
  }

  async function handleAIReview(appId: number) {
    setAiReviewLoading(true);
    setAiReview(null);
    setNotice(null);
    try {
      const result = await apiFetchJson<AIReview>(`/api/v1/apps/${appId}/ai-review`, { method: "POST" });
      setAiReview(result);
      setAiReviewAppId(appId);
    } catch (e) {
      setNotice({ kind: "error", title: "AI review unavailable", detail: e instanceof Error ? e.message : "Unknown error" });
    } finally {
      setAiReviewLoading(false);
    }
  }

  async function handleCheckNewAppsOnly() {
    setCheckingAll(true);
    setNotice(null);
    try {
      const res = await apiFetchJson<PlayConsoleVerifyResponse>("/api/v1/play-console/verify", { method: "POST" });
      await refreshAll();
      setNotice({
        kind: res.verified ? "success" : "error",
        title: res.message,
        detail: res.remediation_hint ?? undefined,
      });
    } catch (e) {
      setNotice({
        kind: "error",
        title: "Connection check failed",
        detail: e instanceof Error ? e.message : "Unknown error",
      });
    } finally {
      setCheckingAll(false);
    }
  }

  async function handleAddApp(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setNotice(null);
    try {
      const created = await apiFetchJson<AppRecord>("/api/v1/apps", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ package_name: packageName.trim(), display_name: displayName.trim() || null }),
      });
      setPackageName("");
      setDisplayName("");
      setSelectedAppId(created.id);
      await refreshAll();
      setShowManualAppAdd(false);
      setNotice({ kind: "success", title: `Added ${created.package_name}` });
    } catch (e) {
      setNotice({
        kind: "error",
        title: "Could not add package",
        detail: e instanceof Error ? e.message : "Unknown error",
      });
    }
  }

  async function handleCreateAppFromBuild(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!createBuildFile) {
      setNotice({ kind: "warn", title: "Choose a release APK", detail: "Upload the APK you want PlayGuard to scan before adding the app." });
      return;
    }
    setCreateAppBusy(true);
    setNotice(null);
    try {
      const body = new FormData();
      body.set("package_name", createPackageName.trim());
      body.set("display_name", createDisplayName.trim());
      body.set("file", createBuildFile);
      const created = await apiFetchJson<AppRecord>("/api/v1/apps/upload-build", { method: "POST", body });
      setCreatePackageName("");
      setCreateDisplayName("");
      setCreateBuildFile(null);
      setShowCreateApp(false);
      setSelectedAppId(created.id);
      await refreshAll();
      setNotice({ kind: "success", title: `Created ${created.display_name || created.package_name}`, detail: "The APK was scanned and the app is ready in Apps & Releases." });
    } catch (e) {
      setNotice({ kind: "error", title: "Could not create app", detail: e instanceof Error ? e.message : "Unknown error" });
    } finally {
      setCreateAppBusy(false);
    }
  }

  async function handlePublishRelease(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const appId = Number(releaseAppId || selectedAppId || apps[0]?.id);
    if (!Number.isFinite(appId) || !releaseFile) {
      setNotice({ kind: "warn", title: "Choose an app and AAB", detail: "Select an existing Play Console app and its Android App Bundle (.aab)." });
      return;
    }
    const percent = Math.min(100, Math.max(1, Number(releaseRollout) || 10));
    if (releaseSubmit) {
      const app = apps.find((item) => item.id === appId);
      const trackLabel = releaseTrack === "production" ? "Production" : releaseTrack === "internal" ? "Internal testing" : releaseTrack === "alpha" ? "Closed testing" : "Open testing";
      const rolloutLabel = releaseTrack === "production" && percent < 100 ? ` at ${percent}% staged rollout` : "";
      if (!window.confirm(`Submit ${releaseFile.name} for ${app?.display_name || app?.package_name || "this app"} to ${trackLabel}${rolloutLabel}? Google Play will receive this release.`)) return;
    }
    setReleaseBusy(true);
    setNotice(null);
    try {
      const body = new FormData();
      body.set("file", releaseFile);
      body.set("track", releaseTrack);
      body.set("release_name", releaseName.trim());
      body.set("release_notes", releaseNotes.trim());
      body.set("language", releaseLanguage.trim() || "en-US");
      body.set("submit_for_review", String(releaseSubmit));
      body.set("rollout_percent", String(percent));
      const result = await apiFetchJson<PlayReleaseResult>(`/api/v1/apps/${appId}/publish-release`, { method: "POST", body });
      setReleaseFile(null);
      setReleaseName("");
      setReleaseNotes("");
      setShowReleaseForm(false);
      const trackLabel = result.track === "production" ? "Production" : result.track === "internal" ? "Internal testing" : result.track === "alpha" ? "Closed testing" : "Open testing";
      const statusLabel = result.status === "draft" ? "saved as a draft and not sent for review" : result.status === "inProgress" ? `submitted as a ${result.rollout_percent}% staged rollout` : "submitted to Google Play for review";
      setNotice({ kind: "success", title: `AAB uploaded · version ${result.version_code}`, detail: `${trackLabel} release ${statusLabel}.` });
    } catch (error) {
      setNotice({ kind: "error", title: "Release upload failed", detail: error instanceof Error ? error.message : "Could not upload this release to Google Play." });
    } finally {
      setReleaseBusy(false);
    }
  }

  async function handleReleasePreview(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const appId = Number(previewAppId || selectedAppId || apps[0]?.id);
    if (!Number.isFinite(appId) || !previewFile) {
      setNotice({ kind: "warn", title: "Choose an app and APK", detail: "Upload a candidate APK to compare its permissions, SDKs, and policy findings with the last scan." });
      return;
    }
    setPreviewBusy(true);
    setReleasePreview(null);
    setNotice(null);
    try {
      const body = new FormData();
      body.set("file", previewFile);
      const result = await apiFetchJson<ReleasePreview>(`/api/v1/apps/${appId}/release-preview`, { method: "POST", body });
      setReleasePreview(result);
      setNotice({ kind: result.sensitive_permissions_added.length ? "warn" : "success", title: "Release impact preview ready", detail: result.previous_scan_available ? "Compared with the previous scanned release." : "This is the baseline scan; upload the next build to see release-to-release changes." });
    } catch (e) {
      setNotice({ kind: "error", title: "Could not preview this release", detail: e instanceof Error ? e.message : "Unknown error" });
    } finally {
      setPreviewBusy(false);
    }
  }

  async function handleDownloadEvidencePack(appId: number, packageName: string) {
    try {
      const headers = new Headers();
      const token = window.localStorage.getItem("playguard_token");
      if (token) headers.set("Authorization", `Bearer ${token}`);
      const response = await fetch(`${API}/api/v1/apps/${appId}/evidence-pack.html`, { headers, cache: "no-store" });
      if (!response.ok) throw new Error(`Download failed (${response.status})`);
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `${packageName}-playguard-evidence.html`;
      anchor.click();
      URL.revokeObjectURL(url);
      setNotice({ kind: "success", title: "Evidence pack downloaded", detail: "Share the HTML report with your client or open it to print a PDF." });
    } catch (e) {
      setNotice({ kind: "error", title: "Could not download evidence pack", detail: e instanceof Error ? e.message : "Unknown error" });
    }
  }

  async function handleDeleteApp(appId: number) {
    setNotice(null);
    try {
      await apiFetchJson<void>(`/api/v1/apps/${appId}`, { method: "DELETE" });
      const remaining = apps.filter((a) => a.id !== appId);
      setApps(remaining);
      if (selectedAppId === appId) {
        setSelectedAppId(remaining[0]?.id ?? null);
      }
    } catch (e) {
      setNotice({
        kind: "error",
        title: "Could not remove app",
        detail: e instanceof Error ? e.message : "Unknown error",
      });
    }
  }

  function handleExportReport(app: AppRecord) {
    const blob = new Blob([JSON.stringify(app, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `${app.package_name}-playguard-report.json`;
    anchor.click();
    URL.revokeObjectURL(url);
  }

  function closeListingEditor() {
    setEditingAppId(null);
    setEditingListing(null);
    setEditorDraft(null);
  }

  function openAppChanges(appId: number) {
    setSelectedAppId(appId);
    setShowDevDetails(false);
    setCopiedCountries(false);
    closeListingEditor();
    setActiveTab("policy");
  }

  async function openListingEditor(appId: number, language?: string) {
    setEditingAppId(appId);
    setEditorLoading(true);
    setNotice(null);
    try {
      const qs = language ? `?language=${encodeURIComponent(language)}` : "";
      const data = await apiFetchJson<StoreListingEditorData>(`/api/v1/apps/${appId}/store-listing${qs}`);
      setEditingListing(data);
      setEditorDraft({
        language: data.language,
        title: data.title,
        short_description: data.short_description,
        full_description: data.full_description,
        contact_email: data.contact_email ?? "",
        contact_website: data.contact_website ?? "",
        changes_not_sent_for_review: false,
      });
    } catch (e) {
      closeListingEditor();
      setNotice({
        kind: "error",
        title: "Could not load Google Play Store listing",
        detail: e instanceof Error ? e.message : "Check Play Console Manage store presence permission.",
      });
    } finally {
      setEditorLoading(false);
    }
  }

  function previewCleanRiskWords(mode: "age18" | "casino" | "spam") {
    if (!editorDraft) return;
    setEditorDraft({
      ...editorDraft,
      title: cleanListingTextPreview(editorDraft.title, mode),
      short_description: cleanListingTextPreview(editorDraft.short_description, mode),
      full_description: cleanListingTextPreview(editorDraft.full_description, mode),
    });
    const modeLabel =
      mode === "age18"
        ? "18+ / adult wording"
        : mode === "casino"
        ? "real-money gambling words"
        : "promo / #1 spam phrases";
    setNotice({
      kind: "success",
      title: `Preview cleaned ${modeLabel}`,
      detail: "Review the text above, then click Save to Google Play Console to apply.",
    });
  }

  async function handleSaveStoreListing(e: React.FormEvent) {
    e.preventDefault();
    if (!editingAppId || !editorDraft) return;
    setEditorSaving(true);
    setNotice(null);
    try {
      const updated = await apiFetchJson<AppRecord>(`/api/v1/apps/${editingAppId}/store-listing`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          language: editorDraft.language,
          title: editorDraft.title.trim(),
          short_description: editorDraft.short_description.trim(),
          full_description: editorDraft.full_description.trim(),
          contact_email: editorDraft.contact_email.trim() || null,
          contact_website: editorDraft.contact_website.trim() || null,
          changes_not_sent_for_review: editorDraft.changes_not_sent_for_review,
        }),
      });
      await refreshAll();
      closeListingEditor();
      const newScore = updated.latest_policy_audit?.risk_score ?? 0;
      setNotice({
        kind: newScore < 50 ? "success" : "warn",
        title: `Saved Store Listing to Google Play Console (${updated.display_name})`,
        detail: `PlayGuard re-checked the app automatically. Updated risk score: ${newScore}/100.`,
      });
    } catch (e) {
      setNotice({
        kind: "error",
        title: "Failed to save changes to Google Play Console",
        detail: e instanceof Error ? e.message : "Unknown error",
      });
    } finally {
      setEditorSaving(false);
    }
  }

  async function handleCopyCountries(countries: string[]) {
    if (countries.length === 0) return;
    // Play Console search works best with one official country name at a time.
    const text = countries.join("\n");
    try {
      await navigator.clipboard.writeText(text);
      setCopiedCountries(true);
      setTimeout(() => setCopiedCountries(false), 2500);
    } catch {
      setNotice({
        kind: "warn",
        title: "Copy countries manually",
        detail: text,
      });
    }
  }

  async function loadReportsDashboard(days = reportsDays, pkg = reportsPkg) {
    setReportsLoading(true);
    try {
      const qs = `?days=${days}${pkg ? `&package_name=${encodeURIComponent(pkg)}` : ""}`;
      const data = await apiFetchJson<DashboardReportsData>(`/api/v1/reports/dashboard${qs}`);
      setReportsData(data);
      setGcsBucketDraft((prev) => prev || data.gcs_config.bucket_id || "");
    } catch {
      // Keep UI usable even if reports sync transiently errors.
    } finally {
      setReportsLoading(false);
    }
  }

  useEffect(() => {
    void loadReportsDashboard(reportsDays, reportsPkg);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [reportsDays, reportsPkg]);

  async function handleSyncReports() {
    setReportsSyncing(true);
    setNotice(null);
    try {
      const res = await apiFetchJson<ReportsSyncResponse>(`/api/v1/reports/sync?days=${reportsDays}`, {
        method: "POST",
      });
      await Promise.all([refreshAll(), loadReportsDashboard(reportsDays, reportsPkg)]);
      setNotice({
        kind: "success",
        title: "Reports & Analytics synced",
        detail: res.message,
      });
    } catch (e) {
      setNotice({
        kind: "error",
        title: "Could not sync Google Play reports",
        detail: e instanceof Error ? e.message : "Unknown error",
      });
    } finally {
      setReportsSyncing(false);
    }
  }

  async function handleSaveGcsBucket(e: FormEvent) {
    e.preventDefault();
    setGcsSaving(true);
    setNotice(null);
    try {
      const res = await apiFetchJson<{ bucket_id: string | null; configured: boolean; last_sync_status: string | null }>(
        "/api/v1/reports/gcs-config",
        {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ bucket_id: gcsBucketDraft.trim() || null, sync_now: true }),
        }
      );
      await loadReportsDashboard(reportsDays, reportsPkg);
      setNotice({
        kind: "success",
        title: res.configured ? `Connected bucket ${res.bucket_id}` : "Disconnected bulk reports bucket",
        detail: res.last_sync_status ?? undefined,
      });
    } catch (e) {
      setNotice({
        kind: "error",
        title: "Could not connect Play Console Bulk Bucket",
        detail: e instanceof Error ? e.message : "Check bucket ID and permissions.",
      });
    } finally {
      setGcsSaving(false);
    }
  }

  async function handleCopyPortfolioSummary() {
    const rep = reportsData;
    const lines = [
      `PlayGuard Status Report (${new Date().toLocaleDateString()})`,
      `Apps: ${apps.length} | Safe: ${safeCount} | Needs Changes: ${mediumCount} | High Risk: ${highRiskCount}`,
      rep
        ? `Store Tier: ${rep.totals.public_downloads_floor}+ | Daily Active Users: ${
            rep.totals.is_privacy_floored ? `<= ${rep.totals.active_users_latest}` : rep.totals.active_users_latest
          } | Avg Crash Rate: ${formatPercent(rep.totals.avg_crash_rate)}`
        : "",
      "",
      ...apps.map((a) => {
        const rm = riskMeta(a.latest_policy_audit);
        const dl = a.latest_policy_audit?.listing_summary.public_store?.downloads_badge ?? "Draft";
        return `- ${a.display_name || a.package_name} (${a.package_name}): ${dl} downloads | Risk ${rm.score}/100 (${rm.label})`;
      }),
    ].filter(Boolean);
    const text = lines.join("\n");
    try {
      await navigator.clipboard.writeText(text);
      setCopiedSummary(true);
      setTimeout(() => setCopiedSummary(false), 2500);
    } catch {
      setNotice({ kind: "warn", title: "Copy portfolio summary manually", detail: text });
    }
  }

  async function handleReplyReview(appId: number, reviewId: string, key: string) {
    const replyText = (replyDrafts[key] ?? "").trim();
    if (!replyText) return;
    setReplySavingId(key);
    setNotice(null);
    try {
      await apiFetchJson(`/api/v1/apps/${appId}/reviews/${encodeURIComponent(reviewId)}/reply`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ reply_text: replyText }),
      });
      setReplyDrafts((prev) => ({ ...prev, [key]: "" }));
      await refreshAll();
      setNotice({
        kind: "success",
        title: "Published reply to Google Play Store review",
      });
    } catch (e) {
      setNotice({
        kind: "error",
        title: "Could not post review reply",
        detail: e instanceof Error ? e.message : "Ensure Reply to reviews permission is enabled in Play Console.",
      });
    } finally {
      setReplySavingId(null);
    }
  }

  const safeCount = apps.filter((a) => riskMeta(a.latest_policy_audit).label === "Safe").length;
  const mediumCount = apps.filter((a) => riskMeta(a.latest_policy_audit).label === "Needs Changes").length;
  const highRiskCount = apps.filter((a) => riskMeta(a.latest_policy_audit).label === "High Risk").length;
  const inReviewAppsCount = apps.filter(isInReviewOrDraft).length;
  const unreadAlerts = alerts.filter((a) => !a.is_read);
  const highestUnreadColor = unreadAlerts.some((a) => a.color === "red")
    ? "red"
    : unreadAlerts.some((a) => a.color === "amber")
    ? "amber"
    : unreadAlerts.some((a) => a.color === "blue")
    ? "blue"
    : "green";

  const filteredApps = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return apps.filter((item) => {
      if (q) {
        const hay = `${item.display_name ?? ""} ${item.package_name}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      const lbl = riskMeta(item.latest_policy_audit).label;
      if (appFilter === "live") return Boolean(item.latest_policy_audit?.listing_summary.public_store?.public_live);
      if (appFilter === "safe") return lbl === "Safe";
      if (appFilter === "medium") return lbl === "Needs Changes";
      if (appFilter === "high") return lbl === "High Risk";
      if (appFilter === "in_review") return isInReviewOrDraft(item);
      return true;
    });
  }, [apps, searchQuery, appFilter]);

  const filteredAlerts = useMemo(() => {
    if (alertColorFilter === "all") return alerts;
    return alerts.filter((a) => a.risk_level === alertColorFilter);
  }, [alerts, alertColorFilter]);

  const canManageBilling = currentUser?.role === "master_admin";
  const billingActionPending = billingAdding || billingSavingId !== null || billingPaymentId !== null;
  const billingClientOptions = [...new Set([
    ...adminUsers.filter((user) => user.role !== "master_admin").map((user) => user.display_name),
    ...billingRecords.flatMap((record) => record.client_name ? [record.client_name] : []),
  ])];
  const billedAppIds = new Set(billingRecords.map((record) => record.application_id));
  const billableApps = apps.filter((app) => !billedAppIds.has(app.id));
  const billingGroups = new Map<string, BillingRecord[]>();
  for (const record of billingRecords) {
    const client = record.client_name || "Unassigned";
    const group = billingGroups.get(client);
    if (group) group.push(record);
    else billingGroups.set(client, [record]);
  }

  const navItems: { id: NavTab; icon: string; label: string; badge?: string | number; badgeCls?: string }[] = [
    { id: "overview", icon: "⌂", label: "Command center" },
    { id: "apps", icon: "▣", label: "Apps & releases", badge: apps.length },
    { id: "releases", icon: "⇧", label: "Release upload" },
    { id: "billing", icon: "₹", label: "Client billing" },
    {
      id: "settings",
      icon: "♙",
      label: currentUser?.role === "master_admin" ? "Clients & access" : "Account",
      badge: currentUser?.role === "master_admin" && adminUsers.length > 0 ? adminUsers.length : undefined,
    },
    {
      id: "alerts",
      icon: "◌",
      label: "Activity",
      badge: unreadAlerts.length > 0 ? unreadAlerts.length : undefined,
      badgeCls: unreadAlerts.length > 0 ? alertStyleMeta(highestUnreadColor).badgeCls : undefined,
    },
  ];

  const pageTitle: Record<NavTab, { title: string; sub: string }> = {
    overview: {
      title: "App dashboard",
      sub: "Select an app to see its release, policy, growth, and health details.",
    },
    analytics: {
      title: "Reports",
      sub: "Downloads, users, and growth.",
    },
    apps: {
      title: "Apps & Releases",
      sub: "Apps and release checks.",
    },
    billing: {
      title: "Client billing",
      sub: "Payments and app notes.",
    },
    policy: {
      title: "Risk review",
      sub: "Findings and suggested fixes.",
    },
    releases: {
      title: "Release coverage",
      sub: "Tracks, countries, and ratings.",
    },
    alerts: {
      title: "Activity",
      sub: "Alerts and changes.",
    },
    vitals: {
      title: "App health",
      sub: "Crashes and reviews.",
    },
    settings: {
      title: "Clients & Access",
      sub: "Client access and connection.",
    },
  };

  if (!authReady || loading && !currentUser) {
    return <main className="loginShell"><section className="loginCard"><strong>PlayGuard</strong><p>Loading secure client portal…</p></section></main>;
  }

  if (!currentUser) {
    return (
      <main className="loginShell">
        <form className="loginCard" onSubmit={handleLogin}>
          <div className="brandMark">P</div>
          <h1>PlayGuard Client Portal</h1>
          <p>Sign in to view your assigned app risk dashboard.</p>
          <label>Username<input className="input" value={loginUsername} onChange={(e) => setLoginUsername(e.target.value)} autoComplete="username" /></label>
          <label>Password<input className="input" type="password" value={loginPassword} onChange={(e) => setLoginPassword(e.target.value)} autoComplete="current-password" /></label>
          {notice?.kind === "error" && <div className="banner bannerError">{notice.title}: {notice.detail}</div>}
          <button className="btn btnPrimary" type="submit" disabled={loginBusy || !loginUsername || !loginPassword}>
            {loginBusy ? "Signing in…" : "Sign in"}
          </button>
          <small>Ask your PlayGuard administrator for your client login.</small>
        </form>
      </main>
    );
  }

  return (
    <main className="shell">
      <aside className="sidebar">
        <div className="brand">
          <span className="brandMark">P</span>
          <div>
            <strong>PlayGuard</strong>
              <small>Release safety</small>
          </div>
        </div>
        <div className="navList">
          {navItems.map((item) => (
            <button
              key={item.id}
              type="button"
              className={`navItem ${activeTab === item.id ? "active" : ""}`}
              onClick={() => setActiveTab(item.id)}
            >
              <span>
                {item.icon} {item.label}
              </span>
              {item.badge !== undefined && (
                <span className={`navBadge ${item.badgeCls ?? ""}`}>{item.badge}</span>
              )}
            </button>
          ))}
        </div>
        <div className="sidebarBottom">
          <div className="sidebarProfile">
            <span className="profileAvatar">{(currentUser.display_name || "P").slice(0, 1).toUpperCase()}</span>
            <div>
              <strong>{currentUser.display_name || "PlayGuard Admin"}</strong>
              <small>{currentUser.role.replace("_", " ")}</small>
            </div>
          </div>
        </div>
      </aside>

      <section className="main">
        <header className="topbar">
          <div>
            <h1>{pageTitle[activeTab].title}</h1>
            <p className="topbarSub">{pageTitle[activeTab].sub}</p>
          </div>
          <div className="topbarRight">
            {browserPerm === "default" && (
              <button
                type="button"
                className="btn btnSecondary btnSm"
                onClick={() => void handleEnableBrowserNotifications()}
              >
                Enable Desktop Alerts
              </button>
            )}
            <button
              type="button"
              className="btn btnGhost btnSm"
              onClick={() => setActiveTab("alerts")}
            >
              🔔 Alerts
              {unreadAlerts.length > 0 && (
                <span className={`navBadge ${alertStyleMeta(highestUnreadColor).badgeCls}`}>
                  {unreadAlerts.length}
                </span>
              )}
            </button>
            <span className={`statusChip ${playStatus?.verified ? "ok" : ""}`}>
              <i className="dot" />
              {playStatus?.verified ? `Connected · ${playStatus.discovered_app_count} apps` : "Not connected"}
            </span>
            <button type="button" className="btn btnGhost btnSm" onClick={handleLogout}>Sign out</button>
            <button
              type="button"
              className="btn btnPrimary btnSm"
              disabled={currentUser.role === "client_viewer" || checkingAll || checkingAppId !== null}
              onClick={() => void handleCheckAllApps()}
            >
              {checkingAll ? "Checking apps…" : "Check apps"}
            </button>
          </div>
        </header>

        {notice && (
          <div
            className={`banner ${
              notice.kind === "success"
                ? "bannerSuccess"
                : notice.kind === "warn"
                ? "bannerWarn"
                : "bannerError"
            }`}
          >
            <strong>{notice.title}</strong>
            {notice.detail && <span>{notice.detail}</span>}
          </div>
        )}

        {activeTab === "overview" && (() => {
          const app = selectedApp;
          const audit = app?.latest_policy_audit ?? null;
          const vitals = app?.latest_vitals ?? null;
          const store = audit?.listing_summary.public_store;
          const risk = riskMeta(audit);
          const report = app ? reportsData?.apps.find((item) => item.application_id === app.id) : null;
          const priorityFindings = sortedActionableFindings(audit).slice(0, 3);
          const appAlerts = app ? alerts.filter((item) => item.application_id === app.id).slice(0, 4) : [];
          const countries = audit?.listing_summary.country_availability;
          const rolloutWarning = Boolean(vitals && ((vitals.crash_rate ?? 0) >= 0.01 || (vitals.anr_rate ?? 0) >= 0.02));

          return (
            <>
              <section className="panel appDashboardPanel">
                {app ? <>
                  <div className="appDashboardTop">
                    <div className="appDashboardIdentity">
                      {store?.icon_url ? <img className="appDashboardIcon" src={store.icon_url} alt="" /> : <div className="appDashboardIcon appDashboardIconFallback">{(app.display_name || app.package_name).slice(0, 1).toUpperCase()}</div>}
                      <div><span className="appDashboardEyebrow">APP DASHBOARD</span><h2>{app.display_name || app.package_name}</h2><p>{app.package_name}{audit?.audited_at ? ` · Checked ${new Date(audit.audited_at).toLocaleString()}` : " · Not checked yet"}</p></div>
                    </div>
                    <div className="appDashboardControls noPrint">
                      <label className="appSelectLabel"><span>Viewing app</span><select className="input" value={app.id} onChange={(event) => { const next = apps.find((item) => item.id === Number(event.target.value)); if (next) { setSelectedAppId(next.id); setReportsPkg(next.package_name); } }} aria-label="Select app dashboard">{apps.map((item) => <option key={item.id} value={item.id}>{item.display_name || item.package_name}</option>)}</select></label>
                      {store?.public_live && <a className="btn btnSecondary btnSm" href={`https://play.google.com/store/apps/details?id=${encodeURIComponent(app.package_name)}`} target="_blank" rel="noreferrer">Open Store ↗</a>}
                      <button type="button" className="btn btnGhost btnSm" disabled={checkingAppId === app.id || checkingAll} onClick={() => void handleCheckSingleApp(app.id)}>{checkingAppId === app.id ? "Checking…" : "Refresh app"}</button>
                      <button type="button" className="btn btnPrimary btnSm" onClick={() => void handleDownloadEvidencePack(app.id, app.package_name)}>Evidence pack</button>
                    </div>
                  </div>

                  <div className="appDashboardMetrics">
                    <article className="appDashboardMetric"><span>Policy risk</span><strong className={risk.textCls}>{audit ? `${risk.score}/100` : "Not scanned"}</strong><small>{risk.label}</small></article>
                    <article className="appDashboardMetric"><span>Store reach</span><strong>{report?.downloads_badge ?? store?.downloads_badge ?? (store?.public_live ? "Live" : "Unpublished")}</strong><small>{store?.public_live ? "Google Play listing" : "No public listing"}</small></article>
                    <article className="appDashboardMetric"><span>Daily active users</span><strong>{report?.daily_active_users == null ? "—" : report.is_privacy_floored ? `≤ ${report.daily_active_users}` : report.daily_active_users.toLocaleString()}</strong><small>{vitals?.distinct_users == null ? "Latest Play vitals" : `${vitals.distinct_users} users in latest vitals`}</small></article>
                    <article className="appDashboardMetric"><span>Crash · ANR</span><strong>{formatPercent(vitals?.crash_rate)} · {formatPercent(vitals?.anr_rate)}</strong><small>{vitals?.open_error_issues ?? 0} open error issues</small></article>
                    <article className="appDashboardMetric"><span>New users · 30 days</span><strong>{report?.new_users_period == null ? "—" : report.new_users_period.toLocaleString()}</strong><small>{report?.downloads_period == null ? "Bulk reporting may be unavailable" : `${report.downloads_period.toLocaleString()} downloads in period`}</small></article>
                  </div>

                  {rolloutWarning && <div className="appDashboardRollout"><strong>Rollout Guard recommends pausing rollout.</strong><span>Crash or ANR rate is elevated. Investigate recent issues before increasing the rollout percentage.</span><button type="button" className="btn btnSecondary btnSm" onClick={() => setActiveTab("vitals")}>Review vitals</button></div>}

                  <div className="appDashboardGrid">
                    <article className="appDashboardCard">
                      <div className="appDashboardCardHead"><div><span className="appDashboardEyebrow">RELEASE</span><h3>Release &amp; store status</h3></div><button type="button" className="btn btnGhost btnSm" onClick={() => setActiveTab("releases")}>Open releases →</button></div>
                      <div className="appDashboardFacts"><div><span>Listing</span><strong>{store?.public_live ? "Live on Google Play" : "Not publicly live"}</strong></div><div><span>Rating</span><strong>{store?.rating_value ? `★ ${store.rating_value.toFixed(1)} · ${store.rating_count ?? 0} reviews` : "No public rating"}</strong></div><div><span>Target countries</span><strong>{countries ? `${countries.country_count} countries${countries.rest_of_world ? " · Worldwide" : ""}` : "Not available"}</strong></div><div><span>Release tracks</span><strong>{audit?.tracks.length ? audit.tracks.map((track) => `${track.track}: ${humanTrackStatus(track.status).label}${track.version_codes.length ? ` · v${track.version_codes.join(", ")}` : ""}`).join("; ") : "No track data"}</strong></div></div>
                      {audit?.listing_summary.title && <div className="appDashboardListing"><span>Store title</span><strong>{audit.listing_summary.title}</strong><p>{audit.listing_summary.short_description || "No short description saved."}</p></div>}
                    </article>

                    <article className="appDashboardCard">
                      <div className="appDashboardCardHead"><div><span className="appDashboardEyebrow">POLICY</span><h3>Priority actions</h3></div><button type="button" className="btn btnGhost btnSm" onClick={() => openAppChanges(app.id)}>Full review →</button></div>
                      {!audit ? <div className="appDashboardEmpty"><p>This app has not been scanned yet.</p><button type="button" className="btn btnPrimary btnSm" disabled={checkingAll || checkingAppId === app.id} onClick={() => void handleCheckSingleApp(app.id)}>{checkingAppId === app.id ? "Checking…" : "Run first check"}</button></div> : priorityFindings.length ? <div className="appDashboardFindingList">{priorityFindings.map((finding) => <div className="appDashboardFinding" key={finding.rule_id}><span className={`pill ${finding.severity === "CRITICAL" || finding.severity === "HIGH" ? "pillWarn" : "pillBlue"}`}>{finding.severity}</span><div><strong>{finding.title}</strong><p>{finding.remediation}</p></div></div>)}</div> : <div className="appDashboardEmpty appDashboardSuccess"><strong>✓ No open priority policy actions</strong><p>The latest scan did not find any actionable policy issues.</p></div>}
                      {audit && <div className="appDashboardCheckRow"><span>Play policy: <b>{audit.verdict.replaceAll("_", " ")}</b></span><span>Build: <b>{audit.audited_version_code ? `v${audit.audited_version_code}` : "No version"}</b></span><span>Target SDK: <b>{audit.summary.target_sdk ?? "—"}</b></span></div>}
                    </article>

                    <article className="appDashboardCard">
                      <div className="appDashboardCardHead"><div><span className="appDashboardEyebrow">BUILD PROFILE</span><h3>Permissions &amp; SDKs</h3></div><button type="button" className="btn btnGhost btnSm" onClick={() => setActiveTab("policy")}>Inspect →</button></div>
                      <div className="appDashboardTokenBlock"><span>Permissions · {audit?.summary.permissions.length ?? 0}</span><div>{audit?.summary.permissions.slice(0, 7).map((permission) => <span className={`appDashboardToken ${audit.summary.sensitive_permissions.includes(permission) ? "appDashboardTokenSensitive" : ""}`} key={permission}>{permission.split(".").pop()}</span>)}{(audit?.summary.permissions.length ?? 0) > 7 && <span className="appDashboardToken">+{(audit?.summary.permissions.length ?? 0) - 7} more</span>}{!audit?.summary.permissions.length && <small>No APK permission scan yet</small>}</div></div>
                      <div className="appDashboardTokenBlock"><span>Detected SDKs · {audit?.summary.detected_sdks.length ?? 0}</span><div>{audit?.summary.detected_sdks.slice(0, 5).map((sdk) => <span className="appDashboardToken appDashboardTokenSdk" key={sdk}>{sdk}</span>)}{!audit?.summary.detected_sdks.length && <small>No SDK scan data yet</small>}</div></div>
                    </article>

                    <article className="appDashboardCard">
                      <div className="appDashboardCardHead"><div><span className="appDashboardEyebrow">RECENT ACTIVITY</span><h3>App alerts</h3></div><button type="button" className="btn btnGhost btnSm" onClick={() => setActiveTab("alerts")}>All activity →</button></div>
                      {appAlerts.length ? <div className="appDashboardActivityList">{appAlerts.map((alert) => <button type="button" key={alert.id} onClick={() => openAppChanges(app.id)}><span className={`activityDot activityDot-${alert.color}`} /><span><strong>{alert.title}</strong><small>{alert.message}</small></span><time>{new Date(alert.created_at).toLocaleDateString()}</time></button>)}</div> : <div className="appDashboardEmpty"><p>No recent alerts for this app.</p><small>{vitals?.fetched_at ? `Vitals last fetched ${new Date(vitals.fetched_at).toLocaleString()}` : "Run a check to start monitoring changes."}</small></div>}
                    </article>
                  </div>
                </> : <div className="appDashboardNoApp"><span className="appDashboardEyebrow">APP DASHBOARD</span><h2>{loading ? "Loading your apps…" : "No apps assigned yet"}</h2><p>{loading ? "Your app details will appear here." : "Connect a Play Console app or ask your administrator to assign one to your account."}</p>{currentUser.role === "master_admin" && !loading && <button type="button" className="btn btnPrimary" onClick={() => void handleCheckAllApps()}>Find apps</button>}</div>}
              </section>

              <section className="panel overviewPortfolioPanel">
                <div className="panelHead">
                  <div>
                    <h3>All apps</h3>
                    <p>Choose another app to switch the dashboard, or open its policy review.</p>
                  </div>
                  <div className="portfolioTools">
                    {(["all", "live", "in_review", "safe"] as const).map((filter) => (
                      <button
                        type="button"
                        key={filter}
                        className={`filterPill ${appFilter === filter ? "active" : ""}`}
                        onClick={() => setAppFilter(filter)}
                      >
                        {filter === "all" ? "All Apps" : filter === "live" ? "Live" : filter === "in_review" ? "In Review" : "Safe"}
                      </button>
                    ))}
                    <label className="portfolioSearch">
                      <span aria-hidden="true">⌕</span>
                      <input value={searchQuery} onChange={(e) => setSearchQuery(e.target.value)} placeholder="Search apps…" />
                    </label>
                  </div>
                </div>

                {loading ? (
                  <div className="empty">Loading your Play Console apps…</div>
                ) : apps.length === 0 ? (
                  <div className="empty">No apps found yet. Click Check All Apps above.</div>
                ) : filteredApps.length === 0 ? (
                  <div className="empty">No apps match this filter. Try All Apps or clear the search.</div>
                ) : (
                  <div className="cardGrid">
                    {filteredApps.map((app) => {
                      const audit = app.latest_policy_audit;
                      const rm = riskMeta(audit);
                      const fixes = sortedActionableFindings(audit);
                      const ps = audit?.listing_summary.public_store;
                      const vit = app.latest_vitals;
                      const clues = audit?.summary.compliance_clues;
                      const restrictedCnt = clues?.countries_to_remove?.length ?? 0;
                      const hasHighPerm = Boolean(
                        audit?.findings.some((f) => f.rule_id.startsWith("PERM_") && (f.severity === "HIGH" || f.severity === "CRITICAL"))
                      );

                      return (
                        <article className="appCard" key={app.id}>
                          <div className="appCardTop">
                            <div className="appIdentity">
                              {ps?.icon_url ? (
                                <img className="appAvatar" src={ps.icon_url} alt={app.display_name || app.package_name} />
                              ) : (
                                <div className="appAvatarFallback">
                                  {(app.display_name || app.package_name).slice(0, 1).toUpperCase()}
                                </div>
                              )}
                              <div style={{ minWidth: 0 }}>
                                <div className="appName">{app.display_name || app.package_name}</div>
                                <div className="appPkg">{app.package_name}</div>
                              </div>
                            </div>
                            <span className={rm.pillCls}>{rm.label}</span>
                          </div>

                          <div style={{ display: "flex", gap: "6px", flexWrap: "wrap", alignItems: "center" }}>
                            <span className="pill pillBlue">
                              {ps?.downloads_badge
                                ? `${ps.downloads_badge} Downloads`
                                : ps?.public_live
                                ? "Live on Store"
                                : "Draft / Unpublished"}
                            </span>
                            <span className="pill pillMuted">
                              {vit?.distinct_users !== null && vit?.distinct_users !== undefined
                                ? vit.distinct_users === 10
                                  ? "≤10 Daily Users"
                                  : `${vit.distinct_users.toLocaleString()} Daily Users`
                                : "Users: —"}
                            </span>
                            {ps?.public_live && (
                              <a
                                className="storeLink"
                                href={`https://play.google.com/store/apps/details?id=${encodeURIComponent(app.package_name)}`}
                                target="_blank"
                                rel="noreferrer"
                              >
                                Play Store ↗
                              </a>
                            )}
                          </div>

                          {audit && (
                            <div className="checkRow">
                              <span className={`checkChip ${audit.listing_summary.contact_email ? "checkChipOk" : "checkChipWarn"}`}>
                                {audit.listing_summary.contact_email ? "✓ Email" : "✕ Missing Email"}
                              </span>
                              <span className="checkChip checkChipOk">
                                ✓ Crash {formatPercent(vit?.crash_rate)}
                              </span>
                              {audit.summary.target_sdk && (
                                <span className="checkChip checkChipOk">✓ SDK {audit.summary.target_sdk}</span>
                              )}
                              <span className={`checkChip ${restrictedCnt > 0 ? "checkChipWarn" : "checkChipOk"}`}>
                                {restrictedCnt > 0 ? `! ${restrictedCnt} Restricted Countries` : "✓ Countries"}
                              </span>
                              <span className={`checkChip ${hasHighPerm ? "checkChipBad" : "checkChipOk"}`}>
                                {hasHighPerm ? "! High-Risk Permission" : "✓ Permissions"}
                              </span>
                            </div>
                          )}

                          <div className="riskBox">
                            <div className="riskRow">
                              <span>Risk Score</span>
                              <span className={rm.textCls}>{audit ? `${rm.score} / 100` : "—"}</span>
                            </div>
                            <div className="riskBar">
                              <div className={`riskFill ${rm.fillCls}`} style={{ width: `${rm.score}%` }} />
                            </div>
                          </div>

                          <p className="oneLine">{rm.summary}</p>

                          <div className="cardActions">
                            <button
                              type="button"
                              className="btn btnPrimary btnSm"
                              onClick={() => openAppChanges(app.id)}
                            >
                              {fixes.length > 0 ? `See ${fixes.length} Fix(es) →` : "View Report →"}
                            </button>
                            <button
                              type="button"
                              className="btn btnSecondary btnSm"
                              onClick={() => {
                                setReportsPkg(app.package_name);
                                setActiveTab("analytics");
                              }}
                            >
                              Growth Report
                            </button>
                            <button
                              type="button"
                              className="btn btnGhost btnSm"
                              disabled={checkingAppId === app.id || checkingAll}
                              onClick={() => void handleCheckSingleApp(app.id)}
                            >
                              {checkingAppId === app.id ? "Checking…" : "Re-check"}
                            </button>
                          </div>
                        </article>
                      );
                    })}
                  </div>
                )}
              </section>

            </>
          );
        })()}

        {activeTab === "analytics" && (() => {
          const rep = reportsData;
          const totals = rep?.totals;
          const series = rep?.daily_series ?? [];
          const countries = rep?.country_breakdown ?? [];
          const appRows = rep?.apps ?? [];

          const activeMetricKey: "downloads" | "new_users" | "active_users" | "uninstalls" | "crash_rate" =
            !totals?.has_exact_stats && (chartMetric === "downloads" || chartMetric === "new_users" || chartMetric === "uninstalls")
              ? "active_users"
              : chartMetric;

          const metricValues = series.map((pt) => {
            if (activeMetricKey === "downloads") return pt.downloads ?? 0;
            if (activeMetricKey === "new_users") return pt.new_users ?? 0;
            if (activeMetricKey === "uninstalls") return pt.uninstalls ?? 0;
            if (activeMetricKey === "crash_rate") return Number(((pt.crash_rate ?? 0) * 100).toFixed(3));
            return pt.active_users ?? 0;
          });
          const maxChartVal = Math.max(1, ...metricValues);
          const svgW = 760;
          const svgH = 220;
          const padL = 42;
          const padR = 16;
          const padT = 18;
          const padB = 28;
          const plotW = svgW - padL - padR;
          const plotH = svgH - padT - padB;
          const points = series.map((pt, i) => {
            const x = series.length <= 1 ? padL + plotW / 2 : padL + (i / (series.length - 1)) * plotW;
            const val = metricValues[i];
            const y = padT + plotH - (val / maxChartVal) * plotH;
            return { x, y, val, pt };
          });
          const linePath = points.map((p, i) => `${i === 0 ? "M" : "L"} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`).join(" ");
          const areaPath =
            points.length > 0
              ? `${linePath} L ${points[points.length - 1].x.toFixed(1)} ${(padT + plotH).toFixed(1)} L ${points[0].x.toFixed(1)} ${(padT + plotH).toFixed(1)} Z`
              : "";
          const activeHover =
            hoverChartIdx !== null && points[hoverChartIdx]
              ? points[hoverChartIdx]
              : points.length > 0
              ? points[points.length - 1]
              : null;

          const maxCountryDl = Math.max(1, ...countries.map((c) => Math.max(c.downloads, c.active_devices)));
          const maxCompareActive = Math.max(1, ...appRows.map((r) => r.daily_active_users ?? 0));
          const exportUrl = `${API}/api/v1/reports/export.csv?days=${reportsDays}${reportsPkg ? `&package_name=${encodeURIComponent(reportsPkg)}` : ""}`;

          return (
            <section className="panel">
              <div className="panelHead">
                <div>
                  <h3>Downloads, Active Users &amp; Growth Reports</h3>
                  <p>Live store tiers, daily user trends, visual portfolio comparison, and instant CSV / PDF reports.</p>
                </div>
                <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }} className="noPrint">
                  <button
                    type="button"
                    className="btn btnPrimary btnSm"
                    disabled={reportsSyncing}
                    onClick={() => void handleSyncReports()}
                  >
                    {reportsSyncing ? "Syncing Reports…" : "Sync Reports"}
                  </button>
                  <button type="button" className="btn btnSecondary btnSm" onClick={() => void handleCopyPortfolioSummary()}>
                    {copiedSummary ? "Copied Summary ✓" : "Copy Summary"}
                  </button>
                  <a className="btn btnSecondary btnSm" href={exportUrl} download style={{ textDecoration: "none" }}>
                    Export CSV
                  </a>
                  <button type="button" className="btn btnGhost btnSm" onClick={() => window.print()}>
                    Print / PDF
                  </button>
                </div>
              </div>

              <div className="toolbar noPrint">
                <select
                  className="input"
                  style={{ maxWidth: "280px" }}
                  value={reportsPkg}
                  onChange={(e) => {
                    setHoverChartIdx(null);
                    setReportsPkg(e.target.value);
                  }}
                >
                  <option value="">All Play Console Apps ({apps.length})</option>
                  {apps.map((a) => (
                    <option key={a.id} value={a.package_name}>
                      {a.display_name || a.package_name}
                    </option>
                  ))}
                </select>
                <div className="filterGroup">
                  {([7, 30, 90] as const).map((d) => (
                    <button
                      key={d}
                      type="button"
                      className={`filterBtn ${reportsDays === d ? "active" : ""}`}
                      onClick={() => {
                        setHoverChartIdx(null);
                        setReportsDays(d);
                      }}
                    >
                      Last {d} Days
                    </button>
                  ))}
                </div>
                <button
                  type="button"
                  className="btn btnGhost btnSm"
                  style={{ marginLeft: "auto" }}
                  onClick={() => setShowDataConnect((prev) => !prev)}
                >
                  {showDataConnect
                    ? "Hide Bulk Bucket Setup"
                    : rep?.gcs_config.configured
                    ? "Bulk Bucket Connected ✓"
                    : "Connect Play Console Bucket"}
                </button>
              </div>

              <div className="kpiGrid4">
                <div className="kpiHeroCard">
                  <div className="kpiLabel">
                    <span>Downloads</span>
                    <span className={`pill ${totals?.has_exact_stats ? "pillPass" : "pillBlue"}`}>
                      {totals?.has_exact_stats ? "Exact Bulk Sync" : "Public Store Tier"}
                    </span>
                  </div>
                  <div className="kpiVal">
                    {totals?.has_exact_stats
                      ? (totals.downloads_total ?? 0).toLocaleString()
                      : `${totals?.public_downloads_floor ?? 0}+`}
                  </div>
                  <div className="kpiSub">
                    {totals?.has_exact_stats
                      ? `Total installs over the last ${reportsDays} days`
                      : `Combined public Play Store tier (${totals?.published_apps ?? 0} live app(s))`}
                  </div>
                </div>

                <div className="kpiHeroCard kpiHeroGreen">
                  <div className="kpiLabel">
                    <span>Daily Active Users</span>
                    <span className="pill pillPass">Live API</span>
                  </div>
                  <div className="kpiVal">
                    {totals
                      ? totals.is_privacy_floored
                        ? `≤ ${totals.active_users_latest.toLocaleString()}`
                        : totals.active_users_latest.toLocaleString()
                      : "—"}
                  </div>
                  <div className="kpiSub">
                    {totals?.is_privacy_floored
                      ? "Google caps reporting at ≤10/day per app at early traffic"
                      : "Latest daily active users / devices"}
                  </div>
                </div>

                <div className="kpiHeroCard kpiHeroPurple">
                  <div className="kpiLabel">
                    <span>New Users ({reportsDays}d)</span>
                    {totals?.growth_7d_pct !== null && totals?.growth_7d_pct !== undefined && (
                      <span className={`pill ${totals.growth_7d_pct >= 0 ? "pillPass" : "pillWarn"}`}>
                        {totals.growth_7d_pct >= 0 ? `+${totals.growth_7d_pct}%` : `${totals.growth_7d_pct}%`}
                      </span>
                    )}
                  </div>
                  <div className="kpiVal">
                    {totals?.has_exact_stats ? (totals.new_users_total ?? 0).toLocaleString() : "Auto Bucket"}
                  </div>
                  <div className="kpiSub">
                    {totals?.has_exact_stats
                      ? "Unique first-time user installs in selected window"
                      : "Connect Bulk Bucket ID to stream daily acquisitions"}
                  </div>
                </div>

                <div className="kpiHeroCard kpiHeroAmber">
                  <div className="kpiLabel">
                    <span>{totals?.has_exact_stats ? "Uninstalls & Health" : "Crash & ANR Health"}</span>
                    <span className="pill pillPass">Healthy</span>
                  </div>
                  <div className="kpiVal">
                    {totals?.has_exact_stats
                      ? (totals.uninstalls_total ?? 0).toLocaleString()
                      : formatPercent(totals?.avg_crash_rate)}
                  </div>
                  <div className="kpiSub">
                    {totals?.has_exact_stats
                      ? `Uninstalls · Crash rate ${formatPercent(totals.avg_crash_rate)}${totals.conversion_rate_pct ? ` · Conv ${totals.conversion_rate_pct}%` : ""}`
                      : `Average crash rate · ANR rate ${formatPercent(totals?.avg_anr_rate)}`}
                  </div>
                </div>
              </div>

              {rep && rep.insights.length > 0 && (
                <div className="insightStrip">
                  <strong style={{ fontSize: "13px", color: "#1c3a57" }}>Plain-English Report Highlights</strong>
                  <ul>
                    {rep.insights.map((line, i) => (
                      <li key={i}>{line}</li>
                    ))}
                  </ul>
                </div>
              )}

              {showDataConnect && (
                <form
                  className="subBox noPrint"
                  onSubmit={(e) => void handleSaveGcsBucket(e)}
                  style={{ display: "grid", gap: "10px", marginBottom: "16px", borderColor: "#2563eb" }}
                >
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                    <h4 style={{ margin: 0 }}>Automatic Play Console Bulk Reports Sync</h4>
                    <button type="button" className="btn btnGhost btnSm" onClick={() => setShowDataConnect(false)}>
                      Close
                    </button>
                  </div>
                  <p style={{ margin: 0, fontSize: "12px", color: "#526375", lineHeight: 1.5 }}>
                    Paste your Google Cloud Storage URI from Play Console → <strong>Download reports → Statistics</strong> (starts with{" "}
                    <code>pubsite_prod_rev_...</code>). PlayGuard automatically downloads daily Downloads, New Users, Active Devices, Uninstalls &amp; Country breakdowns with your fixed service account.
                  </p>
                  <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
                    <input
                      className="input"
                      style={{ minWidth: "240px" }}
                      placeholder="pubsite_prod_rev_1234567890123456789"
                      value={gcsBucketDraft}
                      onChange={(e) => setGcsBucketDraft(e.target.value)}
                    />
                    <button type="submit" className="btn btnPrimary btnSm" disabled={gcsSaving}>
                      {gcsSaving ? "Connecting & Syncing…" : "Save & Auto-Sync Bucket"}
                    </button>
                  </div>
                  {rep?.gcs_config.last_sync_status && (
                    <div style={{ fontSize: "11px", color: "#415162" }}>{rep.gcs_config.last_sync_status}</div>
                  )}
                </form>
              )}

              <div className="chartCard">
                <div className="chartHeader">
                  <div>
                    <h4 style={{ margin: 0, font: "700 15px Manrope" }}>Daily Trend Visualization ({reportsDays} Days)</h4>
                    <span style={{ fontSize: "12px", color: "#607080" }}>
                      {totals?.has_exact_stats
                        ? "Showing exact Play Console daily statistics."
                        : "Showing live Play Developer Reporting API daily active users & crash stability."}
                    </span>
                  </div>
                  <div className="chartLegend noPrint">
                    <div className="filterGroup" style={{ marginRight: "4px" }}>
                      <button
                        type="button"
                        className={`filterBtn ${chartStyle === "area" ? "active" : ""}`}
                        onClick={() => setChartStyle("area")}
                      >
                        Area
                      </button>
                      <button
                        type="button"
                        className={`filterBtn ${chartStyle === "bars" ? "active" : ""}`}
                        onClick={() => setChartStyle("bars")}
                      >
                        Bars
                      </button>
                    </div>
                    {(
                      [
                        ["active_users", "Active Users", true],
                        ["downloads", "Downloads", Boolean(totals?.has_exact_stats)],
                        ["new_users", "New Users", Boolean(totals?.has_exact_stats)],
                        ["uninstalls", "Uninstalls", Boolean(totals?.has_exact_stats)],
                        ["crash_rate", "Crash Rate %", true],
                      ] as const
                    ).map(([mKey, mLabel, enabled]) => (
                      <button
                        key={mKey}
                        type="button"
                        disabled={!enabled}
                        className={`filterBtn ${activeMetricKey === mKey ? "active" : ""}`}
                        onClick={() => setChartMetric(mKey)}
                        title={!enabled ? "Connect Play Console Bulk Bucket ID to view this metric" : ""}
                      >
                        {mLabel}
                      </button>
                    ))}
                  </div>
                </div>

                {reportsLoading && series.length === 0 ? (
                  <div className="empty">Loading trend data…</div>
                ) : series.length === 0 ? (
                  <div className="empty">
                    Click <strong>Sync Reports</strong> above to pull the latest 30-day Play Console metrics.
                  </div>
                ) : (
                  <>
                    <div className="svgChartWrap">
                      <svg viewBox={`0 0 ${svgW} ${svgH}`} style={{ width: "100%", height: "228px", display: "block" }}>
                        <defs>
                          <linearGradient id="pgAreaGrad" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="0%" stopColor="#2563eb" stopOpacity="0.32" />
                            <stop offset="100%" stopColor="#2563eb" stopOpacity="0.02" />
                          </linearGradient>
                          <linearGradient id="pgBarGrad" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="0%" stopColor="#2563eb" />
                            <stop offset="100%" stopColor="#60a5fa" />
                          </linearGradient>
                        </defs>
                        {[0, 0.25, 0.5, 0.75, 1].map((t) => {
                          const y = padT + plotH * (1 - t);
                          const tickVal = activeMetricKey === "crash_rate" ? (maxChartVal * t).toFixed(2) : Math.round(maxChartVal * t);
                          return (
                            <g key={t}>
                              <line x1={padL} y1={y} x2={svgW - padR} y2={y} stroke="#e6ecf3" strokeDasharray="3 3" />
                              <text x={padL - 8} y={y + 4} textAnchor="end" fontSize="10" fill="#64748b">
                                {tickVal}
                              </text>
                            </g>
                          );
                        })}

                        {chartStyle === "area" ? (
                          <>
                            {areaPath && <path d={areaPath} fill="url(#pgAreaGrad)" />}
                            {linePath && <path d={linePath} fill="none" stroke="#2563eb" strokeWidth="2.5" strokeLinecap="round" />}
                          </>
                        ) : (
                          points.map((p, i) => {
                            const barW = Math.max(4, Math.min(20, (plotW / Math.max(1, points.length)) * 0.65));
                            const barH = Math.max(2, padT + plotH - p.y);
                            return (
                              <rect
                                key={p.pt.date}
                                x={p.x - barW / 2}
                                y={p.y}
                                width={barW}
                                height={barH}
                                rx="3"
                                fill={hoverChartIdx === i ? "#1d4ed8" : "url(#pgBarGrad)"}
                                opacity={hoverChartIdx === i ? 1 : 0.85}
                                onMouseEnter={() => setHoverChartIdx(i)}
                                style={{ cursor: "pointer" }}
                              />
                            );
                          })
                        )}

                        {points.map((p, i) => (
                          <g key={p.pt.date} onMouseEnter={() => setHoverChartIdx(i)} style={{ cursor: "pointer" }}>
                            {chartStyle === "area" && (
                              <circle
                                cx={p.x}
                                cy={p.y}
                                r={hoverChartIdx === i ? 5 : 3}
                                fill={hoverChartIdx === i ? "#1d4ed8" : "#2563eb"}
                                stroke="#ffffff"
                                strokeWidth="1.5"
                              />
                            )}
                            {(i === 0 || i === points.length - 1 || i === Math.floor(points.length / 2)) && (
                              <text x={p.x} y={svgH - 8} textAnchor="middle" fontSize="10" fill="#64748b">
                                {p.pt.date.slice(5)}
                              </text>
                            )}
                          </g>
                        ))}
                      </svg>
                    </div>
                    {activeHover && (
                      <div className="chartTooltip">
                        <strong>Date: {activeHover.pt.date}</strong>
                        <span>
                          Active Users:{" "}
                          <strong>
                            {totals?.is_privacy_floored && !totals?.has_exact_stats
                              ? `≤ ${activeHover.pt.active_users}`
                              : activeHover.pt.active_users.toLocaleString()}
                          </strong>
                        </span>
                        {activeHover.pt.downloads !== null && (
                          <span>
                            Downloads: <strong>{activeHover.pt.downloads.toLocaleString()}</strong>
                          </span>
                        )}
                        {activeHover.pt.new_users !== null && (
                          <span>
                            New Users: <strong>{activeHover.pt.new_users.toLocaleString()}</strong>
                          </span>
                        )}
                        {activeHover.pt.uninstalls !== null && (
                          <span>
                            Uninstalls: <strong>{activeHover.pt.uninstalls.toLocaleString()}</strong>
                          </span>
                        )}
                        <span>
                          Crash Rate:{" "}
                          <strong>
                            {activeHover.pt.crash_rate !== null ? `${(activeHover.pt.crash_rate * 100).toFixed(2)}%` : "0.00%"}
                          </strong>
                        </span>
                      </div>
                    )}
                  </>
                )}
              </div>

              <div className="twoCol" style={{ marginTop: 0, marginBottom: "16px" }}>
                <div className="subBox">
                  <h4>App Comparison (Active Users &amp; Readiness)</h4>
                  <div className="countryBarList">
                    {appRows.map((r) => {
                      const pct = Math.max(8, Math.round(((r.daily_active_users ?? 0) / maxCompareActive) * 100));
                      return (
                        <div className="compareRow" key={r.application_id}>
                          <span style={{ fontWeight: 600, color: "#1e293b", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                            {r.display_name}
                          </span>
                          <div className="barTrack">
                            <div className="barFill" style={{ width: `${pct}%` }} />
                          </div>
                          <span style={{ textAlign: "right", color: "#475569", fontWeight: 600 }}>
                            {r.downloads_badge ?? `${r.daily_active_users ?? 0} DAU`}
                          </span>
                        </div>
                      );
                    })}
                  </div>
                </div>

                <div className="subBox">
                  <h4>Top Countries by Downloads</h4>
                  {countries.length === 0 ? (
                    <div style={{ fontSize: "12px", color: "#526375", lineHeight: 1.55 }}>
                      <p style={{ margin: "0 0 8px" }}>
                        Connect your Play Console Bulk Bucket ID (<code>pubsite_prod_rev_...</code>) above to auto-load per-country downloads, new users, and active devices.
                      </p>
                      <button type="button" className="btn btnSecondary btnSm" onClick={() => setShowDataConnect(true)}>
                        Connect Bulk Bucket Now
                      </button>
                    </div>
                  ) : (
                    <div className="countryBarList">
                      {countries.slice(0, 8).map((c) => {
                        const val = Math.max(c.downloads, c.active_devices);
                        const pct = Math.max(4, Math.round((val / maxCountryDl) * 100));
                        return (
                          <div className="countryBarRow" key={c.country}>
                            <span style={{ fontWeight: 600, color: "#1e293b" }}>{c.country}</span>
                            <div className="barTrack">
                              <div className="barFill" style={{ width: `${pct}%` }} />
                            </div>
                            <span style={{ textAlign: "right", color: "#475569", fontWeight: 600 }}>
                              {c.downloads.toLocaleString()} dl
                            </span>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              </div>

              <div className="subBox" style={{ background: "#ffffff" }}>
                <h4>All Apps Downloads, Users &amp; Policy Report</h4>
                <div className="tableWrap">
                  <table className="dataTable">
                    <thead>
                      <tr>
                        <th>App</th>
                        <th>Store Downloads</th>
                        <th>Daily Active Users</th>
                        <th>New Users ({reportsDays}d)</th>
                        <th>Rating</th>
                        <th>Crash Rate</th>
                        <th>Risk Score</th>
                        <th className="noPrint">Open</th>
                      </tr>
                    </thead>
                    <tbody>
                      {appRows.map((row) => (
                        <tr key={row.application_id}>
                          <td>
                            <div className="appIdentity">
                              {row.icon_url ? (
                                <img className="appAvatar" style={{ width: "32px", height: "32px" }} src={row.icon_url} alt={row.display_name} />
                              ) : (
                                <div className="appAvatarFallback" style={{ width: "32px", height: "32px", fontSize: "13px" }}>
                                  {row.display_name.slice(0, 1).toUpperCase()}
                                </div>
                              )}
                              <div>
                                <strong>{row.display_name}</strong>
                                <div className="appPkg">{row.package_name}</div>
                              </div>
                            </div>
                          </td>
                          <td>
                            {row.downloads_period !== null ? (
                              <strong>{row.downloads_period.toLocaleString()}</strong>
                            ) : row.downloads_badge ? (
                              <span className="pill pillBlue">{row.downloads_badge}</span>
                            ) : (
                              <span className="pill pillMuted">{row.public_live ? "Live" : "Unpublished"}</span>
                            )}
                          </td>
                          <td>
                            {row.daily_active_users !== null
                              ? row.is_privacy_floored
                                ? `≤ ${row.daily_active_users}`
                                : row.daily_active_users.toLocaleString()
                              : "—"}
                          </td>
                          <td>{row.new_users_period !== null ? row.new_users_period.toLocaleString() : "—"}</td>
                          <td>
                            {row.rating_value ? `★ ${row.rating_value} (${row.rating_count ?? 0})` : "No rating yet"}
                          </td>
                          <td>{formatPercent(row.crash_rate)}</td>
                          <td>
                            <span
                              className={`pill ${
                                (row.risk_score ?? 0) >= 50
                                  ? "pillBlock"
                                  : (row.risk_score ?? 0) >= 15
                                  ? "pillWarn"
                                  : "pillPass"
                              }`}
                            >
                              {row.risk_score ?? 0} / 100
                            </span>
                          </td>
                          <td className="noPrint">
                            <button
                              type="button"
                              className="btn btnGhost btnSm"
                              onClick={() => openAppChanges(row.application_id)}
                            >
                              Fixes →
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </section>
          );
        })()}

        {activeTab === "apps" && (
          <section className="panel">
            <div className="panelHead">
              <div>
                <h3>Apps &amp; Releases</h3>
                <p>Register apps, scan release builds, and resolve policy blockers before publishing.</p>
              </div>
              <div className="panelActions">
                <button type="button" className="btn btnPrimary btnSm" onClick={() => setShowCreateApp((value) => !value)}>
                  {showCreateApp ? "Close create app" : "Create new app"}
                </button>
                <button type="button" className="btn btnSecondary btnSm" disabled={checkingAll} onClick={() => void handleCheckNewAppsOnly()}>
                  {checkingAll ? "Checking…" : "Detect Play Console apps"}
                </button>
              </div>
            </div>

            {showCreateApp && (
              <form className="appCreatePanel" onSubmit={handleCreateAppFromBuild}>
                <div className="appCreateIntro">
                  <span className="appCreateIcon">＋</span>
                  <div>
                    <h4>Create app &amp; scan release</h4>
                    <p>Upload a release APK for a local static safety check. This does not publish to Google Play.</p>
                  </div>
                </div>
                <div className="appCreateFields">
                  <label>App name<input className="input" value={createDisplayName} onChange={(e) => setCreateDisplayName(e.target.value)} placeholder="My new app" /></label>
                  <label>Android package ID<input required className="input" value={createPackageName} onChange={(e) => setCreatePackageName(e.target.value)} placeholder="com.example.app" pattern="[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)+" /></label>
                  <label className="uploadField">Release APK<input required type="file" accept=".apk,application/vnd.android.package-archive" onChange={(e) => setCreateBuildFile(e.target.files?.[0] ?? null)} /><small>{createBuildFile ? `${createBuildFile.name} selected` : "APK only · max 350 MB"}</small></label>
                </div>
                <div className="appCreateFooter">
                  <span>PlayGuard checks permissions, manifest flags, SDK signals, secrets, and signing metadata.</span>
                  <button type="submit" className="btn btnPrimary" disabled={createAppBusy}>{createAppBusy ? "Scanning build…" : "Create & scan app"}</button>
                </div>
              </form>
            )}

            <div className="toolbar">
              <input
                className="input"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search app name or package ID..."
              />
              <div className="filterGroup">
                {(
                  [
                    ["all", `All (${apps.length})`],
                    ["safe", `Safe (${safeCount})`],
                    ["medium", `Needs Changes (${mediumCount})`],
                    ["high", `High Risk (${highRiskCount})`],
                    ["in_review", `In Review (${inReviewAppsCount})`],
                  ] as const
                ).map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    className={`filterBtn ${appFilter === key ? "active" : ""}`}
                    onClick={() => setAppFilter(key)}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            {filteredApps.length === 0 ? (
              <div className="empty">No apps match this filter.</div>
            ) : (
              <div className="tableWrap">
                <table className="dataTable">
                  <thead>
                    <tr>
                      <th>App</th>
                      <th>Downloads / Users</th>
                      <th style={{ width: "160px" }}>Risk Score</th>
                      <th>Status</th>
                      <th>Top Change Needed</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filteredApps.map((app) => {
                      const audit = app.latest_policy_audit;
                      const rm = riskMeta(audit);
                      const fixes = sortedActionableFindings(audit);
                      const ps = audit?.listing_summary.public_store;
                      const vit = app.latest_vitals;
                      return (
                        <tr key={app.id}>
                          <td>
                            <div className="appIdentity">
                              {ps?.icon_url ? (
                                <img className="appAvatar" style={{ width: "34px", height: "34px" }} src={ps.icon_url} alt={app.display_name || app.package_name} />
                              ) : (
                                <div className="appAvatarFallback" style={{ width: "34px", height: "34px", fontSize: "13px" }}>
                                  {(app.display_name || app.package_name).slice(0, 1).toUpperCase()}
                                </div>
                              )}
                              <div>
                                <strong>{app.display_name || app.package_name}</strong>
                                <div className="appPkg">{app.package_name}</div>
                              </div>
                            </div>
                          </td>
                          <td>
                            <div style={{ display: "flex", gap: "5px", flexWrap: "wrap" }}>
                              {ps?.downloads_badge && <span className="pill pillBlue">{ps.downloads_badge}</span>}
                              <span className="pill pillMuted">
                                {vit?.distinct_users !== null && vit?.distinct_users !== undefined
                                  ? vit.distinct_users === 10
                                    ? "≤10 DAU"
                                    : `${vit.distinct_users} DAU`
                                  : "—"}
                              </span>
                            </div>
                          </td>
                          <td>
                            <div className={`riskRow ${rm.textCls}`} style={{ marginBottom: "4px" }}>
                              <span>{audit ? `${rm.score} / 100` : "—"}</span>
                            </div>
                            <div className="riskBar">
                              <div className={`riskFill ${rm.fillCls}`} style={{ width: `${rm.score}%` }} />
                            </div>
                          </td>
                          <td>
                            <span className={rm.pillCls}>{rm.label}</span>
                          </td>
                          <td style={{ maxWidth: "260px" }}>
                            {fixes[0] ? fixes[0].title : audit ? "No changes needed" : "Not checked yet"}
                          </td>
                          <td>
                            <div style={{ display: "flex", gap: "6px", flexWrap: "wrap" }}>
                              <button
                                type="button"
                                className="btn btnPrimary btnSm"
                                onClick={() => openAppChanges(app.id)}
                              >
                                What to Change
                              </button>
                              <button
                                type="button"
                                className="btn btnGhost btnSm"
                                disabled={checkingAppId === app.id || checkingAll}
                                onClick={() => void handleCheckSingleApp(app.id)}
                              >
                                {checkingAppId === app.id ? "Checking…" : "Check"}
                              </button>
                              <button
                                type="button"
                                className="btn btnGhost btnSm"
                                onClick={() => void handleDeleteApp(app.id)}
                              >
                                Remove
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}

            <div className="addFormToggleRow">
              <span>Need to track an app by package ID?</span>
              <button type="button" className="btn btnSecondary btnSm" onClick={() => setShowManualAppAdd((open) => !open)}>
                {showManualAppAdd ? "Cancel" : "Add package manually"}
              </button>
            </div>
            {showManualAppAdd && <form className="addForm" onSubmit={(event) => void handleAddApp(event)}>
              <input
                required
                className="input"
                value={packageName}
                onChange={(e) => setPackageName(e.target.value)}
                placeholder="Optional: watch package manually (com.example.app)"
                pattern="[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)+"
              />
              <input
                className="input"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                placeholder="App name (optional)"
              />
              <button type="submit" className="btn btnSecondary">
                Add App
              </button>
            </form>}
          </section>
        )}

        {activeTab === "billing" && (
          <section className="panel billingPanel">
            <div className="panelHead">
              <div>
                <h3>Client billing</h3>
                <p>Weekly rent runs in 7-day cycles from the live date. Transfers have a one-time live payment.</p>
              </div>
              {canManageBilling && (
                <button
                  type="button"
                  className={`btn btnSm ${showBillingAppAdd ? "btnSecondary" : "btnPrimary"}`}
                  aria-expanded={showBillingAppAdd}
                  aria-controls="billing-add-form"
                  disabled={billingAdding}
                  onClick={() => {
                    if (showBillingAppAdd) {
                      setBillingClientName("");
                      setBillingAddCurrency("INR");
                      setBillingAppIds([]);
                      setBillingAddTransferOnly(false);
                    }
                    setShowBillingAppAdd(!showBillingAppAdd);
                  }}
                >
                  {showBillingAppAdd ? "Cancel add" : <><span aria-hidden="true">+</span> Add apps to client</>}
                </button>
              )}
            </div>

            {canManageBilling && (
              <div id="billing-add-form" hidden={!showBillingAppAdd}>
                {showBillingAppAdd && (billableApps.length > 0 || billingAdding ? (
                  <form className="billingAddForm" onSubmit={(event) => void handleAddBillingApps(event)}>
                    <div className="billingAddClient">
                      <label className="billingClientSelect">
                        Client
                        <input className="input" list="billing-clients" value={billingClientName} onChange={(event) => setBillingClientName(event.target.value)} placeholder="Select or type client name" maxLength={255} required autoFocus disabled={billingAdding} />
                        <datalist id="billing-clients">
                          {billingClientOptions.map((name) => <option key={name} value={name} />)}
                        </datalist>
                      </label>
                      <label className="billingClientSelect">
                        Billing type for selected apps
                        <select className="input" value={billingAddTransferOnly ? "transfer" : "rent"} onChange={(event) => setBillingAddTransferOnly(event.target.value === "transfer")} disabled={billingAdding}>
                          <option value="rent">Weekly rent</option>
                          <option value="transfer">Transfer only</option>
                        </select>
                      </label>
                      <label className="billingClientSelect">
                        Currency
                        <select className="input" value={billingAddCurrency} onChange={(event) => setBillingAddCurrency(event.target.value)} disabled={billingAdding}>
                          <option value="INR">INR · ₹</option>
                          <option value="USD">USD · $</option>
                        </select>
                      </label>
                    </div>
                    <fieldset className="billingAppPicker" disabled={billingAdding}>
                      <legend>Apps to add</legend>
                      <div className="clientAppOptions">
                        {billableApps.map((app) => (
                          <label className="clientAppOption" key={app.id}>
                            <input type="checkbox" checked={billingAppIds.includes(app.id)} onChange={(event) => setBillingAppIds((ids) => event.target.checked ? [...ids, app.id] : ids.filter((id) => id !== app.id))} />
                            <span className="clientAppName">{app.display_name || app.package_name}</span>
                          </label>
                        ))}
                      </div>
                    </fieldset>
                    <button className="btn btnPrimary btnSm" type="submit" disabled={billingAdding || !billingClientName.trim() || billingAppIds.length === 0}>
                      {billingAdding ? "Adding…" : billingAppIds.length === 1 ? "Add 1 app" : billingAppIds.length ? `Add ${billingAppIds.length} apps` : "Add selected apps"}
                    </button>
                  </form>
                ) : (
                  <div className="empty">{apps.length ? "All connected apps are already in billing." : "Connect an app before adding it to billing."}</div>
                ))}
              </div>
            )}

            {billingSummary && (
              <>
                <div className="billingTotalsCurrency" role="group" aria-label="Billing total currency">
                  <span>Show totals in</span>
                  <button type="button" className={billingTotalCurrency === "INR" ? "active" : ""} aria-pressed={billingTotalCurrency === "INR"} onClick={() => setBillingTotalCurrency("INR")}>₹ INR</button>
                  <button type="button" className={billingTotalCurrency === "USD" ? "active" : ""} aria-pressed={billingTotalCurrency === "USD"} onClick={() => setBillingTotalCurrency("USD")}>$ USD</button>
                </div>
                <div className="billingSummaryGrid">
                  <div className="billingSummaryCard"><small>Apps in billing</small><strong>{billingSummary.app_count}</strong></div>
                  <div className="billingSummaryCard paidSummary"><small>Paid this week · {billingSummary.paid_this_week_count}</small><strong>{billingTotalsByCurrency(billingRecords, "paid", billingSummary.usd_to_inr_rate, billingTotalCurrency)}</strong></div>
                  <div className="billingSummaryCard dueSummary"><small>Unpaid this week · {billingSummary.unpaid_this_week_count}</small><strong>{billingTotalsByCurrency(billingRecords, "unpaid", billingSummary.usd_to_inr_rate, billingTotalCurrency)}</strong></div>
                  <div className="billingSummaryCard liveSummary"><small>First live paid · {billingSummary.first_live_paid_count}</small><strong>{billingTotalsByCurrency(billingRecords, "firstLive", billingSummary.usd_to_inr_rate, billingTotalCurrency)}</strong></div>
                </div>
              </>
            )}

            {billingRecords.length === 0 ? (
              <div className="empty">No apps in billing yet.</div>
            ) : (
              <div className="billingClientGroups">
                {[...billingGroups].map(([clientName, records]) => (
                  <section className="billingClientGroup" key={clientName}>
                    <div className="billingClientGroupHead">
                      <h4>{clientName}</h4>
                      <span>{records.length} {records.length === 1 ? "app" : "apps"}</span>
                    </div>
                    <div className="billingGrid">
                      {records.map((record) => {
                        const draft = canManageBilling ? billingDrafts[record.application_id] : undefined;
                        const currency = record.currency || "USD";
                        const paymentPaid = record.transfer_only ? record.first_live_paid : record.current_week_paid;
                        const paymentStatus = record.transfer_only
                          ? (paymentPaid ? "Transfer paid" : "Transfer payment due")
                          : (paymentPaid ? "Paid this week" : "Payment due");
                        return (
                          <article className="billingCard" key={record.application_id}>
                            <div className="billingCardHead">
                              <div>
                                <span className="billingAppIcon">{(record.app_name || record.package_name).slice(0, 1).toUpperCase()}</span>
                                <div>
                                  <h5>{record.app_name || record.package_name}</h5>
                                  <small>{record.package_name}{record.transfer_only && " · Transfer only"}</small>
                                </div>
                              </div>
                              <span className={`billingStatus ${paymentPaid ? "paid" : "unpaid"}`}>
                                {paymentStatus}
                              </span>
                            </div>

                            {draft ? (
                              <form className="billingEditForm" onSubmit={(event) => {
                                event.preventDefault();
                                if (!billingActionPending) void handleSaveBilling(record);
                              }}>
                                <fieldset className="billingFields" disabled={billingSavingId === record.application_id}>
                                  <label>Client name<input className="input" value={draft.client_name} onChange={(e) => updateBillingDraft(record.application_id, "client_name", e.target.value)} placeholder="Client or company" autoFocus /></label>
                                  <label>Live date<input className="input" type="date" value={draft.live_date} onChange={(e) => updateBillingDraft(record.application_id, "live_date", e.target.value)} /></label>
                                  <label>
                                    Billing type
                                    <select className="input" value={draft.transfer_only ? "transfer" : "rent"} onChange={(e) => updateBillingDraft(record.application_id, "transfer_only", e.target.value === "transfer")}>
                                      <option value="rent">Weekly rent</option>
                                      <option value="transfer">Transfer only</option>
                                    </select>
                                  </label>
                                  {!draft.transfer_only && <label>Weekly amount<input className="input" type="number" min="0" step="any" value={draft.weekly_amount} onChange={(e) => updateBillingDraft(record.application_id, "weekly_amount", e.target.value)} placeholder="0.00" /></label>}
                                  <label>{draft.transfer_only ? "Live amount" : "First live amount"}<input className="input" type="number" min="0" step="any" value={draft.first_live_paid_amount} onChange={(e) => updateBillingDraft(record.application_id, "first_live_paid_amount", e.target.value)} placeholder="0.00" /></label>
                                  <label>Currency<select className="input" value={draft.currency} onChange={(e) => updateBillingDraft(record.application_id, "currency", e.target.value)}><option value="INR">INR · ₹</option><option value="USD">USD · $</option></select></label>
                                  <label className="billingNotesField">Notes<textarea className="input" rows={3} value={draft.notes} onChange={(e) => updateBillingDraft(record.application_id, "notes", e.target.value)} placeholder="Client reminders or billing terms" /></label>
                                </fieldset>
                                <div className="billingActions">
                                  <button type="button" className="btn btnGhost btnSm" disabled={billingSavingId === record.application_id} onClick={() => closeBillingEdit(record.application_id)}>Cancel</button>
                                  <button type="submit" className="btn btnPrimary btnSm" disabled={billingActionPending}>{billingSavingId === record.application_id ? "Saving…" : "Save"}</button>
                                </div>
                              </form>
                            ) : (
                              <>
                                <dl className="billingInfoGrid">
                                  {!record.transfer_only && <div><dt>Weekly amount</dt><dd>{record.weekly_amount == null ? "Not set" : `${currency} ${record.weekly_amount.toFixed(2)}`}</dd></div>}
                                  <div><dt>{record.transfer_only ? "Live amount" : "First live payment"}</dt><dd>
                                    {record.first_live_paid_amount == null ? (record.first_live_paid ? "Paid" : "Not set") : `${currency} ${record.first_live_paid_amount.toFixed(2)}${record.first_live_paid ? " · Paid" : ""}`}
                                  </dd></div>
                                  <div><dt>Live date</dt><dd>{record.live_date || "Not set"}</dd></div>
                                  {!record.transfer_only && <div><dt>Current week starts</dt><dd>{record.current_week_start}</dd></div>}
                                </dl>
                                {record.notes && (
                                  <details className="billingDetails">
                                    <summary>Notes</summary>
                                    <p className="billingNotes">{record.notes}</p>
                                  </details>
                                )}
                                {record.recent_payments.length > 0 && (
                                  <details className="billingDetails">
                                    <summary>{record.transfer_only ? "Past weekly payments" : "Recent payments"}</summary>
                                    <ul className="billingHistory">
                                      {record.recent_payments.slice(0, 4).map((payment) => (
                                        <li key={payment.week_start} className={payment.paid ? "historyPaid" : "historyUnpaid"}>
                                          {payment.week_start} · {payment.paid ? `${currency} ${payment.amount.toFixed(2)} paid` : "unpaid"}
                                        </li>
                                      ))}
                                    </ul>
                                  </details>
                                )}
                                {canManageBilling && (
                                  <div className="billingActions">
                                    <button type="button" className="btn btnSecondary btnSm" disabled={billingActionPending} onClick={() => startBillingEdit(record)}>Edit</button>
                                    {!record.transfer_only && (
                                      <button type="button" className={`btn btnSm ${record.current_week_paid ? "btnGhost" : "btnPrimary"}`} disabled={billingActionPending} onClick={() => void handleTogglePayment(record)}>
                                        {billingPaymentId === record.application_id ? "Updating…" : record.current_week_paid ? "Mark unpaid" : "Mark paid"}
                                      </button>
                                    )}
                                    <button type="button" className={`btn btnSm ${record.first_live_paid ? "btnGhost" : "btnSecondary"}`} disabled={billingActionPending} onClick={() => void handleToggleFirstLivePayment(record)}>
                                      {record.transfer_only
                                        ? (record.first_live_paid ? "Mark transfer unpaid" : "Mark transfer paid")
                                        : (record.first_live_paid ? "Mark first live unpaid" : "Mark first live paid")}
                                    </button>
                                  </div>
                                )}
                              </>
                            )}
                          </article>
                        );
                      })}
                    </div>
                  </section>
                ))}
              </div>
            )}
          </section>
        )}

        {activeTab === "policy" && (
          <section className="panel">
            <div className="panelHead">
              <div>
                <h3>Step-by-Step Fix Guide</h3>
                <p>Select an app to see its exact Risk Score and what to change to become Safe.</p>
              </div>
              <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
                <select
                  className="input"
                  style={{ minWidth: "240px", flex: "none" }}
                  value={selectedApp ? String(selectedApp.id) : ""}
                  onChange={(e) => setSelectedAppId(Number(e.target.value))}
                >
                  {apps.map((app) => {
                    const score = app.latest_policy_audit?.risk_score;
                    return (
                      <option key={app.id} value={String(app.id)}>
                        {app.display_name || app.package_name}
                        {score !== undefined ? ` (Risk ${score}/100)` : ""}
                      </option>
                    );
                  })}
                </select>
                {selectedApp && (
                  <button
                    type="button"
                    className="btn btnPrimary btnSm"
                    disabled={checkingAppId === selectedApp.id || checkingAll}
                    onClick={() => void handleCheckSingleApp(selectedApp.id)}
                  >
                    {checkingAppId === selectedApp.id ? "Checking…" : "Re-check App"}
                  </button>
                )}
              </div>
            </div>

            {!selectedApp ? (
              <div className="empty">No apps available yet.</div>
            ) : !selectedApp.latest_policy_audit ? (
              <div className="empty">
                <p>
                  <strong>{selectedApp.display_name || selectedApp.package_name}</strong> has not been checked yet.
                </p>
                <button
                  type="button"
                  className="btn btnPrimary"
                  disabled={checkingAppId === selectedApp.id}
                  onClick={() => void handleCheckSingleApp(selectedApp.id)}
                >
                  {checkingAppId === selectedApp.id ? "Checking Play Console…" : "Check App Now"}
                </button>
              </div>
            ) : (
              (() => {
                const audit = selectedApp.latest_policy_audit;
                const rm = riskMeta(audit);
                const fixes = sortedActionableFindings(audit);
                const ca = audit.listing_summary.country_availability;
                const ps = audit.listing_summary.public_store;
                const clues = audit.summary.compliance_clues;
                const removeList = clues?.countries_to_remove ?? [];
                const alreadyRemoved = clues?.already_removed_countries ?? [];
                const isSimulatedGambling = clues?.classification === "simulated_gambling";
                const isNoRealMoneyReview = Boolean(
                  clues?.is_gambling_related && !clues?.is_real_money_signal && !isSimulatedGambling
                );

                return (
                  <>
                    <div className="subBox" style={{ marginBottom: "16px" }}>
                      <div style={{ display: "flex", justifyContent: "space-between", gap: "12px", alignItems: "center", flexWrap: "wrap" }}>
                        <div>
                          <h4 style={{ margin: 0 }}>AI evidence review</h4>
                          <p style={{ margin: "4px 0 0" }}>Checks the meaning of the listing and available APK evidence. It cannot inspect gameplay from a listing alone.</p>
                        </div>
                        <button type="button" className="btn btnPrimary btnSm" disabled={aiReviewLoading} onClick={() => void handleAIReview(selectedApp.id)}>
                          {aiReviewLoading ? "Reviewing…" : "Run AI review"}
                        </button>
                      </div>
                      {aiReview && aiReviewAppId === selectedApp.id && (
                        <div style={{ marginTop: "12px", display: "grid", gap: "8px" }}>
                          <strong>{aiReview.classification.replaceAll("_", " ")} · {aiReview.confidence} confidence</strong>
                          <p style={{ margin: 0 }}>{aiReview.explanation}</p>
                          {aiReview.problems.map((problem, index) => (
                            <div key={index} className="subBox">
                              <strong>{problem.issue}</strong>
                              <p>Evidence: {problem.evidence}</p>
                              <p>Action: {problem.action}</p>
                            </div>
                          ))}
                          {aiReview.missing_evidence.length > 0 && <p style={{ margin: 0 }}>Still needed: {aiReview.missing_evidence.join("; ")}</p>}
                          <p style={{ margin: 0 }}>Countries: {aiReview.country_action === "no_change" ? "No country change suggested" : "Verify eligibility using the actual payment flow and Play Console declarations"}.</p>
                        </div>
                      )}
                    </div>
                    <div className="scoreHero">
                      <div style={{ flex: 1, minWidth: "220px" }}>
                        <div style={{ display: "flex", alignItems: "center", gap: "10px", marginBottom: "8px" }}>
                          <span className={`scoreBig ${rm.textCls}`}>{rm.score} / 100</span>
                          <span className={rm.pillCls}>{rm.label}</span>
                          <span style={{ fontSize: "12px", color: "#607080" }}>
                            Build {audit.audited_version_code ?? "?"} · Checked {formatTimestamp(audit.audited_at)}
                          </span>
                        </div>
                        <div className="riskBar" style={{ maxWidth: "420px", height: "9px" }}>
                          <div className={`riskFill ${rm.fillCls}`} style={{ width: `${rm.score}%` }} />
                        </div>
                        {isSimulatedGambling && (
                          <div className="simBanner" style={{ marginTop: "10px" }}>
                            <strong>Simulated / no-real-money signals detected.</strong> Country removal is not recommended by this scan alone; verify Content Rating and local age-rating requirements.
                          </div>
                        )}
                        {isNoRealMoneyReview && (
                          <div className="simBanner" style={{ marginTop: "10px" }}>
                            <strong>No explicit real-money evidence found.</strong> Isolated game words do not trigger country-removal advice. Confirm whether the app uses only virtual items or points.
                          </div>
                        )}
                      </div>
                      <div style={{ display: "flex", flexDirection: "column", gap: "8px", alignItems: "flex-start", maxWidth: "360px" }}>
                        <div style={{ fontSize: "13px", color: "#364758" }}>
                          {fixes.length === 0 ? (
                            <strong>Ready for Play Store — 0 changes needed.</strong>
                          ) : (
                            <strong>
                              Make the {fixes.length} change(s) below to lower this score toward 0.
                            </strong>
                          )}
                        </div>
                        <button
                          type="button"
                          className="btn btnPrimary btnSm"
                          disabled={editorLoading}
                          onClick={() => {
                            if (editingAppId === selectedApp.id) {
                              closeListingEditor();
                            } else {
                              void openListingEditor(selectedApp.id);
                            }
                          }}
                        >
                          {editorLoading && editingAppId === selectedApp.id
                            ? "Loading Store Listing…"
                            : editingAppId === selectedApp.id
                            ? "Close Store Editor"
                            : "Edit Store Description & Email"}
                        </button>
                      </div>
                    </div>

                    {editingAppId === selectedApp.id && (
                      <div className="subBox" style={{ marginBottom: "16px", borderColor: "#2563eb" }}>
                        <div
                          style={{
                            display: "flex",
                            justifyContent: "space-between",
                            alignItems: "flex-start",
                            gap: "10px",
                            flexWrap: "wrap",
                            marginBottom: "10px",
                          }}
                        >
                          <div>
                            <h4 style={{ margin: 0 }}>Edit Play Store Listing (Direct Save)</h4>
                            <p style={{ margin: "4px 0 0", fontSize: "12px", color: "#526375", lineHeight: 1.5 }}>
                              <strong>Can change directly here:</strong> Title, Short &amp; Full Description, Support Email &amp; Website.{" "}
                              <strong>Play Console / APK only:</strong> Unchecking Countries / regions, Age Rating / App Content forms, and APK permissions.
                            </p>
                          </div>
                          <button type="button" className="btn btnGhost btnSm" onClick={closeListingEditor}>
                            Close
                          </button>
                        </div>

                        {editorLoading && !editorDraft ? (
                          <div style={{ fontSize: "13px", color: "#526375", padding: "10px 0" }}>
                            Loading full untruncated Play Store listing…
                          </div>
                        ) : editorDraft && editingListing ? (
                          <form onSubmit={(e) => void handleSaveStoreListing(e)} style={{ display: "grid", gap: "12px" }}>
                            {editingListing.available_languages.length > 1 && (
                              <label style={{ display: "grid", gap: "4px", fontSize: "12px", fontWeight: 600 }}>
                                Store Language
                                <select
                                  className="input"
                                  style={{ maxWidth: "220px", flex: "none" }}
                                  value={editorDraft.language}
                                  disabled={editorLoading || editorSaving}
                                  onChange={(e) => void openListingEditor(selectedApp.id, e.target.value)}
                                >
                                  {editingListing.available_languages.map((lang) => (
                                    <option key={lang} value={lang}>
                                      {lang}
                                    </option>
                                  ))}
                                </select>
                              </label>
                            )}

                            <div style={{ display: "flex", gap: "8px", flexWrap: "wrap", alignItems: "center" }}>
                              <span style={{ fontSize: "12px", fontWeight: 700, color: "#364758" }}>
                                Quick Risk Cleanup Preview:
                              </span>
                              <button
                                type="button"
                                className="btn btnGhost btnSm"
                                onClick={() => previewCleanRiskWords("age18")}
                              >
                                Remove &ldquo;18+&rdquo; Mentions
                              </button>
                              <button
                                type="button"
                                className="btn btnGhost btnSm"
                                onClick={() => previewCleanRiskWords("casino")}
                              >
                                Replace Real-Money Words
                              </button>
                              <button
                                type="button"
                                className="btn btnGhost btnSm"
                                onClick={() => previewCleanRiskWords("spam")}
                              >
                                Clean Promo / #1 Words
                              </button>
                            </div>

                            <label style={{ display: "grid", gap: "4px", fontSize: "12px", fontWeight: 600 }}>
                              <span style={{ display: "flex", justifyContent: "space-between" }}>
                                <span>App Title</span>
                                <span style={{ color: editorDraft.title.length > 50 ? "#b91c1c" : "#607080" }}>
                                  {editorDraft.title.length} / 50
                                </span>
                              </span>
                              <input
                                className="input"
                                style={{ width: "100%" }}
                                maxLength={50}
                                required
                                value={editorDraft.title}
                                onChange={(e) =>
                                  setEditorDraft((prev) => (prev ? { ...prev, title: e.target.value } : prev))
                                }
                              />
                            </label>

                            <label style={{ display: "grid", gap: "4px", fontSize: "12px", fontWeight: 600 }}>
                              <span style={{ display: "flex", justifyContent: "space-between" }}>
                                <span>Short Description</span>
                                <span
                                  style={{ color: editorDraft.short_description.length > 80 ? "#b91c1c" : "#607080" }}
                                >
                                  {editorDraft.short_description.length} / 80
                                </span>
                              </span>
                              <input
                                className="input"
                                style={{ width: "100%" }}
                                maxLength={80}
                                value={editorDraft.short_description}
                                onChange={(e) =>
                                  setEditorDraft((prev) =>
                                    prev ? { ...prev, short_description: e.target.value } : prev
                                  )
                                }
                              />
                            </label>

                            <label style={{ display: "grid", gap: "4px", fontSize: "12px", fontWeight: 600 }}>
                              <span style={{ display: "flex", justifyContent: "space-between" }}>
                                <span>Full Description</span>
                                <span
                                  style={{
                                    color: editorDraft.full_description.length > 4000 ? "#b91c1c" : "#607080",
                                  }}
                                >
                                  {editorDraft.full_description.length} / 4000
                                </span>
                              </span>
                              <textarea
                                className="input"
                                style={{
                                  width: "100%",
                                  minHeight: "170px",
                                  resize: "vertical",
                                  fontFamily: "inherit",
                                  lineHeight: 1.45,
                                }}
                                maxLength={4000}
                                value={editorDraft.full_description}
                                onChange={(e) =>
                                  setEditorDraft((prev) =>
                                    prev ? { ...prev, full_description: e.target.value } : prev
                                  )
                                }
                              />
                            </label>

                            <div className="twoCol" style={{ marginTop: 0 }}>
                              <label style={{ display: "grid", gap: "4px", fontSize: "12px", fontWeight: 600 }}>
                                Support Email
                                <input
                                  type="email"
                                  className="input"
                                  style={{ width: "100%" }}
                                  maxLength={255}
                                  placeholder="support@yourdomain.com"
                                  value={editorDraft.contact_email}
                                  onChange={(e) =>
                                    setEditorDraft((prev) => (prev ? { ...prev, contact_email: e.target.value } : prev))
                                  }
                                />
                              </label>
                              <label style={{ display: "grid", gap: "4px", fontSize: "12px", fontWeight: 600 }}>
                                Support Website (Optional)
                                <input
                                  type="url"
                                  className="input"
                                  style={{ width: "100%" }}
                                  maxLength={500}
                                  placeholder="https://yourdomain.com"
                                  value={editorDraft.contact_website}
                                  onChange={(e) =>
                                    setEditorDraft((prev) =>
                                      prev ? { ...prev, contact_website: e.target.value } : prev
                                    )
                                  }
                                />
                              </label>
                            </div>

                            <label
                              style={{
                                display: "inline-flex",
                                alignItems: "center",
                                gap: "8px",
                                fontSize: "12px",
                                cursor: "pointer",
                              }}
                            >
                              <input
                                type="checkbox"
                                checked={editorDraft.changes_not_sent_for_review}
                                onChange={(e) =>
                                  setEditorDraft((prev) =>
                                    prev ? { ...prev, changes_not_sent_for_review: e.target.checked } : prev
                                  )
                                }
                              />
                              Save under &ldquo;Changes not sent for review&rdquo; (draft mode in Play Console instead of sending for review right away)
                            </label>

                            <div style={{ display: "flex", gap: "10px", alignItems: "center", flexWrap: "wrap" }}>
                              <button type="submit" className="btn btnPrimary" disabled={editorSaving}>
                                {editorSaving ? "Saving to Google Play…" : "Save to Google Play Console"}
                              </button>
                              <button
                                type="button"
                                className="btn btnGhost btnSm"
                                disabled={editorSaving}
                                onClick={closeListingEditor}
                              >
                                Cancel
                              </button>
                              <span style={{ fontSize: "11px", color: "#607080" }}>
                                Saves live edit &amp; automatically re-checks your risk score.
                              </span>
                            </div>
                          </form>
                        ) : null}
                      </div>
                    )}

                    {fixes.length === 0 ? (
                      <div className="banner bannerSuccess">
                        <strong>This app is out of risk!</strong>
                        <span>
                          No Play Store policy blockers, restricted countries, or dangerous permissions were flagged.
                        </span>
                      </div>
                    ) : (() => {
                      const savedPoints = fixes.reduce((sum, f, idx) => {
                        const key = `${selectedApp.id}:${f.rule_id}:${idx}`;
                        return simulatedFixes[key] ? sum + (SEVERITY_POINTS[f.severity] ?? 0) : sum;
                      }, 0);
                      const checkedSimCount = fixes.filter((f, idx) => simulatedFixes[`${selectedApp.id}:${f.rule_id}:${idx}`]).length;
                      const projectedScore = Math.max(0, rm.score - savedPoints);
                      const projectedLabel =
                        projectedScore >= 50 ? "High Risk" : projectedScore >= 15 ? "Needs Changes" : "Safe";
                      const projectedPill =
                        projectedScore >= 50 ? "pillBlock" : projectedScore >= 15 ? "pillWarn" : "pillPass";

                      return (
                        <>
                          <div className="simBanner">
                            <div>
                              <strong>What-If Fix Simulator:</strong>{" "}
                              {checkedSimCount === 0
                                ? "Check off fixes below to preview how much your Risk Score drops."
                                : `Applying ${checkedSimCount} checked fix(es) drops risk from ${rm.score} → ${projectedScore} / 100.`}
                            </div>
                            <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                              <span className={`pill ${projectedPill}`}>
                                Projected: {projectedScore} / 100 ({projectedLabel})
                              </span>
                              {checkedSimCount > 0 && (
                                <button
                                  type="button"
                                  className="btn btnGhost btnSm"
                                  onClick={() => setSimulatedFixes({})}
                                >
                                  Reset
                                </button>
                              )}
                            </div>
                          </div>

                          <div className="stepList">
                            {fixes.map((f, idx) => {
                              const pts = SEVERITY_POINTS[f.severity] ?? 0;
                              const isGamblingRule = f.rule_id === "POLICY_GAMBLING_LISTING";
                              const showRemoveCountries =
                                isGamblingRule &&
                                clues?.classification === "real_money_signals" &&
                                (removeList.length > 0 || Boolean(clues?.rest_of_world));
                              const canEditHere = LISTING_EDITABLE_RULES.has(f.rule_id);
                              const simKey = `${selectedApp.id}:${f.rule_id}:${idx}`;
                              const simChecked = Boolean(simulatedFixes[simKey]);
                              return (
                                <div
                                  key={`${f.rule_id}-${idx}`}
                                  className={`stepCard ${
                                    f.severity === "CRITICAL"
                                      ? "stepCardCritical"
                                      : f.severity === "LOW"
                                      ? "stepCardLow"
                                      : ""
                                  }`}
                                  style={simChecked ? { opacity: 0.72, borderStyle: "dashed" } : undefined}
                                >
                                  <div className="stepHead">
                                    <span className="stepBadge">Step {idx + 1}</span>
                                    <strong style={{ fontSize: "15px" }}>{f.title}</strong>
                                    {pts > 0 && (
                                      <label
                                        className="dropBadge"
                                        style={{ cursor: "pointer", display: "inline-flex", alignItems: "center", gap: "5px" }}
                                      >
                                        <input
                                          type="checkbox"
                                          checked={simChecked}
                                          onChange={(e) =>
                                            setSimulatedFixes((prev) => ({ ...prev, [simKey]: e.target.checked }))
                                          }
                                        />
                                        Fixes -{pts} Risk
                                      </label>
                                    )}
                                  </div>

                                  <p className="stepWhere">
                                    <strong>Where to change:</strong> {friendlyLocation(f.file_path)}
                                  </p>
                                  <p className="stepFix">
                                    <strong>What to do:</strong> {f.remediation}
                                  </p>

                                  {canEditHere && (
                                    <div style={{ marginTop: "10px" }}>
                                      <button
                                        type="button"
                                        className="btn btnPrimary btnSm"
                                        disabled={editorLoading}
                                        onClick={() => void openListingEditor(selectedApp.id)}
                                      >
                                        {editingAppId === selectedApp.id
                                          ? "Editing Store Listing Above ↑"
                                          : "Fix Description / Email Here"}
                                      </button>
                                    </div>
                                  )}

                                  {showRemoveCountries && (
                                    <div className="removeBox">
                                      <div
                                        style={{
                                          display: "flex",
                                          justifyContent: "space-between",
                                          alignItems: "center",
                                          gap: "8px",
                                          flexWrap: "wrap",
                                          marginBottom: "8px",
                                        }}
                                      >
                                        <div className="removeBoxTitle" style={{ marginBottom: 0 }}>
                                          Uncheck these {removeList.length} countries in Play Console → Countries / regions:
                                        </div>
                                        {removeList.length > 0 && (
                                          <button
                                            type="button"
                                            className="btn btnGhost btnSm"
                                            onClick={() => void handleCopyCountries(removeList)}
                                          >
                                            {copiedCountries ? "Copied names ✓" : "Copy names for search"}
                                          </button>
                                        )}
                                      </div>
                                      {removeList.length > 0 && (
                                        <div className="chipWrap">
                                          {removeList.map((countryLabel) => (
                                            <span className="removeChip" key={countryLabel}>
                                              ✕ {countryLabel}
                                            </span>
                                          ))}
                                        </div>
                                      )}
                                      {clues?.rest_of_world && (
                                        <div style={{ marginTop: "8px", fontSize: "12px", fontWeight: 700, color: "#7c4006" }}>
                                          ✕ Also turn OFF: &ldquo;Rest of World&rdquo; (automatic future countries)
                                        </div>
                                      )}
                                      <div style={{ marginTop: "8px", fontSize: "11px", color: "#5f6e7d" }}>
                                        Play Console only: Google&apos;s Play Developer API allows reading country availability on completed releases, not modifying country checkboxes remotely.
                                      </div>
                                      {alreadyRemoved.length > 0 && (
                                        <div style={{ marginTop: "6px", fontSize: "11px", color: "#5f6e7d" }}>
                                          Already removed ({alreadyRemoved.length}): {alreadyRemoved.join(", ")}
                                        </div>
                                      )}
                                    </div>
                                  )}
                                </div>
                              );
                            })}
                          </div>
                        </>
                      );
                    })()}

                    <div style={{ marginTop: "18px", display: "flex", gap: "8px", flexWrap: "wrap" }}>
                      <button
                        type="button"
                        className="btn btnGhost btnSm"
                        onClick={() => setShowDevDetails((prev) => !prev)}
                      >
                        {showDevDetails ? "Hide Technical Details" : "Show Technical Details (Countries, Permissions, SDKs)"}
                      </button>
                      {showDevDetails && (
                        <button
                          type="button"
                          className="btn btnGhost btnSm"
                          onClick={() => handleExportReport(selectedApp)}
                        >
                          Download Full JSON Report
                        </button>
                      )}
                    </div>

                    {showDevDetails && (
                      <div className="twoCol">
                        <div className="subBox">
                          <h4>Target Countries &amp; Public Store Rating</h4>
                          <div style={{ fontSize: "12px", color: "#415162", lineHeight: 1.6 }}>
                            <div>
                              <strong>Target Countries:</strong>{" "}
                              {ca ? `${ca.country_count} countries (Track: ${ca.track ?? "—"})` : "—"}
                            </div>
                            <div>
                              <strong>Rest of World:</strong> {ca ? (ca.rest_of_world ? "On" : "Off") : "—"}
                            </div>
                            <div>
                              <strong>Public Store Rating:</strong>{" "}
                              {ps?.public_live
                                ? `${ps.content_rating ?? "Listed"}${
                                    ps.age_descriptors.length > 0 ? ` (${ps.age_descriptors.join(", ")})` : ""
                                  }`
                                : "Private until published (Play API hides unpublished IARC/App Content forms)"}
                            </div>
                            <div>
                              <strong>APK Payment / UPI SDKs:</strong>{" "}
                              {clues?.real_money_payment_sdks.length
                                ? clues.real_money_payment_sdks.join(", ")
                                : "None"}
                            </div>
                            {ca && ca.countries.length > 0 && (
                              <details style={{ marginTop: "8px" }}>
                                <summary style={{ cursor: "pointer", fontWeight: 600 }}>
                                  Show all {ca.countries.length} enabled country codes
                                </summary>
                                <div className="chipWrap" style={{ marginTop: "6px" }}>
                                  {ca.countries.map((code) => (
                                    <span className="safeChip" key={code}>
                                      {code}
                                    </span>
                                  ))}
                                </div>
                              </details>
                            )}
                          </div>
                        </div>

                        <div className="subBox">
                          <h4>Android Build, SDKs &amp; Permissions</h4>
                          <div style={{ fontSize: "12px", color: "#415162", lineHeight: 1.6 }}>
                            <div>
                              <strong>Target SDK:</strong> API {audit.summary.target_sdk ?? "?"} (Min{" "}
                              {audit.summary.min_sdk ?? "?"})
                            </div>
                            <div>
                              <strong>Detected SDKs:</strong>{" "}
                              {audit.summary.detected_sdks.length > 0
                                ? audit.summary.detected_sdks.join(", ")
                                : "None"}
                            </div>
                            <div style={{ marginTop: "6px" }}>
                              <strong>Permissions ({audit.summary.permissions.length}):</strong>
                            </div>
                            <div className="chipWrap" style={{ marginTop: "4px" }}>
                              {audit.summary.permissions.map((perm) => (
                                <span className="safeChip" key={perm}>
                                  {perm.replace("android.permission.", "")}
                                </span>
                              ))}
                            </div>
                          </div>
                        </div>
                      </div>
                    )}
                  </>
                );
              })()
            )}
          </section>
        )}

        {activeTab === "releases" && (
          <section className="panel">
            <div className="panelHead">
              <div>
                <h3>Releases, Countries &amp; Age Rating</h3>
                <p>Live track status, targeted countries, and public Store age rating per app.</p>
              </div>
              <button
                type="button"
                className="btn btnPrimary btnSm"
                disabled={checkingAll}
                onClick={() => void handleCheckAllApps()}
              >
                {checkingAll ? "Refreshing…" : "Refresh All"}
              </button>
              {currentUser.role === "master_admin" && <button type="button" className="btn btnSecondary btnSm" onClick={() => setShowReleaseForm((open) => !open)}>{showReleaseForm ? "Close upload" : "Upload release"}</button>}
            </div>

            {showReleaseForm && currentUser.role === "master_admin" && <form className="releaseUploadPanel" onSubmit={(event) => void handlePublishRelease(event)}>
              <div className="releaseUploadIntro"><div><h4>Upload a release to Google Play</h4><p>Choose an existing Play Console app, upload its signed AAB, then save a draft or submit it to a track.</p></div></div>
              <div className="releaseUploadFields">
                <label>Play Console app<select className="input" required value={releaseAppId || String(selectedAppId ?? apps[0]?.id ?? "")} onChange={(event) => setReleaseAppId(event.target.value)}><option value="" disabled>Select app</option>{apps.map((app) => <option key={app.id} value={app.id}>{app.display_name || app.package_name} · {app.package_name}</option>)}</select></label>
                <label>Release track<select className="input" value={releaseTrack} onChange={(event) => setReleaseTrack(event.target.value)}><option value="internal">Internal testing</option><option value="alpha">Closed testing</option><option value="beta">Open testing</option><option value="production">Production</option></select></label>
                <label>Release name<input className="input" maxLength={100} value={releaseName} onChange={(event) => setReleaseName(event.target.value)} placeholder="Optional, e.g. 2.4.0" /></label>
                <label className="releaseFileField">Signed Android App Bundle<input required type="file" accept=".aab,application/octet-stream" onChange={(event) => setReleaseFile(event.target.files?.[0] ?? null)} /><small>{releaseFile ? `${releaseFile.name} · ${(releaseFile.size / (1024 * 1024)).toFixed(1)} MB` : "AAB file · up to 1 GB"}</small></label>
                <label>Release notes language<input className="input" maxLength={20} value={releaseLanguage} onChange={(event) => setReleaseLanguage(event.target.value)} placeholder="en-US" /></label>
                <label>Release action<select className="input" value={releaseSubmit ? "submit" : "draft"} onChange={(event) => setReleaseSubmit(event.target.value === "submit")}><option value="draft">Save draft · do not send for review</option><option value="submit">Submit to Google Play for review</option></select></label>
                {releaseSubmit && releaseTrack === "production" && <label>Production rollout (%)<input className="input" type="number" min="1" max="100" value={releaseRollout} onChange={(event) => setReleaseRollout(event.target.value)} /><small>Use 100 for a full rollout; lower values start a staged rollout.</small></label>}
                <label className="releaseNotesField">Release notes<textarea className="input" rows={3} maxLength={500} value={releaseNotes} onChange={(event) => setReleaseNotes(event.target.value)} placeholder="What changed in this release? · 500 characters max" /><small>{releaseNotes.length}/500</small></label>
              </div>
              <div className="releaseUploadFooter"><p>PlayGuard sends the AAB to Google Play and removes its temporary server copy afterward. This upload does not scan the AAB; review the app’s risk report before submitting. New apps still need initial setup in Play Console.</p><button type="submit" className="btn btnPrimary" disabled={releaseBusy || apps.length === 0 || !releaseFile}>{releaseBusy ? "Uploading to Google Play…" : releaseSubmit ? "Upload & submit release" : "Upload & save draft"}</button></div>
            </form>}

            {currentUser.role === "master_admin" && <div className="releaseUploadPanel impactPreviewPanel">
              <div className="releaseUploadIntro"><div><h4>Release impact preview</h4><p>Scan a candidate APK before publishing. PlayGuard compares permissions and SDKs with the previous scan and keeps scan metadata only.</p></div></div>
              <form className="releasePreviewForm" onSubmit={(event) => void handleReleasePreview(event)}>
                <label>App<select className="input" required value={previewAppId || String(selectedAppId ?? apps[0]?.id ?? "")} onChange={(event) => setPreviewAppId(event.target.value)}><option value="" disabled>Select app</option>{apps.map((app) => <option key={app.id} value={app.id}>{app.display_name || app.package_name} · {app.package_name}</option>)}</select></label>
                <label className="releaseFileField">Candidate APK<input type="file" accept=".apk,application/vnd.android.package-archive" onChange={(event) => { setPreviewFile(event.target.files?.[0] ?? null); setReleasePreview(null); }} /><small>{previewFile ? `${previewFile.name} · ${(previewFile.size / (1024 * 1024)).toFixed(1)} MB` : "APK file · up to 350 MB"}</small></label>
                <button type="submit" className="btn btnPrimary" disabled={previewBusy || !previewFile || apps.length === 0}>{previewBusy ? "Scanning candidate…" : "Preview release impact"}</button>
              </form>
              {releasePreview && <div className="impactPreviewResult">
                <div className="impactPreviewHeading"><div><strong>{releasePreview.version_name || releasePreview.filename}</strong><span>{releasePreview.previous_scan_available ? `Compared with ${releasePreview.previous_version_name || "previous scan"}` : "Saved as the first baseline scan"}</span></div><span className={`pill ${releasePreview.risk_score >= 50 ? "pillBlock" : releasePreview.risk_score >= 15 ? "pillWarn" : "pillPass"}`}>{releasePreview.verdict} · {releasePreview.risk_score}/100</span></div>
                {!releasePreview.previous_scan_available && <p>Upload the next APK to see exact changes from this build.</p>}
                <div className="impactDiffGrid"><div><b>Added permissions</b><span>{releasePreview.added_permissions.length ? releasePreview.added_permissions.join(", ") : "None"}</span></div><div><b>Removed permissions</b><span>{releasePreview.removed_permissions.length ? releasePreview.removed_permissions.join(", ") : "None"}</span></div><div><b>New sensitive permissions</b><span>{releasePreview.sensitive_permissions_added.length ? releasePreview.sensitive_permissions_added.join(", ") : "None"}</span></div><div><b>SDK changes</b><span>Added: {releasePreview.added_sdks.length ? releasePreview.added_sdks.join(", ") : "none"}; removed: {releasePreview.removed_sdks.length ? releasePreview.removed_sdks.join(", ") : "none"}</span></div><div><b>Findings</b><span>{releasePreview.findings.length} · {releasePreview.findings.filter((finding) => ["CRITICAL", "HIGH"].includes(finding.severity.toUpperCase())).length} critical/high</span></div></div>
                <ul>{releasePreview.recommendations.map((item) => <li key={item}>{item}</li>)}</ul>
              </div>}
            </div>}

            <div className="cardGrid">
              {apps.map((app) => {
                const audit = app.latest_policy_audit;
                const ca = audit?.listing_summary.country_availability;
                const ps = audit?.listing_summary.public_store;
                const toRemove = audit?.summary.compliance_clues?.countries_to_remove ?? [];
                return (
                  <article className="appCard" key={app.id}>
                    <div className="appCardTop">
                      <div>
                        <div className="appName">{app.display_name || app.package_name}</div>
                        <div className="appPkg">{app.package_name}</div>
                      </div>
                      <button
                        type="button"
                        className="btn btnGhost btnSm"
                        disabled={checkingAppId === app.id || checkingAll}
                        onClick={() => void handleCheckSingleApp(app.id)}
                      >
                        {checkingAppId === app.id ? "Checking…" : "Refresh"}
                      </button>
                    </div>
                    <div className="releaseCardActions"><button type="button" className="btn btnSecondary btnSm" onClick={() => void handleDownloadEvidencePack(app.id, app.package_name)}>Download evidence pack</button></div>

                    {!audit ? (
                      <p className="oneLine">Not checked yet.</p>
                    ) : (
                      <div style={{ fontSize: "13px", lineHeight: 1.65, color: "#364758" }}>
                        <div>
                          <strong>Tracks:</strong>{" "}
                          {audit.tracks.length === 0
                            ? "None"
                            : audit.tracks
                                .map((t) => `${t.track}: ${humanTrackStatus(t.status).label} (v${t.version_codes.join(",")})`)
                                .join(" · ")}
                        </div>
                        <div>
                          <strong>Target Countries:</strong>{" "}
                          {ca ? `${ca.country_count} countries (Rest of World ${ca.rest_of_world ? "On" : "Off"})` : "—"}
                        </div>
                        {toRemove.length > 0 && (
                          <div style={{ color: "#9e560c", fontWeight: 600 }}>
                            Countries to Remove ({toRemove.length}): {toRemove.join(", ")}
                          </div>
                        )}
                        <div>
                          <strong>Age Rating:</strong>{" "}
                          {ps?.public_live
                            ? `${ps.content_rating ?? "Listed"}${
                                ps.age_descriptors.length > 0 ? ` (${ps.age_descriptors.join(", ")})` : ""
                              }`
                            : "Private until published"}
                        </div>
                        <div>
                          <strong>Support Email:</strong> {audit.listing_summary.contact_email ?? "Missing"}
                        </div>
                        {app.latest_vitals && ((app.latest_vitals.crash_rate ?? 0) >= 0.01 || (app.latest_vitals.anr_rate ?? 0) >= 0.02) && <div className="rolloutGuardNotice"><strong>Rollout Guard recommends pausing rollout.</strong> Current crash or ANR rate is elevated; investigate the latest issues before increasing rollout percentage.</div>}
                      </div>
                    )}
                  </article>
                );
              })}
            </div>
          </section>
        )}

        {activeTab === "vitals" && (
          <section className="panel">
            <div className="panelHead">
              <div>
                <h3>Crashes &amp; User Reviews</h3>
                <p>Live Android Vitals, grouped crash issues, and direct Play Store review replies.</p>
              </div>
              <button
                type="button"
                className="btn btnPrimary btnSm"
                disabled={checkingAll}
                onClick={() => void handleCheckAllApps()}
              >
                {checkingAll ? "Refreshing…" : "Refresh All"}
              </button>
            </div>

            <div className="cardGrid">
              {apps.map((app) => {
                const vit = app.latest_vitals;
                const reviews = app.latest_policy_audit?.summary.reviews ?? [];
                const ps = app.latest_policy_audit?.listing_summary.public_store;
                return (
                  <article className="appCard" key={app.id}>
                    <div className="appCardTop">
                      <div className="appIdentity">
                        {ps?.icon_url ? (
                          <img className="appAvatar" src={ps.icon_url} alt={app.display_name || app.package_name} />
                        ) : (
                          <div className="appAvatarFallback">
                            {(app.display_name || app.package_name).slice(0, 1).toUpperCase()}
                          </div>
                        )}
                        <div style={{ minWidth: 0 }}>
                          <div className="appName">{app.display_name || app.package_name}</div>
                          <div className="appPkg">{app.package_name}</div>
                        </div>
                      </div>
                      <button
                        type="button"
                        className="btn btnGhost btnSm"
                        disabled={checkingAppId === app.id || checkingAll}
                        onClick={() => void handleCheckSingleApp(app.id)}
                      >
                        {checkingAppId === app.id ? "Checking…" : "Refresh"}
                      </button>
                    </div>

                    {!vit ? (
                      <p className="oneLine">No vitals loaded yet.</p>
                    ) : (
                      <div style={{ fontSize: "13px", lineHeight: 1.7, color: "#364758" }}>
                        <div>
                          <strong>Crash Rate:</strong> {formatPercent(vit.crash_rate)} · <strong>ANR Rate:</strong>{" "}
                          {formatPercent(vit.anr_rate)}
                        </div>
                        <div>
                          <strong>Daily Users:</strong>{" "}
                          {vit.distinct_users === 10
                            ? "10 or fewer (Google hides crash details until traffic grows)"
                            : vit.distinct_users?.toLocaleString() ?? "—"}
                        </div>
                        <div>
                          <strong>Open Errors:</strong> {vit.open_error_issues} · <strong>Recent Reviews:</strong>{" "}
                          {reviews.length}
                        </div>
                        {vit.error_issues.length > 0 && (
                          <ul style={{ margin: "6px 0 0", paddingLeft: "18px", fontSize: "12px", color: "#8f2119" }}>
                            {vit.error_issues.slice(0, 3).map((iss, idx) => (
                              <li key={idx}>
                                {iss.type}: {iss.cause || iss.location || iss.error_issue_id}
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>
                    )}

                    {reviews.length > 0 && (
                      <div style={{ display: "grid", gap: "8px", marginTop: "4px" }}>
                        {reviews.map((rev, rIdx) => {
                          const key = rev.review_id ? `${app.id}:${rev.review_id}` : `${app.id}:${rIdx}`;
                          return (
                            <div key={key} className="subBox" style={{ padding: "10px 12px" }}>
                              <div style={{ display: "flex", justifyContent: "space-between", fontSize: "12px", fontWeight: 700 }}>
                                <span>{rev.author}</span>
                                <span>{rev.rating ? `${"★".repeat(rev.rating)} (${rev.rating}/5)` : "Rated"}</span>
                              </div>
                              {rev.text && (
                                <p style={{ margin: "4px 0 0", fontSize: "12px", color: "#364758" }}>{rev.text}</p>
                              )}
                              {rev.developer_reply && (
                                <div style={{ marginTop: "6px", fontSize: "11px", color: "#135d42", background: "#eaf7f2", padding: "6px 8px", borderRadius: "6px" }}>
                                  <strong>Your reply:</strong> {rev.developer_reply}
                                </div>
                              )}
                              {rev.review_id && (
                                <div style={{ display: "flex", gap: "6px", marginTop: "8px" }}>
                                  <input
                                    className="input"
                                    style={{ minWidth: 0, padding: "6px 9px", fontSize: "12px" }}
                                    placeholder={rev.developer_reply ? "Update Play Store reply..." : "Write reply to this Play Store user..."}
                                    value={replyDrafts[key] ?? ""}
                                    onChange={(e) => setReplyDrafts((prev) => ({ ...prev, [key]: e.target.value }))}
                                  />
                                  <button
                                    type="button"
                                    className="btn btnPrimary btnSm"
                                    disabled={replySavingId === key || !(replyDrafts[key] ?? "").trim()}
                                    onClick={() => void handleReplyReview(app.id, rev.review_id!, key)}
                                  >
                                    {replySavingId === key ? "Sending…" : "Reply"}
                                  </button>
                                </div>
                              )}
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </article>
                );
              })}
            </div>
          </section>
        )}

        {activeTab === "alerts" && (
          <section className="panel notificationsPanel">
            <div className="panelHead">
              <div>
                <h3>Activity</h3>
                <p>App changes and items that need your attention.</p>
              </div>
              <div className="panelActions notificationActions">
                <button
                  type="button"
                  className="btn btnSecondary btnSm"
                  disabled={watchingNow}
                  onClick={() => void handleWatchNow()}
                >
                  {watchingNow ? "Checking…" : "Check for updates"}
                </button>
                <button type="button" className={`btn btnSm ${showNotificationSettings ? "btnPrimary" : "btnGhost"}`} onClick={() => setShowNotificationSettings((open) => !open)}>
                  {showNotificationSettings ? "Close settings" : "Settings"}
                </button>
                {unreadAlerts.length > 0 && (
                  <button type="button" className="btn btnGhost btnSm" onClick={() => void handleMarkAllRead()}>
                    Mark All Read
                  </button>
                )}
              </div>
            </div>

            {notifSettings && showNotificationSettings && (
              <div className="subBox notificationSettings">
                <div className="notificationSettingsHead"><h4>Notification settings</h4><button type="button" className="btn btnGhost btnSm" onClick={() => void handleSendTestAlerts()}>Send test notification</button></div>
                <div className="notificationControlGrid">
                  <label style={{ display: "inline-flex", alignItems: "center", gap: "6px", cursor: "pointer" }}>
                    <input
                      type="checkbox"
                      checked={notifSettings.auto_watch_enabled}
                      onChange={(e) => void handleUpdateNotifSettings({ auto_watch_enabled: e.target.checked })}
                    />
                    Auto-watch Play Console
                  </label>

                  <label style={{ display: "inline-flex", alignItems: "center", gap: "6px" }}>
                    Check every:
                    <select
                      className="input"
                      style={{ minWidth: "96px", padding: "5px 8px", flex: "none" }}
                      value={String(notifSettings.watch_interval_seconds)}
                      onChange={(e) =>
                        void handleUpdateNotifSettings({ watch_interval_seconds: Number(e.target.value) })
                      }
                    >
                      <option value="15">15 sec</option>
                      <option value="30">30 sec</option>
                      <option value="60">1 min</option>
                      <option value="120">2 min</option>
                      <option value="300">5 min</option>
                    </select>
                  </label>

                  <label style={{ display: "inline-flex", alignItems: "center", gap: "6px", cursor: "pointer" }}>
                    <input
                      type="checkbox"
                      checked={notifSettings.notify_on_small_changes}
                      onChange={(e) => void handleUpdateNotifSettings({ notify_on_small_changes: e.target.checked })}
                    />
                    Notify on small changes
                  </label>

                  <label style={{ display: "inline-flex", alignItems: "center", gap: "6px", cursor: "pointer" }}>
                    <input
                      type="checkbox"
                      checked={notifSettings.mac_desktop_alerts}
                      onChange={(e) => void handleUpdateNotifSettings({ mac_desktop_alerts: e.target.checked })}
                    />
                    Mac desktop banner
                  </label>

                  <button
                    type="button"
                    className="btn btnGhost btnSm"
                    onClick={() => void handleEnableBrowserNotifications()}
                  >
                    {browserPerm === "granted" ? "Browser Alerts On ✓" : "Enable Browser Alerts"}
                  </button>
                </div>

                <div className="webhookRow">
                  <input
                    className="input"
                    value={webhookDraft}
                    onChange={(e) => setWebhookDraft(e.target.value)}
                    placeholder="Optional webhook URL (Slack, Discord, n8n, or custom JSON endpoint)..."
                  />
                  <button
                    type="button"
                    className="btn btnSecondary btnSm"
                    onClick={() => void handleUpdateNotifSettings({ webhook_url: webhookDraft })}
                  >
                    Save Webhook
                  </button>
                </div>
                {notifSettings.last_watch_summary && (
                  <p className="lastWatchNote">
                    Last auto-check ({formatTimestamp(notifSettings.last_watch_at)}): {notifSettings.last_watch_summary}
                  </p>
                )}
                {alerts.length > 0 && <button type="button" className="btn btnGhost btnSm notificationClearButton" onClick={() => void handleClearAlerts()}>Clear notification history</button>}
              </div>
            )}

            <div className="toolbar alertFilterBar">
              <div className="filterGroup">
                {(
                  [
                    ["all", `All (${alerts.length})`],
                    ["high", `High Risk · Red (${alerts.filter((a) => a.risk_level === "high").length})`],
                    ["medium", `Medium Risk · Amber (${alerts.filter((a) => a.risk_level === "medium").length})`],
                    ["low", `Small Change · Blue (${alerts.filter((a) => a.risk_level === "low").length})`],
                    ["safe", `Safe / Fixed · Green (${alerts.filter((a) => a.risk_level === "safe").length})`],
                  ] as const
                ).map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    className={`filterBtn ${alertColorFilter === key ? "active" : ""}`}
                    onClick={() => setAlertColorFilter(key)}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            {filteredAlerts.length === 0 ? (
              <div className="empty">
                You're all caught up. New app changes that need attention will appear here.
              </div>
            ) : (
              <div className="alertList">
                {filteredAlerts.map((alert) => {
                  const meta = alertStyleMeta(alert.color);
                  return (
                    <article
                      key={alert.id}
                      className={`alertCard ${meta.cardCls}`}
                      style={{ opacity: alert.is_read ? 0.8 : 1 }}
                    >
                      <div className="alertTop">
                        <span className={`pill ${meta.tagCls}`}>{meta.label}</span>
                        <strong style={{ fontSize: "14px" }}>{alert.title}</strong>
                        <span style={{ marginLeft: "auto", fontSize: "11px", color: "#607080" }}>
                          Risk {alert.risk_score}/100 · {formatTimestamp(alert.created_at)}
                        </span>
                      </div>
                      <p className="stepFix" style={{ marginTop: "6px" }}>
                        {alert.message}
                      </p>
                      {alert.details.length > 0 && (
                        <ul style={{ margin: "6px 0 0", paddingLeft: "18px", fontSize: "12px", color: "#364758" }}>
                          {alert.details.map((line, i) => (
                            <li key={i}>{line}</li>
                          ))}
                        </ul>
                      )}
                      <div style={{ display: "flex", gap: "8px", marginTop: "10px", flexWrap: "wrap" }}>
                        {alert.application_id && (
                          <button
                            type="button"
                            className="btn btnPrimary btnSm"
                            onClick={() => {
                              void handleMarkAlertRead(alert.id);
                              openAppChanges(alert.application_id!);
                            }}
                          >
                            Open App →
                          </button>
                        )}
                        {!alert.is_read && (
                          <button
                            type="button"
                            className="btn btnGhost btnSm"
                            onClick={() => void handleMarkAlertRead(alert.id)}
                          >
                            Mark Read
                          </button>
                        )}
                      </div>
                    </article>
                  );
                })}
              </div>
            )}
          </section>
        )}

        {activeTab === "settings" && (
          <section className="panel settingsPanel">
            <div className="panelHead">
              <div>
                <h3>Clients &amp; access</h3>
              </div>
              {currentUser.role === "master_admin" && (
                <button
                  type="button"
                  className="btn btnPrimary btnSm"
                  disabled={checkingAll}
                  onClick={() => void handleCheckNewAppsOnly()}
                >
                  {checkingAll ? "Checking…" : "Find New Developer Apps"}
                </button>
              )}
            </div>

            {currentUser.role === "master_admin" && (
              <div className="subBox clientAccessPanel">
                <div className="panelHead accessPanelHead">
                  <div><h4 style={{ margin: 0 }}>Client users</h4><p>Manage client logins and their app access.</p></div>
                  <button type="button" className="btn btnPrimary btnSm" onClick={() => setShowClientCreate((open) => !open)}>{showClientCreate ? "Cancel" : "Add client"}</button>
                </div>
                {showClientCreate && <form onSubmit={(event) => void handleCreateClientUser(event)} className="clientCreateForm">
                  <div className="clientFormFields">
                    <label className="fieldLabel">Username<input className="input" value={newUserUsername} onChange={(e) => setNewUserUsername(e.target.value)} placeholder="client_acme" required /></label>
                    <label className="fieldLabel">Client name<input className="input" value={newUserDisplayName} onChange={(e) => setNewUserDisplayName(e.target.value)} placeholder="Acme Games" required /></label>
                    <label className="fieldLabel">Temporary password<input className="input" type="password" value={newUserPassword} onChange={(e) => setNewUserPassword(e.target.value)} placeholder="12+ characters" required /></label>
                    <label className="fieldLabel">Access level<select className="input" value={newUserRole} onChange={(e) => setNewUserRole(e.target.value as "client_admin" | "client_viewer")}><option value="client_viewer">View only</option><option value="client_admin">Manage risk</option></select></label>
                  </div>
                  <fieldset className="clientAppPicker"><legend>Assigned apps</legend><div className="clientAppOptions">
                    {apps.map((app) => {
                      const selected = newUserAppIds.split(",").map((value) => Number(value.trim())).includes(app.id);
                      return <label key={app.id} className="clientAppOption"><input type="checkbox" checked={selected} onChange={(e) => toggleNewUserApp(app.id, e.target.checked)} /><span className="clientAppName">{app.display_name || app.package_name}</span></label>;
                    })}
                    {apps.length === 0 && <span>No apps connected yet.</span>}
                  </div></fieldset>
                  <div className="clientFormActions"><span>{newUserAppIds.split(",").filter(Boolean).length} apps selected</span><button className="btn btnPrimary" type="submit">Create client</button></div>
                </form>}
                <div className="clientUserList">
                  {adminUsers.map((user) => {
                    const assignedApps = user.role === "master_admin" ? apps : apps.filter((app) => user.application_ids.includes(app.id));
                    return <div key={user.id} className="clientUserRow">
                      <div className="clientUserMain">
                        <div className="clientUserIdentity"><span className="clientUserAvatar">{user.display_name.slice(0, 1).toUpperCase()}</span><div><strong>{user.display_name}</strong><span>@{user.username} · {user.role === "client_viewer" ? "View only" : user.role === "client_admin" ? "Manage risk" : "Master admin"} · {user.role === "master_admin" ? "All apps" : `${assignedApps.length} assigned`}</span></div></div>
                        <div className="clientUserActions">
                          {user.role !== "master_admin" && <button type="button" className="btn btnGhost btnSm" onClick={() => handleEditClientAccess(user)}>{editingAccessUserId === user.id ? "Cancel" : "Edit apps"}</button>}
                          <button type="button" className="btn btnGhost btnSm" onClick={() => void handleResetClientPassword(user)}>Reset password</button>
                          {user.role !== "master_admin" && <button type="button" className="btn btnGhost btnSm" onClick={() => void handleToggleClientUser(user)}>{user.is_active ? "Disable" : "Enable"}</button>}
                        </div>
                      </div>
                      <div className="clientAssignedApps">
                        {assignedApps.length === 0 && <span className="clientNoApps">No apps assigned. This client will not see any app checks.</span>}
                        {assignedApps.map((app) => <div className="clientAssignedApp" key={app.id}>
                          <div><strong>{app.display_name || app.package_name}</strong><small>{app.package_name}</small></div>
                          <span className={`clientScanState ${app.latest_policy_audit ? "checked" : "pending"}`}>
                            {app.latest_policy_audit ? `Checked · Risk ${app.latest_policy_audit.risk_score}/100` : "Not checked"}
                          </span>
                        </div>)}
                      </div>
                      {editingAccessUserId === user.id && <div className="clientAccessEditor">
                        <strong>Apps this client can see</strong>
                        <div className="clientAppOptions">
                          {apps.map((app) => <label key={app.id} className="clientAppOption"><input type="checkbox" checked={editingAccessAppIds.includes(app.id)} onChange={(event) => setEditingAccessAppIds((ids) => event.target.checked ? [...ids, app.id] : ids.filter((id) => id !== app.id))} /><span className="clientAppName">{app.display_name || app.package_name}</span></label>)}
                        </div>
                        <button type="button" className="btn btnPrimary btnSm" disabled={savingAccess} onClick={() => void handleSaveClientAccess(user)}>{savingAccess ? "Saving…" : "Save app access"}</button>
                      </div>}
                    </div>;
                  })}
                </div>
              </div>
            )}

            <details className="subBox connectionDetails"><summary>Play Console connection</summary><div className="twoCol settingsGrid">
              <div className="subBox settingsCard connectionCard">
                <h4>Connection</h4>
                <div style={{ fontSize: "13px", lineHeight: 1.7 }}>
                  <div>
                    <strong>Status:</strong> {playStatus?.verified ? "Connected" : "Needs Attention"}
                  </div>
                  <div>
                    <strong>Key File:</strong> {playStatus?.key_file_name ?? "Not configured"}
                  </div>
                  <div>
                    <strong>Service Account:</strong> {playStatus?.client_email ?? "—"}
                  </div>
                  <div>
                    <strong>Bulk Reports Bucket:</strong>{" "}
                    {reportsData?.gcs_config.configured
                      ? `Connected (${reportsData.gcs_config.bucket_id})`
                      : "Not connected yet (optional for exact daily CSVs)"}
                  </div>
                  <div>
                    <strong>Last Checked:</strong> {formatTimestamp(playStatus?.last_verified_at)}
                  </div>
                </div>
                <div style={{ marginTop: "10px" }}>
                  <button
                    type="button"
                    className="btn btnGhost btnSm"
                    onClick={() => {
                      setShowDataConnect(true);
                      setActiveTab("analytics");
                    }}
                  >
                    Configure Bulk Reports Bucket →
                  </button>
                </div>
              </div>
              <div className="subBox settingsCard permissionCard">
                <h4>Permissions Needed in Play Console</h4>
                <ul style={{ margin: "4px 0 0", paddingLeft: "18px", fontSize: "12px", lineHeight: 1.7, color: "#415162" }}>
                  <li>View app information and download bulk reports</li>
                  <li>Manage store presence</li>
                  <li>Release apps to testing tracks</li>
                  <li>Reply to reviews (optional)</li>
                </ul>
              </div>
            </div>
            </details>
          </section>
        )}

        <footer>
          <span>PlayGuard</span>
        </footer>
      </section>

      {toasts.length > 0 && (
        <div className="toastStack" aria-live="polite">
          {toasts.map((toast) => {
            const meta = alertStyleMeta(toast.color);
            return (
              <div key={toast.id} className={`toastCard ${meta.cardCls}`}>
                <div className="alertTop">
                  <span className={`pill ${meta.tagCls}`}>{meta.label}</span>
                  <strong style={{ fontSize: "12px" }}>{toast.app_name}</strong>
                  <button
                    type="button"
                    className="toastClose"
                    aria-label="Dismiss alert"
                    onClick={() => void handleMarkAlertRead(toast.id)}
                  >
                    ×
                  </button>
                </div>
                <div style={{ fontSize: "12px", fontWeight: 600, marginTop: "6px" }}>{toast.title}</div>
                <div style={{ fontSize: "11px", color: "#415162", marginTop: "3px" }}>{toast.message}</div>
                {toast.application_id && (
                  <button
                    type="button"
                    className="btn btnGhost btnSm"
                    style={{ marginTop: "8px" }}
                    onClick={() => {
                      void handleMarkAlertRead(toast.id);
                      openAppChanges(toast.application_id!);
                    }}
                  >
                    See What Changed →
                  </button>
                )}
              </div>
            );
          })}
        </div>
      )}
    </main>
  );
}
