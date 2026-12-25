import crypto from "node:crypto";
import net from "node:net";
import { clampNumber, isBlockedIpAddress, sanitizeString } from "../security.ts";

/**
 * Supported legitimate, zero-upfront-capital earning categories.
 */
export type OpportunityCategory =
  | "ai_automation"
  | "freelance_remote"
  | "software_tech"
  | "data_processing"
  | "user_testing"
  | "affiliate_marketing"
  | "digital_product"
  | "bounty_contest"
  | "other_zero_cost";

/**
 * Lifecycle status of an evaluated opportunity record.
 * IMPORTANT: `eligible_for_review` ONLY means the record may proceed to human/next-stage review.
 * It does NOT mean the opportunity is verified authentic or authorized for automatic execution.
 */
export type OpportunityStatus =
  | "pending_verification"
  | "eligible_for_review"
  | "rejected"
  | "archived";

export type RiskLevel = "low" | "medium" | "high" | "critical";

export type EvidenceType =
  | "official_listing"
  | "payment_terms"
  | "platform_profile"
  | "community_review"
  | "contract_draft"
  | "other";

export type SourceTrustLevel = "unknown" | "low" | "medium" | "high";

export interface OpportunityEvidence {
  id: string;
  type: EvidenceType;
  summary: string;
  sourceUrl?: string;
  sourceUrlValid?: boolean;
  credibilityScore: number; // 0..100
  /** Always remains false until externally verified by a trusted reviewer; never self-certified. */
  verified: boolean;
  capturedAt: string;
}

export interface OpportunityInput {
  id?: string;
  title?: string;
  description?: string;
  category?: OpportunityCategory | string;
  sourceName?: string;
  sourceUrl?: string;
  currency?: string;
  estimatedRevenue?: number;
  estimatedCost?: number;
  estimatedHours?: number;
  upfrontPaymentRequired?: boolean;
  depositRequired?: boolean;
  paidQualificationRequired?: boolean;
  requiresSensitiveData?: boolean;
  requiresLegalCommitment?: boolean;
  sourceTrustLevel?: SourceTrustLevel | string;
  evidence?: unknown[];
  status?: OpportunityStatus;
  createdAt?: string;
  updatedAt?: string;
}

export interface OpportunityRecord {
  id: string;
  title: string;
  description: string;
  category: OpportunityCategory;
  sourceName: string;
  sourceUrl: string;
  sourceUrlValid: boolean;
  /** Always false: source URLs must NEVER be treated as directly trusted execution targets. */
  sourceUrlTrustedForExecution: false;
  currency: string;
  /** Estimated gross income (NOT guaranteed or actual earned income). */
  estimatedRevenue: number;
  estimatedCost: number;
  /** Estimated net income = estimatedRevenue - estimatedCost (NOT actual earned income). */
  estimatedNetIncome: number;
  estimatedHours: number;
  /** Estimated hourly rate in currency/hour, or null when estimatedHours <= 0. */
  estimatedHourlyRate: number | null;
  upfrontPaymentRequired: boolean;
  depositRequired: boolean;
  paidQualificationRequired: boolean;
  requiresSensitiveData: boolean;
  requiresLegalCommitment: boolean;
  sourceTrustLevel: SourceTrustLevel;
  riskLevel: RiskLevel;
  riskScore: number; // 0..100 (higher = riskier)
  verificationScore: number; // 0..100 (higher = better evidenced)
  qualityScore: number; // 0..100 (composite ranking score)
  evidence: OpportunityEvidence[];
  reviewReasons: string[];
  riskFlags: string[];
  requiresManualReview: boolean;
  /** Always false from this engine: evaluation never certifies authenticity. */
  isVerified: false;
  /** Always false from this engine: no automatic contacting, signing, or payment. */
  canAutoExecute: false;
  status: OpportunityStatus;
  dedupeFingerprint: string;
  createdAt: string;
  updatedAt: string;
}

export interface OpportunityEvaluationConfig {
  /**
   * @deprecated Ignored by security policy. This evaluation engine strictly enforces
   * RM 0 startup capital and refuses any caller attempt to raise the upfront cost limit.
   * Future user-authorized investments must use a separate explicit authorization workflow.
   */
  maxUpfrontCost?: number;
  /** Minimum acceptable estimated hourly rate (0 disables threshold by default). */
  minHourlyRate?: number;
  /** If true and minHourlyRate > 0, opportunities below threshold are rejected rather than held. */
  rejectBelowMinHourlyRate?: boolean;
  /** Require at least one valid evidence item before eligible_for_review. Defaults to true. */
  requireEvidenceForReview?: boolean;
  /** Minimum verification score (0..100) required for eligible_for_review. Defaults to 40. */
  minVerificationScore?: number;
  /** Default display currency. Defaults to "RM". */
  defaultCurrency?: string;
}

export interface ResolvedEvaluationConfig {
  readonly maxUpfrontCost: 0;
  minHourlyRate: number;
  rejectBelowMinHourlyRate: boolean;
  requireEvidenceForReview: boolean;
  minVerificationScore: number;
  defaultCurrency: string;
  attemptedMaxCostBypass: boolean;
}

export interface CurrencyNetIncomeTotals {
  currency: string;
  /** Sum of estimatedNetIncome for eligible_for_review records in this currency (NOT actual income). */
  estimatedEligibleNetIncome: number;
  /** Sum of estimatedNetIncome for pending_verification records in this currency (NOT actual income). */
  estimatedPendingNetIncome: number;
  /** Sum of estimatedNetIncome for active (eligible + pending) records in this currency (NOT actual income). */
  estimatedTotalActiveNetIncome: number;
}

export interface OpportunitySummary {
  total: number;
  pendingVerification: number;
  eligibleForReview: number;
  rejected: number;
  archived: number;
  /** Single currency code, or "MIXED" when multiple currencies are present. */
  currency: string;
  /** True when active records contain more than one currency (no cross-currency sum is computed). */
  hasMixedCurrencies: boolean;
  /** Per-currency estimated net income breakdown without fake exchange-rate conversion. */
  totalsByCurrency: Record<string, CurrencyNetIncomeTotals>;
  /** Sum of estimatedNetIncome for eligible_for_review records, or null when mixed currencies exist. */
  estimatedEligibleNetIncome: number | null;
  /** Sum of estimatedNetIncome for pending_verification records, or null when mixed currencies exist. */
  estimatedPendingNetIncome: number | null;
  /** Sum of estimatedNetIncome for active (eligible + pending) records, or null when mixed currencies exist. */
  estimatedTotalActiveNetIncome: number | null;
  /** Explicitly states that financial values are estimates, not earned income. */
  incomeDisclaimer: string;
}

export interface NormalizedSourceUrlResult {
  valid: boolean;
  normalizedUrl: string;
  hostname: string;
  reason?: string;
}

const VALID_CATEGORIES = new Set<OpportunityCategory>([
  "ai_automation",
  "freelance_remote",
  "software_tech",
  "data_processing",
  "user_testing",
  "affiliate_marketing",
  "digital_product",
  "bounty_contest",
  "other_zero_cost",
]);

const VALID_EVIDENCE_TYPES = new Set<EvidenceType>([
  "official_listing",
  "payment_terms",
  "platform_profile",
  "community_review",
  "contract_draft",
  "other",
]);

const VALID_TRUST_LEVELS = new Set<SourceTrustLevel>(["unknown", "low", "medium", "high"]);

const BLOCKED_SOURCE_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "ip6-localhost",
  "ip6-loopback",
  "metadata.google.internal",
  "metadata",
  "instance-data",
]);

const TRACKING_QUERY_PARAMS = new Set([
  "fbclid",
  "gclid",
  "msclkid",
  "mc_cid",
  "mc_eid",
  "ref",
  "source",
]);

const SUSPICIOUS_REDIRECT_PARAM_KEYS = new Set([
  "redirect",
  "redirect_uri",
  "redirect_url",
  "next",
  "return",
  "return_to",
  "url",
  "target",
  "goto",
  "callback",
]);

const VALID_STATUSES = new Set<OpportunityStatus>([
  "pending_verification",
  "eligible_for_review",
  "rejected",
  "archived",
]);

const BLOCKED_CURRENCY_KEYS = new Set(["__PROTO__", "CONSTRUCTOR", "PROTOTYPE"]);
const VALID_CURRENCY_CODE_RE = /^[A-Z]{2,6}$/;
const MAX_SAFE_AMOUNT = 1_000_000_000;

const DEPOSIT_OR_UPFRONT_PATTERNS: RegExp[] = [
  /押金/,
  /保证金/,
  /诚意金/,
  /先交钱/,
  /先付款/,
  /预付款/,
  /预付费用/,
  /垫资/,
  /充值.*返/,
  /刷单/,
  /\bsecurity\s+deposit\b/i,
  /\bupfront\s+(?:fee|payment|deposit|cost)\b/i,
  /\badvance\s+fee\b/i,
  /\bregistration\s+fee\b/i,
  /\bpay\s+to\s+(?:start|apply|unlock|work)\b/i,
  /\btask\s+scam\b/i,
  /\bwire\s+(?:money|funds)\s+first\b/i,
];

const PAID_QUALIFICATION_PATTERNS: RegExp[] = [
  /先买课/,
  /购买课程/,
  /购买软件/,
  /购买资格/,
  /加盟费/,
  /代理费/,
  /认证费/,
  /会员费/,
  /培训费/,
  /开通.*会员/,
  /付费资格/,
  /\bbuy\s+(?:a\s+)?(?:course|software|license|starter\s+kit|certification)\b/i,
  /\bpaid\s+(?:qualification|certification|training|membership)\s+required\b/i,
  /\bmembership\s+fee\b/i,
  /\bfranchise\s+fee\b/i,
];

const OBVIOUS_SCAM_PATTERNS: RegExp[] = [
  /稳赚不赔/,
  /日入过万/,
  /躺赚/,
  /零风险高回报/,
  /保本高收益/,
  /暴富/,
  /帮.*代收.*转账/,
  /提供银行卡.*走账/,
  /拉人头.*返佣/,
  /传销/,
  /\bguaranteed\s+(?:income|profit|return)\b/i,
  /\bget\s+rich\s+quick\b/i,
  /\bdouble\s+your\s+money\b/i,
  /\bpyramid\s+scheme\b/i,
  /\bponzi\b/i,
  /\bmoney\s+mule\b/i,
  /\bcrypto\s+doubling\b/i,
];

const SENSITIVE_DATA_PATTERNS: RegExp[] = [
  /身份证/,
  /护照/,
  /银行卡密码/,
  /短信验证码/,
  /私钥/,
  /助记词/,
  /\bcredit\s+card\s+(?:number|details|cvv)\b/i,
  /\bbank\s+password\b/i,
  /\bone[- ]time\s+password\b/i,
  /\botp\b/i,
  /\bseed\s+phrase\b/i,
  /\bprivate\s+key\b/i,
  /\bssn\b/i,
  /\bsocial\s+security\s+number\b/i,
];

const LEGAL_COMMITMENT_PATTERNS: RegExp[] = [
  /签署合同/,
  /签订协议/,
  /独家授权/,
  /违约金/,
  /不可撤销/,
  /竞业协议/,
  /保密协议/,
  /法律责任/,
  /\bsign\s+(?:a\s+)?contract\b/i,
  /\bbinding\s+agreement\b/i,
  /\bexclusive\s+license\b/i,
  /\bnon[- ]compete\b/i,
  /\bindemnit(?:y|ies)\b/i,
  /\bnda\b/i,
  /\blegal\s+liability\b/i,
];

const DEFAULT_CONFIG: ResolvedEvaluationConfig = {
  maxUpfrontCost: 0,
  minHourlyRate: 0,
  rejectBelowMinHourlyRate: true,
  requireEvidenceForReview: true,
  minVerificationScore: 40,
  defaultCurrency: "RM",
  attemptedMaxCostBypass: false,
};

function round2(value: number): number {
  return Math.round((value + Number.EPSILON) * 100) / 100;
}

function parseFiniteNonNegative(value: unknown): { value: number; invalid: boolean } {
  if (value === undefined || value === null || value === "") {
    return { value: 0, invalid: false };
  }
  const num = Number(value);
  if (!Number.isFinite(num) || Number.isNaN(num) || num < 0) {
    return { value: 0, invalid: true };
  }
  // Guard against absurd overflow values while preserving legitimate estimates
  return { value: Math.min(round2(num), 1_000_000_000), invalid: false };
}

function sanitizeCurrencyCode(
  raw: unknown,
  fallback = "RM"
): { currency: string; invalid: boolean } {
  const safeFallback = VALID_CURRENCY_CODE_RE.test(fallback) && !BLOCKED_CURRENCY_KEYS.has(fallback)
    ? fallback
    : "RM";
  if (raw === undefined || raw === null) {
    return { currency: safeFallback, invalid: false };
  }
  if (typeof raw !== "string") {
    return { currency: safeFallback, invalid: true };
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    return { currency: safeFallback, invalid: false };
  }
  const upper = trimmed.toUpperCase();
  if (BLOCKED_CURRENCY_KEYS.has(upper) || !VALID_CURRENCY_CODE_RE.test(upper)) {
    return { currency: safeFallback, invalid: true };
  }
  return { currency: upper, invalid: false };
}

function sanitizeStringList(raw: unknown, maxItems = 40, maxItemLen = 300): string[] {
  if (!Array.isArray(raw)) return [];
  const seen = new Set<string>();
  const result: string[] = [];
  for (const item of raw) {
    if (typeof item !== "string") continue;
    const cleaned = sanitizeString(item.replace(/[\r\n\0]+/g, " "), maxItemLen);
    if (!cleaned || seen.has(cleaned)) continue;
    seen.add(cleaned);
    result.push(cleaned);
    if (result.length >= maxItems) break;
  }
  return result;
}

function resolveConfig(config?: OpportunityEvaluationConfig): ResolvedEvaluationConfig {
  if (!config || typeof config !== "object") {
    return { ...DEFAULT_CONFIG };
  }
  const attemptedMaxCostBypass =
    config.maxUpfrontCost !== undefined &&
    Number(config.maxUpfrontCost) > 0;
  const minHourlyRate = clampNumber(config.minHourlyRate, 0, 1_000_000, DEFAULT_CONFIG.minHourlyRate);
  const minVerificationScore = clampNumber(
    config.minVerificationScore,
    0,
    100,
    DEFAULT_CONFIG.minVerificationScore
  );
  const defaultCurrency = sanitizeCurrencyCode(
    config.defaultCurrency,
    DEFAULT_CONFIG.defaultCurrency
  ).currency;

  return {
    // Hard-locked to RM 0 regardless of caller config; bypass attempts are flagged and ignored.
    maxUpfrontCost: 0,
    minHourlyRate,
    rejectBelowMinHourlyRate:
      typeof config.rejectBelowMinHourlyRate === "boolean"
        ? config.rejectBelowMinHourlyRate
        : DEFAULT_CONFIG.rejectBelowMinHourlyRate,
    requireEvidenceForReview:
      typeof config.requireEvidenceForReview === "boolean"
        ? config.requireEvidenceForReview
        : DEFAULT_CONFIG.requireEvidenceForReview,
    minVerificationScore,
    defaultCurrency,
    attemptedMaxCostBypass,
  };
}

const NEGATION_PREFIX_RE =
  /(?:无需|不需要|不需|不用|不收取|不收|免收|免交|免|零|无|没有|绝无|不涉及|不要求|no\s+|zero\s+|without\s+|never\s+|don'?t\s+(?:need|require|pay)\s+)(?:(?:任何|提前|事先|先|预付|支付|缴纳|交|购买|提供|签署|费用|或|及|与|\s|a|an|any)){0,12}$/i;

function matchesAny(text: string, patterns: RegExp[]): boolean {
  return patterns.some((re) => re.test(text));
}

function matchesNonNegated(text: string, patterns: RegExp[]): boolean {
  const clauses = text.split(/[。！？；;!?\n]+/);
  for (const clause of clauses) {
    const trimmed = clause.trim();
    if (!trimmed) continue;
    for (const pattern of patterns) {
      const flags = pattern.flags.includes("g") ? pattern.flags : `${pattern.flags}g`;
      const globalRe = new RegExp(pattern.source, flags);
      let match: RegExpExecArray | null;
      while ((match = globalRe.exec(trimmed)) !== null) {
        const prefixStart = Math.max(0, match.index - 18);
        const prefix = trimmed.slice(prefixStart, match.index);
        if (!NEGATION_PREFIX_RE.test(prefix)) {
          return true;
        }
        if (match[0].length === 0) break;
      }
    }
  }
  return false;
}

function normalizeIsoTimestamp(raw: unknown, fallback: string): string {
  if (typeof raw !== "string" || !raw.trim()) return fallback;
  const parsed = Date.parse(raw.trim());
  if (Number.isNaN(parsed)) return fallback;
  return new Date(parsed).toISOString();
}

function pickSafeTimestamp(
  a: unknown,
  b: unknown,
  mode: "earliest" | "latest",
  fallback: string
): string {
  const isoA = typeof a === "string" && !Number.isNaN(Date.parse(a.trim()))
    ? new Date(Date.parse(a.trim())).toISOString()
    : null;
  const isoB = typeof b === "string" && !Number.isNaN(Date.parse(b.trim()))
    ? new Date(Date.parse(b.trim())).toISOString()
    : null;
  if (isoA && isoB) {
    const msA = Date.parse(isoA);
    const msB = Date.parse(isoB);
    return mode === "earliest" ? (msA <= msB ? isoA : isoB) : (msA >= msB ? isoA : isoB);
  }
  return isoA ?? isoB ?? fallback;
}

function isSuspiciousRedirectValue(rawValue: string): boolean {
  const value = rawValue.trim();
  if (!value) return false;
  const lower = value.toLowerCase();
  if (
    lower.startsWith("javascript:") ||
    lower.startsWith("data:") ||
    lower.startsWith("file:") ||
    lower.startsWith("vbscript:")
  ) {
    return true;
  }
  if (/^https?:\/\//i.test(value)) {
    let target: URL;
    try {
      target = new URL(value);
    } catch {
      return true;
    }
    const targetHost = target.hostname
      .toLowerCase()
      .replace(/^\[|\]$/g, "")
      .replace(/\.$/, "");
    if (
      !targetHost ||
      BLOCKED_SOURCE_HOSTNAMES.has(targetHost) ||
      targetHost.endsWith(".local") ||
      targetHost.endsWith(".localhost") ||
      targetHost.endsWith(".internal") ||
      targetHost.endsWith(".onion")
    ) {
      return true;
    }
    if (net.isIP(targetHost) && isBlockedIpAddress(targetHost)) {
      return true;
    }
  }
  return false;
}

function hasSuspiciousRedirectParam(urlString: string): boolean {
  if (!urlString) return false;
  let parsed: URL;
  try {
    parsed = new URL(urlString);
  } catch {
    return false;
  }
  for (const [key, value] of parsed.searchParams.entries()) {
    if (!SUSPICIOUS_REDIRECT_PARAM_KEYS.has(key.toLowerCase())) continue;
    if (isSuspiciousRedirectValue(value)) return true;
  }
  return false;
}

function normalizeCategory(raw: unknown): OpportunityCategory {
  if (typeof raw === "string") {
    const clean = raw.trim().toLowerCase() as OpportunityCategory;
    if (VALID_CATEGORIES.has(clean)) return clean;
  }
  return "other_zero_cost";
}

function normalizeTrustLevel(raw: unknown): SourceTrustLevel {
  if (typeof raw === "string") {
    const clean = raw.trim().toLowerCase() as SourceTrustLevel;
    if (VALID_TRUST_LEVELS.has(clean)) return clean;
  }
  return "unknown";
}

/**
 * Normalizes and validates an opportunity source URL strictly offline.
 *
 * SECURITY BOUNDARY:
 * - Only accepts `http:` and `https:` URLs without embedded credentials.
 * - Rejects localhost, local/internal hostnames, and private/loopback/reserved IP literals
 *   by reusing `isBlockedIpAddress()` from `server/security.ts`.
 * - This module NEVER fetches URLs and NEVER treats the returned URL as trusted for execution.
 * - Any future HTTP fetcher MUST independently invoke `assertSafeExternalUrl()` and
 *   `safeUndiciAgent` (DNS resolution, private IP verification, redirect checks, and re-validation).
 */
export function normalizeSourceUrl(rawUrl: unknown): NormalizedSourceUrlResult {
  if (typeof rawUrl !== "string") {
    return { valid: false, normalizedUrl: "", hostname: "", reason: "来源 URL 缺失或类型无效。" };
  }
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return { valid: false, normalizedUrl: "", hostname: "", reason: "来源 URL 不能为空。" };
  }
  if (trimmed.length > 2048) {
    return { valid: false, normalizedUrl: "", hostname: "", reason: "来源 URL 长度超过 2048 字符上限。" };
  }
  if (/[\r\n\0]/.test(trimmed)) {
    return { valid: false, normalizedUrl: "", hostname: "", reason: "来源 URL 包含非法控制字符。" };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { valid: false, normalizedUrl: "", hostname: "", reason: "来源 URL 格式无效。" };
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return {
      valid: false,
      normalizedUrl: "",
      hostname: "",
      reason: `来源 URL 协议不受支持（${parsed.protocol}），仅允许 http:// 或 https://。`,
    };
  }

  if (parsed.username || parsed.password) {
    return {
      valid: false,
      normalizedUrl: "",
      hostname: "",
      reason: "来源 URL 不允许包含用户名或密码。",
    };
  }

  const host = parsed.hostname
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/\.$/, "");

  if (
    !host ||
    BLOCKED_SOURCE_HOSTNAMES.has(host) ||
    host.endsWith(".local") ||
    host.endsWith(".localhost") ||
    host.endsWith(".internal") ||
    host.endsWith(".onion")
  ) {
    return {
      valid: false,
      normalizedUrl: "",
      hostname: host,
      reason: `出于安全策略，已拒绝本地或内网来源域名（${host || "unknown"}）。`,
    };
  }

  if (net.isIP(host) && isBlockedIpAddress(host)) {
    return {
      valid: false,
      normalizedUrl: "",
      hostname: host,
      reason: `出于安全策略，已拒绝私有或保留 IP 来源地址（${host}）。`,
    };
  }

  // Build canonical URL: lowercase protocol/host, strip fragment, drop tracking params, sort remaining query params.
  const canonical = new URL(`${parsed.protocol}//${parsed.host.toLowerCase()}${parsed.pathname}`);
  const cleanParams = new URLSearchParams();
  for (const [key, value] of parsed.searchParams.entries()) {
    const lowerKey = key.toLowerCase();
    if (lowerKey.startsWith("utm_") || TRACKING_QUERY_PARAMS.has(lowerKey)) continue;
    cleanParams.append(key, value);
  }
  const sortedEntries = Array.from(cleanParams.entries()).sort(([kA, vA], [kB, vB]) => {
    const cmp = kA.localeCompare(kB);
    return cmp !== 0 ? cmp : vA.localeCompare(vB);
  });
  for (const [k, v] of sortedEntries) {
    canonical.searchParams.append(k, v);
  }

  // Normalize trailing slash on non-root paths to reduce duplicate variance.
  let normalized = canonical.toString();
  if (canonical.pathname.length > 1 && canonical.pathname.endsWith("/") && !canonical.search) {
    normalized = normalized.slice(0, -1);
  }

  return {
    valid: true,
    normalizedUrl: normalized,
    hostname: host,
  };
}

function sanitizeEvidenceList(rawEvidence: unknown, fallbackTime: string): {
  evidence: OpportunityEvidence[];
  invalidCount: number;
} {
  if (!Array.isArray(rawEvidence)) {
    return { evidence: [], invalidCount: rawEvidence === undefined || rawEvidence === null ? 0 : 1 };
  }

  const evidence: OpportunityEvidence[] = [];
  let invalidCount = 0;

  for (const entry of rawEvidence.slice(0, 30)) {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      invalidCount += 1;
      continue;
    }
    const obj = entry as Record<string, unknown>;
    const summary = sanitizeString(obj.summary, 400);
    if (!summary) {
      invalidCount += 1;
      continue;
    }

    const rawType = typeof obj.type === "string" ? obj.type.trim().toLowerCase() : "other";
    const type: EvidenceType = VALID_EVIDENCE_TYPES.has(rawType as EvidenceType)
      ? (rawType as EvidenceType)
      : "other";

    let sourceUrl: string | undefined;
    let sourceUrlValid: boolean | undefined;
    if (obj.sourceUrl !== undefined && obj.sourceUrl !== null && String(obj.sourceUrl).trim() !== "") {
      const checked = normalizeSourceUrl(obj.sourceUrl);
      sourceUrlValid = checked.valid;
      sourceUrl = checked.valid ? checked.normalizedUrl : undefined;
    }

    const defaultCredibility =
      type === "official_listing" || type === "payment_terms"
        ? 70
        : type === "platform_profile" || type === "contract_draft"
          ? 60
          : type === "community_review"
            ? 45
            : 30;

    const credibilityScore = clampNumber(obj.credibilityScore, 0, 100, defaultCredibility);
    const id =
      sanitizeString(obj.id, 64) ||
      `ev_${crypto.createHash("sha256").update(`${type}|${summary}|${sourceUrl ?? ""}`).digest("hex").slice(0, 10)}`;

    evidence.push({
      id,
      type,
      summary,
      ...(sourceUrl ? { sourceUrl } : {}),
      ...(sourceUrlValid !== undefined ? { sourceUrlValid } : {}),
      credibilityScore,
      // Evidence submitted into the evaluation engine is never self-certified as verified.
      verified: false,
      capturedAt: normalizeIsoTimestamp(obj.capturedAt, fallbackTime),
    });
  }

  return { evidence, invalidCount };
}

function normalizeTitleKey(title: string): string {
  return title
    .toLowerCase()
    .replace(/[\s\p{P}\p{S}]+/gu, " ")
    .trim();
}

function buildDedupeFingerprint(params: {
  sourceUrlValid: boolean;
  sourceUrl: string;
  sourceName: string;
  category: OpportunityCategory;
  title: string;
  estimatedRevenue: number;
  estimatedCost: number;
}): string {
  const titleKey = normalizeTitleKey(params.title);
  if (params.sourceUrlValid && params.sourceUrl) {
    // Combine canonical source URL AND normalized title so distinct jobs listed on the same page
    // are never falsely collapsed into one record.
    return crypto
      .createHash("sha256")
      .update(`url:${params.sourceUrl}||title:${titleKey}`)
      .digest("hex")
      .slice(0, 20);
  }
  const srcKey = params.sourceName.toLowerCase().trim() || "unknown";
  return crypto
    .createHash("sha256")
    .update(
      `nosrc:${srcKey}||cat:${params.category}||title:${titleKey}||rev:${params.estimatedRevenue}||cost:${params.estimatedCost}`
    )
    .digest("hex")
    .slice(0, 20);
}

function computeRiskLevel(riskScore: number): RiskLevel {
  if (riskScore >= 80) return "critical";
  if (riskScore >= 55) return "high";
  if (riskScore >= 30) return "medium";
  return "low";
}

function computeVerificationScore(params: {
  sourceUrlValid: boolean;
  sourceTrustLevel: SourceTrustLevel;
  evidence: OpportunityEvidence[];
  descriptionLength: number;
  sourceName: string;
}): number {
  let score = 0;

  if (params.sourceName && params.sourceName !== "未知来源") {
    score += 8;
  }
  if (params.sourceUrlValid) {
    score += 18;
  }

  switch (params.sourceTrustLevel) {
    case "high":
      score += 22;
      break;
    case "medium":
      score += 14;
      break;
    case "low":
      score += 5;
      break;
    default:
      break;
  }

  if (params.evidence.length > 0) {
    const avgCredibility =
      params.evidence.reduce((sum, item) => sum + item.credibilityScore, 0) / params.evidence.length;
    const validEvidenceUrlCount = params.evidence.filter((e) => e.sourceUrlValid === true).length;
    const typeDiversity = new Set(params.evidence.map((e) => e.type)).size;

    score += Math.min(28, avgCredibility * 0.32);
    score += Math.min(12, typeDiversity * 4);
    score += Math.min(8, validEvidenceUrlCount * 4);
  }

  if (params.descriptionLength >= 40) {
    score += 4;
  }

  return Math.round(clampNumber(score, 0, 100, 0));
}

function computeQualityScore(params: {
  verificationScore: number;
  riskScore: number;
  estimatedNetIncome: number;
  estimatedHourlyRate: number | null;
  status: OpportunityStatus;
}): number {
  if (params.status === "rejected" || params.status === "archived") {
    return 0;
  }
  const netComponent =
    params.estimatedNetIncome <= 0
      ? 0
      : Math.min(25, Math.log10(params.estimatedNetIncome + 1) * 9);
  const hourlyComponent =
    params.estimatedHourlyRate === null || params.estimatedHourlyRate <= 0
      ? 0
      : Math.min(25, (params.estimatedHourlyRate / 120) * 25);
  const verificationComponent = (params.verificationScore / 100) * 35;
  const safetyComponent = ((100 - params.riskScore) / 100) * 15;

  return Math.round(
    clampNumber(netComponent + hourlyComponent + verificationComponent + safetyComponent, 0, 100, 0)
  );
}

/**
 * Evaluates a single earning opportunity strictly offline against zero-capital,
 * evidence, safety, and risk rules. Never marks an opportunity as verified or auto-executable.
 */
export function evaluateOpportunity(
  input: OpportunityInput | null | undefined,
  config?: OpportunityEvaluationConfig
): OpportunityRecord {
  const cfg = resolveConfig(config);
  const nowIso = new Date().toISOString();
  const safeInput: OpportunityInput =
    input && typeof input === "object" && !Array.isArray(input) ? input : {};

  const title = sanitizeString(safeInput.title, 160) || "未命名机会";
  const description = sanitizeString(safeInput.description, 2000);
  const category = normalizeCategory(safeInput.category);
  const sourceName = sanitizeString(safeInput.sourceName, 100) || "未知来源";
  const currencyParsed = sanitizeCurrencyCode(safeInput.currency, cfg.defaultCurrency);
  const currency = currencyParsed.currency;
  const sourceTrustLevel = normalizeTrustLevel(safeInput.sourceTrustLevel);

  const createdAt = normalizeIsoTimestamp(safeInput.createdAt, nowIso);
  const updatedAt = normalizeIsoTimestamp(safeInput.updatedAt, nowIso);

  const urlResult = normalizeSourceUrl(safeInput.sourceUrl);
  const { evidence, invalidCount: invalidEvidenceCount } = sanitizeEvidenceList(
    safeInput.evidence,
    nowIso
  );

  const revenueParsed = parseFiniteNonNegative(safeInput.estimatedRevenue);
  const costParsed = parseFiniteNonNegative(safeInput.estimatedCost);
  const hoursParsed = parseFiniteNonNegative(safeInput.estimatedHours);

  const estimatedRevenue = revenueParsed.value;
  const estimatedCost = costParsed.value;
  const estimatedHours = hoursParsed.value;
  const estimatedNetIncome = round2(estimatedRevenue - estimatedCost);
  const estimatedHourlyRate =
    estimatedHours > 0 ? round2(estimatedNetIncome / estimatedHours) : null;

  const combinedText = [
    title,
    description,
    ...evidence.map((e) => e.summary),
  ].join("\n");

  const depositDetected = matchesNonNegated(combinedText, DEPOSIT_OR_UPFRONT_PATTERNS);
  const paidQualificationDetected = matchesNonNegated(combinedText, PAID_QUALIFICATION_PATTERNS);
  // Scam phrases (e.g. 零风险高回报, 稳赚不赔) are never allowed to be bypassed by negation words.
  const scamDetected = matchesAny(combinedText, OBVIOUS_SCAM_PATTERNS);
  const sensitiveDataDetected = matchesNonNegated(combinedText, SENSITIVE_DATA_PATTERNS);
  const legalCommitmentDetected = matchesNonNegated(combinedText, LEGAL_COMMITMENT_PATTERNS);

  const depositRequired = Boolean(safeInput.depositRequired) || depositDetected;
  const upfrontPaymentRequired =
    Boolean(safeInput.upfrontPaymentRequired) || depositDetected || estimatedCost > 0;
  const paidQualificationRequired =
    Boolean(safeInput.paidQualificationRequired) || paidQualificationDetected;
  const requiresSensitiveData = Boolean(safeInput.requiresSensitiveData) || sensitiveDataDetected;
  const requiresLegalCommitment =
    Boolean(safeInput.requiresLegalCommitment) || legalCommitmentDetected;

  const reviewReasons: string[] = [];
  const riskFlags: string[] = [];
  let riskScore = 0;
  let hardReject = false;
  let requiresManualReview = false;

  if (!input || typeof input !== "object" || Array.isArray(input)) {
    riskFlags.push("INVALID_INPUT");
    reviewReasons.push("输入对象无效或为空，已按待验证异常记录处理。");
    riskScore += 45;
  }

  if (title === "未命名机会") {
    riskFlags.push("MISSING_TITLE");
    reviewReasons.push("机会缺少有效标题。");
    riskScore += 15;
  }

  if (currencyParsed.invalid) {
    riskFlags.push("INVALID_CURRENCY_CODE");
    reviewReasons.push(`货币代码格式非法，已安全回退为默认货币 ${cfg.defaultCurrency}。`);
    riskScore += 15;
  }

  if (revenueParsed.invalid || costParsed.invalid || hoursParsed.invalid) {
    riskFlags.push("INVALID_NUMERIC_FIELD");
    reviewReasons.push("预估收入、成本或工时包含无效数值（如 NaN、Infinity 或负数），已归零处理。");
    riskScore += 30;
  }

  if (invalidEvidenceCount > 0) {
    riskFlags.push("MALFORMED_EVIDENCE");
    reviewReasons.push(`已过滤 ${invalidEvidenceCount} 条格式异常的证据项。`);
    riskScore += 10;
  }

  // Hard Rejection Rules (RM 0 & anti-scam core principles)
  if (depositRequired || Boolean(safeInput.upfrontPaymentRequired) || depositDetected) {
    hardReject = true;
    riskScore = Math.max(riskScore, 95);
    riskFlags.push("DEPOSIT_OR_UPFRONT_REQUIRED");
    reviewReasons.push("直接拒绝：要求押金、保证金或预付费用，违反零启动资金原则。");
  }

  if (cfg.attemptedMaxCostBypass) {
    riskFlags.push("UPFRONT_COST_OVERRIDE_IGNORED");
    reviewReasons.push(
      "安全策略强制执行 RM 0 启动资金规则，已忽略通过配置放宽 maxUpfrontCost 的尝试。"
    );
  }

  if (estimatedCost > cfg.maxUpfrontCost) {
    hardReject = true;
    riskScore = Math.max(riskScore, 85);
    riskFlags.push("EXCEEDS_MAX_UPFRONT_COST");
    reviewReasons.push(
      `直接拒绝：预估启动成本 ${currency} ${estimatedCost} 超过系统强制上限 ${currency} 0（禁止普通配置放宽）。`
    );
  }

  if (paidQualificationRequired) {
    hardReject = true;
    riskScore = Math.max(riskScore, 90);
    riskFlags.push("PAID_QUALIFICATION_REQUIRED");
    reviewReasons.push("直接拒绝：要求先购买课程、软件、会员或资格，不符合零成本要求。");
  }

  if (scamDetected) {
    hardReject = true;
    riskScore = Math.max(riskScore, 98);
    riskFlags.push("SCAM_PATTERN_DETECTED");
    reviewReasons.push("直接拒绝：检测到明显诈骗或高风险异常特征（如保本高回报/刷单/代收走账）。");
  }

  if (estimatedNetIncome <= 0) {
    hardReject = true;
    riskScore = Math.max(riskScore, 70);
    riskFlags.push(estimatedRevenue <= 0 ? "ZERO_OR_MISSING_REVENUE" : "NEGATIVE_OR_ZERO_NET_INCOME");
    reviewReasons.push(
      estimatedRevenue <= 0
        ? "直接拒绝：预估收入为 0 或未提供有效收益预估。"
        : `直接拒绝：预估收入（${currency} ${estimatedRevenue}）低于或等于预估成本（${currency} ${estimatedCost}），净收入非正。`
    );
  }

  // Hourly rate check against caller-configured minimum threshold (missing/invalid hours cannot bypass)
  if (cfg.minHourlyRate > 0) {
    if (estimatedHourlyRate === null) {
      requiresManualReview = true;
      riskFlags.push("MISSING_HOURS_FOR_MIN_RATE_CHECK");
      riskScore += 15;
      reviewReasons.push(
        `已配置最低时薪门槛（${currency} ${cfg.minHourlyRate}/小时），但预计工时缺失或无效，无法判定是否达标，必须保持待验证状态。`
      );
    } else if (estimatedHourlyRate < cfg.minHourlyRate) {
      riskFlags.push("BELOW_MIN_HOURLY_RATE");
      if (cfg.rejectBelowMinHourlyRate) {
        hardReject = true;
        riskScore += 25;
        reviewReasons.push(
          `直接拒绝：预计时薪（${currency} ${estimatedHourlyRate}/小时）低于最低门槛（${currency} ${cfg.minHourlyRate}/小时）。`
        );
      } else {
        requiresManualReview = true;
        riskScore += 15;
        reviewReasons.push(
          `预计时薪（${currency} ${estimatedHourlyRate}/小时）低于最低门槛（${currency} ${cfg.minHourlyRate}/小时），需人工复核。`
        );
      }
    }
  }

  // Source URL validation (never auto-trusted for execution)
  if (!urlResult.valid) {
    riskFlags.push("INVALID_OR_UNSAFE_SOURCE_URL");
    riskScore += 30;
    reviewReasons.push(urlResult.reason || "来源 URL 无效或被安全规则拒绝。");
  } else if (hasSuspiciousRedirectParam(urlResult.normalizedUrl)) {
    requiresManualReview = true;
    riskFlags.push("SUSPICIOUS_REDIRECT_PARAM");
    riskScore += 20;
    reviewReasons.push(
      "来源 URL 包含可疑跳转参数（指向本地/内网地址或危险协议），任何未来抓取前必须重新经过 SSRF 校验。"
    );
  }

  if (sourceTrustLevel === "unknown" || sourceTrustLevel === "low") {
    riskFlags.push("LOW_OR_UNKNOWN_SOURCE_TRUST");
    riskScore += sourceTrustLevel === "unknown" ? 22 : 15;
    reviewReasons.push("来源可信度不明或较低，需补充官方验证信息。");
  }

  // Evidence completeness
  if (evidence.length === 0) {
    riskFlags.push("INSUFFICIENT_EVIDENCE");
    riskScore += 25;
    reviewReasons.push("证据不足：缺少可追溯的来源或条款证据。");
  }

  // Manual review gates for sensitive data & legal commitments
  if (requiresSensitiveData) {
    requiresManualReview = true;
    riskScore = Math.max(riskScore + 25, 65);
    riskFlags.push("SENSITIVE_DATA_REQUIRED");
    reviewReasons.push("必须人工审核：涉及敏感个人资料或凭据，未经用户明确授权不得提交。");
  }

  if (requiresLegalCommitment) {
    requiresManualReview = true;
    riskScore = Math.max(riskScore + 20, 60);
    riskFlags.push("LEGAL_COMMITMENT_REQUIRED");
    reviewReasons.push("必须人工审核：涉及合同签署、授权或法律承诺，不得自动执行。");
  }

  const verificationScore = computeVerificationScore({
    sourceUrlValid: urlResult.valid,
    sourceTrustLevel,
    evidence,
    descriptionLength: description.length,
    sourceName,
  });

  if (verificationScore < cfg.minVerificationScore) {
    riskFlags.push("LOW_VERIFICATION_SCORE");
    reviewReasons.push(
      `验证评分（${verificationScore} 分）低于最低审核门槛（${cfg.minVerificationScore} 分），保持待验证状态。`
    );
  }

  riskScore = Math.round(clampNumber(riskScore, 0, 100, 0));
  const riskLevel = computeRiskLevel(riskScore);

  // Determine final status cleanly: hard safety rejections ALWAYS override `archived`.
  let status: OpportunityStatus;
  if (hardReject) {
    status = "rejected";
    if (safeInput.status === "archived") {
      riskFlags.push("ARCHIVED_REJECTED_OVERRIDE");
      reviewReasons.push(
        "安全优先：记录虽标记为 archived，但触发硬性拒绝条件，强制保留 rejected 状态。"
      );
    }
  } else if (safeInput.status === "archived") {
    status = "archived";
    reviewReasons.push("记录已归档，不参与排序与后续审核队列。");
  } else if (
    !urlResult.valid ||
    (cfg.requireEvidenceForReview && evidence.length === 0) ||
    verificationScore < cfg.minVerificationScore ||
    requiresManualReview ||
    riskLevel === "high" ||
    riskLevel === "critical" ||
    sourceTrustLevel === "unknown"
  ) {
    status = "pending_verification";
    if (riskLevel === "high" || riskLevel === "critical") {
      reviewReasons.push("高风险机会不得自动执行，已进入人工待验证状态。");
    }
  } else {
    status = "eligible_for_review";
    reviewReasons.push(
      "状态说明：eligible_for_review 仅表示通过初筛可进入下一步人工审核，不代表机会已确认真实或可直接执行。"
    );
  }

  if (estimatedHours <= 0 && status !== "rejected") {
    reviewReasons.push("未提供有效预计工时，无法计算预计时薪。");
  }

  const qualityScore = computeQualityScore({
    verificationScore,
    riskScore,
    estimatedNetIncome,
    estimatedHourlyRate,
    status,
  });

  const dedupeFingerprint = buildDedupeFingerprint({
    sourceUrlValid: urlResult.valid,
    sourceUrl: urlResult.normalizedUrl,
    sourceName,
    category,
    title,
    estimatedRevenue,
    estimatedCost,
  });

  const id =
    sanitizeString(safeInput.id, 64) ||
    `opp_${crypto.createHash("sha256").update(`${dedupeFingerprint}|${createdAt}`).digest("hex").slice(0, 12)}`;

  return {
    id,
    title,
    description,
    category,
    sourceName,
    sourceUrl: urlResult.valid ? urlResult.normalizedUrl : "",
    sourceUrlValid: urlResult.valid,
    sourceUrlTrustedForExecution: false,
    currency,
    estimatedRevenue,
    estimatedCost,
    estimatedNetIncome,
    estimatedHours,
    estimatedHourlyRate,
    upfrontPaymentRequired,
    depositRequired,
    paidQualificationRequired,
    requiresSensitiveData,
    requiresLegalCommitment,
    sourceTrustLevel,
    riskLevel,
    riskScore,
    verificationScore,
    qualityScore,
    evidence,
    reviewReasons: Array.from(new Set(reviewReasons)),
    riskFlags: Array.from(new Set(riskFlags)),
    requiresManualReview: requiresManualReview || riskLevel === "high" || riskLevel === "critical",
    isVerified: false,
    canAutoExecute: false,
    status,
    dedupeFingerprint,
    createdAt,
    updatedAt,
  };
}

function mergeDistinctEvidence(
  primary: unknown,
  secondary: unknown,
  fallbackTime: string
): OpportunityEvidence[] {
  const combined = [
    ...(Array.isArray(primary) ? primary : []),
    ...(Array.isArray(secondary) ? secondary : []),
  ];
  const { evidence: sanitized } = sanitizeEvidenceList(combined, fallbackTime);
  const seen = new Set<string>();
  const merged: OpportunityEvidence[] = [];
  for (const item of sanitized) {
    const key = `${item.type}|${item.summary.toLowerCase().trim()}|${item.sourceUrl ?? ""}`;
    if (seen.has(key)) continue;
    seen.add(key);
    merged.push({
      id: item.id,
      type: item.type,
      summary: item.summary,
      ...(item.sourceUrl ? { sourceUrl: item.sourceUrl } : {}),
      ...(item.sourceUrlValid !== undefined ? { sourceUrlValid: item.sourceUrlValid } : {}),
      credibilityScore: item.credibilityScore,
      verified: false,
      capturedAt: item.capturedAt,
    });
    if (merged.length >= 30) break;
  }
  return merged;
}

function sanitizeRecordForDedupe(record: OpportunityRecord, nowIso: string): OpportunityRecord {
  const raw = record as unknown as Record<string, unknown>;
  const safeTitle = sanitizeString(raw.title, 160) || "未命名机会";
  const safeDescription = sanitizeString(raw.description, 2000);
  const safeCategory = normalizeCategory(raw.category);
  const safeSourceName = sanitizeString(raw.sourceName, 100) || "未知来源";
  const safeCurrencyParsed = sanitizeCurrencyCode(raw.currency, DEFAULT_CONFIG.defaultCurrency);
  const safeCurrency = safeCurrencyParsed.currency;
  const safeTrustLevel = normalizeTrustLevel(raw.sourceTrustLevel);

  const createdAt = normalizeIsoTimestamp(raw.createdAt, nowIso);
  const updatedAt = normalizeIsoTimestamp(raw.updatedAt, createdAt);

  const normalizedUrlResult = normalizeSourceUrl(raw.sourceUrl);
  const { evidence: sanitizedEvidence, invalidCount: invalidEvidenceCount } = sanitizeEvidenceList(
    raw.evidence,
    createdAt
  );

  const revenueParsed = parseFiniteNonNegative(raw.estimatedRevenue);
  const costParsed = parseFiniteNonNegative(raw.estimatedCost);
  const hoursParsed = parseFiniteNonNegative(raw.estimatedHours);
  const estimatedRevenue = revenueParsed.value;
  const estimatedCost = costParsed.value;
  const estimatedHours = hoursParsed.value;
  const estimatedNetIncome = round2(estimatedRevenue - estimatedCost);
  const estimatedHourlyRate =
    estimatedHours > 0 ? round2(estimatedNetIncome / estimatedHours) : null;

  const combinedText = [safeTitle, safeDescription, ...sanitizedEvidence.map((e) => e.summary)].join(
    "\n"
  );
  const depositDetected = matchesNonNegated(combinedText, DEPOSIT_OR_UPFRONT_PATTERNS);
  const paidQualificationDetected = matchesNonNegated(combinedText, PAID_QUALIFICATION_PATTERNS);
  const scamDetected = matchesAny(combinedText, OBVIOUS_SCAM_PATTERNS);
  const sensitiveDataDetected = matchesNonNegated(combinedText, SENSITIVE_DATA_PATTERNS);
  const legalCommitmentDetected = matchesNonNegated(combinedText, LEGAL_COMMITMENT_PATTERNS);

  const depositRequired = Boolean(raw.depositRequired) || depositDetected;
  const upfrontPaymentRequired =
    Boolean(raw.upfrontPaymentRequired) || depositDetected || estimatedCost > 0;
  const paidQualificationRequired =
    Boolean(raw.paidQualificationRequired) || paidQualificationDetected;
  const requiresSensitiveData = Boolean(raw.requiresSensitiveData) || sensitiveDataDetected;
  const requiresLegalCommitment = Boolean(raw.requiresLegalCommitment) || legalCommitmentDetected;

  const reviewReasons = sanitizeStringList(raw.reviewReasons, 40, 300);
  const riskFlags = sanitizeStringList(raw.riskFlags, 40, 80);

  if (safeCurrencyParsed.invalid && !riskFlags.includes("INVALID_CURRENCY_CODE")) {
    riskFlags.push("INVALID_CURRENCY_CODE");
  }
  if (invalidEvidenceCount > 0 && !riskFlags.includes("MALFORMED_EVIDENCE")) {
    riskFlags.push("MALFORMED_EVIDENCE");
  }
  if (
    (revenueParsed.invalid || costParsed.invalid || hoursParsed.invalid) &&
    !riskFlags.includes("INVALID_NUMERIC_FIELD")
  ) {
    riskFlags.push("INVALID_NUMERIC_FIELD");
  }

  let suspiciousRedirect = false;
  if (normalizedUrlResult.valid && hasSuspiciousRedirectParam(normalizedUrlResult.normalizedUrl)) {
    suspiciousRedirect = true;
    if (!riskFlags.includes("SUSPICIOUS_REDIRECT_PARAM")) {
      riskFlags.push("SUSPICIOUS_REDIRECT_PARAM");
    }
  }

  const hardReject =
    depositRequired ||
    Boolean(raw.upfrontPaymentRequired) ||
    paidQualificationRequired ||
    scamDetected ||
    estimatedCost > 0 ||
    estimatedNetIncome <= 0;

  let riskScore = Math.round(clampNumber(raw.riskScore, 0, 100, 0));
  if (hardReject) {
    riskScore = Math.max(riskScore, scamDetected ? 98 : depositRequired ? 95 : 85);
  }
  const verificationScore = Math.round(clampNumber(raw.verificationScore, 0, 100, 0));
  const rawStatus =
    typeof raw.status === "string" && VALID_STATUSES.has(raw.status as OpportunityStatus)
      ? (raw.status as OpportunityStatus)
      : "pending_verification";

  const status: OpportunityStatus = hardReject
    ? "rejected"
    : !normalizedUrlResult.valid || suspiciousRedirect
      ? rawStatus === "archived"
        ? "archived"
        : "pending_verification"
      : rawStatus;

  const qualityScore =
    status === "rejected" || status === "archived"
      ? 0
      : Math.round(clampNumber(raw.qualityScore, 0, 100, 0));

  const riskLevel = computeRiskLevel(riskScore);
  const key = buildDedupeFingerprint({
    sourceUrlValid: normalizedUrlResult.valid,
    sourceUrl: normalizedUrlResult.normalizedUrl,
    sourceName: safeSourceName,
    category: safeCategory,
    title: safeTitle,
    estimatedRevenue,
    estimatedCost,
  });

  const id =
    sanitizeString(raw.id, 64) ||
    `opp_${crypto.createHash("sha256").update(`${key}|${createdAt}`).digest("hex").slice(0, 12)}`;

  return {
    id,
    title: safeTitle,
    description: safeDescription,
    category: safeCategory,
    sourceName: safeSourceName,
    sourceUrl: normalizedUrlResult.valid ? normalizedUrlResult.normalizedUrl : "",
    sourceUrlValid: normalizedUrlResult.valid,
    sourceUrlTrustedForExecution: false,
    currency: safeCurrency,
    estimatedRevenue,
    estimatedCost,
    estimatedNetIncome,
    estimatedHours,
    estimatedHourlyRate,
    upfrontPaymentRequired,
    depositRequired,
    paidQualificationRequired,
    requiresSensitiveData,
    requiresLegalCommitment,
    sourceTrustLevel: safeTrustLevel,
    riskLevel,
    riskScore,
    verificationScore,
    qualityScore,
    evidence: sanitizedEvidence,
    reviewReasons,
    riskFlags,
    requiresManualReview:
      Boolean(raw.requiresManualReview) ||
      requiresSensitiveData ||
      requiresLegalCommitment ||
      suspiciousRedirect ||
      riskLevel === "high" ||
      riskLevel === "critical",
    isVerified: false,
    canAutoExecute: false,
    status,
    dedupeFingerprint: key,
    createdAt,
    updatedAt,
  };
}

/**
 * Deduplicates opportunity records using canonical source URL + normalized title
 * (or strict composite keys when source URL is missing).
 * NEVER collapses distinct jobs merely because their titles look similar.
 * Re-sanitizes all external fields and never spreads untrusted properties.
 * If duplicate records conflict on rejection, the stricter `rejected` status is preserved.
 */
export function deduplicateOpportunities(records: readonly OpportunityRecord[]): OpportunityRecord[] {
  if (!Array.isArray(records)) return [];

  const nowIso = new Date().toISOString();
  const byKey = new Map<string, OpportunityRecord>();

  for (const record of records) {
    if (!record || typeof record !== "object" || Array.isArray(record)) continue;
    const normalizedRecord = sanitizeRecordForDedupe(record, nowIso);
    const key = normalizedRecord.dedupeFingerprint;

    const existing = byKey.get(key);
    if (!existing) {
      byKey.set(key, normalizedRecord);
      continue;
    }

    // Prefer keeping rejected status if either copy failed safety rules (even over archived).
    const winner =
      existing.status === "rejected"
        ? existing
        : normalizedRecord.status === "rejected"
          ? normalizedRecord
          : normalizedRecord.verificationScore > existing.verificationScore ||
              (normalizedRecord.verificationScore === existing.verificationScore &&
                normalizedRecord.qualityScore > existing.qualityScore)
            ? normalizedRecord
            : existing;
    const loser = winner === existing ? normalizedRecord : existing;

    const earliestCreatedAt = pickSafeTimestamp(
      existing.createdAt,
      normalizedRecord.createdAt,
      "earliest",
      nowIso
    );
    const latestUpdatedAt = pickSafeTimestamp(
      existing.updatedAt,
      normalizedRecord.updatedAt,
      "latest",
      earliestCreatedAt
    );

    byKey.set(key, {
      id: winner.id,
      title: winner.title,
      description: winner.description,
      category: winner.category,
      sourceName: winner.sourceName,
      sourceUrl: winner.sourceUrl,
      sourceUrlValid: winner.sourceUrlValid,
      sourceUrlTrustedForExecution: false,
      currency: winner.currency,
      estimatedRevenue: winner.estimatedRevenue,
      estimatedCost: winner.estimatedCost,
      estimatedNetIncome: winner.estimatedNetIncome,
      estimatedHours: winner.estimatedHours,
      estimatedHourlyRate: winner.estimatedHourlyRate,
      upfrontPaymentRequired: winner.upfrontPaymentRequired || loser.upfrontPaymentRequired,
      depositRequired: winner.depositRequired || loser.depositRequired,
      paidQualificationRequired:
        winner.paidQualificationRequired || loser.paidQualificationRequired,
      requiresSensitiveData: winner.requiresSensitiveData || loser.requiresSensitiveData,
      requiresLegalCommitment: winner.requiresLegalCommitment || loser.requiresLegalCommitment,
      sourceTrustLevel: winner.sourceTrustLevel,
      riskLevel: winner.riskLevel,
      riskScore: winner.riskScore,
      verificationScore: winner.verificationScore,
      qualityScore: winner.qualityScore,
      evidence: mergeDistinctEvidence(winner.evidence, loser.evidence, earliestCreatedAt),
      reviewReasons: sanitizeStringList([...winner.reviewReasons, ...loser.reviewReasons], 60, 300),
      riskFlags: sanitizeStringList([...winner.riskFlags, ...loser.riskFlags], 60, 80),
      requiresManualReview: winner.requiresManualReview || loser.requiresManualReview,
      isVerified: false,
      canAutoExecute: false,
      status: winner.status,
      dedupeFingerprint: key,
      createdAt: earliestCreatedAt,
      updatedAt: latestUpdatedAt,
    });
  }

  return Array.from(byKey.values());
}

/**
 * Ranks active opportunities by eligibility, quality score, risk score,
 * estimated hourly rate, and estimated net income.
 * Strictly excludes `rejected` and `archived` records.
 */
function getStatusPriority(status: OpportunityStatus): number {
  switch (status) {
    case "eligible_for_review":
      return 2;
    case "pending_verification":
      return 1;
    case "rejected":
    case "archived":
    default:
      return 0;
  }
}

function safeMetric(value: unknown, min: number, max: number, fallback = 0): number {
  return clampNumber(value, min, max, fallback);
}

export function rankOpportunities(records: readonly OpportunityRecord[]): OpportunityRecord[] {
  if (!Array.isArray(records)) return [];

  return records
    .filter(
      (rec): rec is OpportunityRecord =>
        Boolean(rec) &&
        typeof rec === "object" &&
        rec.status !== "rejected" &&
        rec.status !== "archived"
    )
    .slice()
    .sort((a: OpportunityRecord, b: OpportunityRecord) => {
      const statusDiff = getStatusPriority(b.status) - getStatusPriority(a.status);
      if (statusDiff !== 0) return statusDiff;

      const qualityDiff = safeMetric(b.qualityScore, 0, 100, 0) - safeMetric(a.qualityScore, 0, 100, 0);
      if (qualityDiff !== 0) return qualityDiff;

      const verificationDiff =
        safeMetric(b.verificationScore, 0, 100, 0) - safeMetric(a.verificationScore, 0, 100, 0);
      if (verificationDiff !== 0) return verificationDiff;

      const riskDiff = safeMetric(a.riskScore, 0, 100, 100) - safeMetric(b.riskScore, 0, 100, 100);
      if (riskDiff !== 0) return riskDiff;

      const hourlyA = safeMetric(a.estimatedHourlyRate, 0, MAX_SAFE_AMOUNT, 0);
      const hourlyB = safeMetric(b.estimatedHourlyRate, 0, MAX_SAFE_AMOUNT, 0);
      if (hourlyB !== hourlyA) return hourlyB - hourlyA;

      const netDiff =
        safeMetric(b.estimatedNetIncome, -MAX_SAFE_AMOUNT, MAX_SAFE_AMOUNT, 0) -
        safeMetric(a.estimatedNetIncome, -MAX_SAFE_AMOUNT, MAX_SAFE_AMOUNT, 0);
      if (netDiff !== 0) return netDiff;

      return String(a.id ?? "").localeCompare(String(b.id ?? ""));
    });
}


/**
 * Summarizes counts and ESTIMATED net income across evaluated opportunities.
 * Never describes estimated amounts as guaranteed or actual earned income.
 */
export function getOpportunitySummary(
  records: readonly OpportunityRecord[],
  defaultCurrency = "RM"
): OpportunitySummary {
  const safeCurrency = sanitizeCurrencyCode(defaultCurrency, "RM").currency;
  const totalsByCurrency: Record<string, CurrencyNetIncomeTotals> = {};
  const centsByCurrency = new Map<string, { eligibleCents: number; pendingCents: number }>();
  const activeCurrencies = new Set<string>();

  const summary: OpportunitySummary = {
    total: 0,
    pendingVerification: 0,
    eligibleForReview: 0,
    rejected: 0,
    archived: 0,
    currency: safeCurrency,
    hasMixedCurrencies: false,
    totalsByCurrency,
    estimatedEligibleNetIncome: 0,
    estimatedPendingNetIncome: 0,
    estimatedTotalActiveNetIncome: 0,
    incomeDisclaimer:
      "以上所有金额均为预估净收入（预估收入减去预估成本），不代表机会已验证真实，也不等于实际已到账收入。",
  };

  if (!Array.isArray(records)) return summary;

  const ensureCentsBucket = (code: string): { eligibleCents: number; pendingCents: number } => {
    let bucket = centsByCurrency.get(code);
    if (!bucket) {
      bucket = { eligibleCents: 0, pendingCents: 0 };
      centsByCurrency.set(code, bucket);
    }
    return bucket;
  };

  for (const rec of records) {
    if (!rec || typeof rec !== "object") continue;
    summary.total += 1;
    const recCurrency = sanitizeCurrencyCode(rec.currency, safeCurrency).currency;
    const clampedNet =
      typeof rec.estimatedNetIncome === "number" && Number.isFinite(rec.estimatedNetIncome)
        ? Math.min(rec.estimatedNetIncome, MAX_SAFE_AMOUNT)
        : 0;
    const netCents = clampedNet > 0 ? Math.round((clampedNet + Number.EPSILON) * 100) : 0;

    switch (rec.status) {
      case "pending_verification": {
        summary.pendingVerification += 1;
        activeCurrencies.add(recCurrency);
        ensureCentsBucket(recCurrency).pendingCents += netCents;
        break;
      }
      case "eligible_for_review": {
        summary.eligibleForReview += 1;
        activeCurrencies.add(recCurrency);
        ensureCentsBucket(recCurrency).eligibleCents += netCents;
        break;
      }
      case "rejected":
        summary.rejected += 1;
        break;
      case "archived":
        summary.archived += 1;
        break;
      default: {
        summary.pendingVerification += 1;
        activeCurrencies.add(recCurrency);
        ensureCentsBucket(recCurrency).pendingCents += netCents;
        break;
      }
    }
  }

  for (const [code, bucket] of centsByCurrency.entries()) {
    if (BLOCKED_CURRENCY_KEYS.has(code) || !VALID_CURRENCY_CODE_RE.test(code)) continue;
    const eligible = bucket.eligibleCents / 100;
    const pending = bucket.pendingCents / 100;
    const totalActive = (bucket.eligibleCents + bucket.pendingCents) / 100;
    totalsByCurrency[code] = {
      currency: code,
      estimatedEligibleNetIncome: eligible,
      estimatedPendingNetIncome: pending,
      estimatedTotalActiveNetIncome: totalActive,
    };
  }

  if (activeCurrencies.size > 1) {
    const list = Array.from(activeCurrencies).sort().join(" / ");
    summary.currency = "MIXED";
    summary.hasMixedCurrencies = true;
    summary.estimatedEligibleNetIncome = null;
    summary.estimatedPendingNetIncome = null;
    summary.estimatedTotalActiveNetIncome = null;
    summary.incomeDisclaimer =
      `检测到多种货币（${list}），未执行汇率换算且禁止直接跨币种相加。请查看 totalsByCurrency 按币种独立统计；所有金额均为预估净收入，不等于实际已到账收入。`;
  } else if (activeCurrencies.size === 1) {
    const onlyCurrency = Array.from(activeCurrencies)[0];
    const bucket = totalsByCurrency[onlyCurrency];
    if (bucket) {
      summary.currency = onlyCurrency;
      summary.hasMixedCurrencies = false;
      summary.estimatedEligibleNetIncome = bucket.estimatedEligibleNetIncome;
      summary.estimatedPendingNetIncome = bucket.estimatedPendingNetIncome;
      summary.estimatedTotalActiveNetIncome = bucket.estimatedTotalActiveNetIncome;
    }
  }

  return summary;
}
