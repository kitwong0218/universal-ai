import crypto from "node:crypto";
import type { Dispatcher } from "undici";
import { callExternalApi } from "./externalApi.ts";
import {
  deduplicateOpportunities,
  evaluateOpportunity,
  getOpportunitySummary,
  normalizeSourceUrl,
  rankOpportunities,
  type OpportunityCategory,
  type OpportunityEvaluationConfig,
  type OpportunityInput,
  type OpportunityRecord,
  type OpportunitySummary,
} from "./opportunityEngine.ts";
import {
  detectHighRiskCommitment,
  enqueuePendingConfirmation,
  type PendingConfirmation,
} from "./confirmationLock.ts";
import { sanitizeString } from "../security.ts";

/**
 * Separated 4-stage architecture for Zero-Upfront-Capital (RM 0) Earning Opportunity Discovery:
 *   Stage 1 (Discovery): Fetch public HTTP JSON/RSS feeds via SSRF-guarded `callExternalApi`.
 *   Stage 2 (Credibility Verification): Probe candidate sourceUrl HTTP reachability, expiry & MY eligibility.
 *   Stage 3 (Risk & RM 0 Filtering): Enforce strict RM 0 cost & scam/deposit rejection via `opportunityEngine`.
 *   Stage 4 (Income Calculation & Ranking): Compute estimated net income/hourly rate & rank non-rejected items.
 *   Stage 5 (Action Authorization Gate): Block auto-execution for spend/signup/legal commitments via confirmationLock.
 */

export interface OpportunitySourceFeed {
  id: string;
  name: string;
  url: string;
  kind: "json_jobs" | "rss_atom";
  defaultCategory: OpportunityCategory;
  defaultCurrency?: string;
}

export interface DiscoveredCandidate {
  candidateId: string;
  feedId: string;
  feedName: string;
  fetchedAt: string;
  rawInput: OpportunityInput;
  locationHint?: string;
  publishedAt?: string;
  revenueKnown?: boolean;
  estimatedHoursKnown?: boolean;
}

export interface DiscoveryFeedReport {
  feedId: string;
  feedName: string;
  url: string;
  status: "ok" | "unreachable" | "blocked_or_failed";
  candidateCount: number;
  error?: string;
}

export interface OpportunityCredibilityReport {
  sourceUrl: string;
  sourceUrlValid: boolean;
  sourceReachable: boolean;
  httpStatus: number;
  validityStatus: "active_listing" | "likely_expired" | "unreachable" | "unverified";
  malaysiaEligibility: "eligible" | "restricted_other_region" | "unknown";
  checkedAt: string;
  evidenceSummary: string;
}

export interface VerifiedOpportunityPipelineItem {
  opportunity: OpportunityRecord;
  discovery: {
    feedId: string;
    feedName: string;
    fetchedAt: string;
    locationHint?: string;
    publishedAt?: string;
  };
  credibility: OpportunityCredibilityReport;
}

export interface OpportunityScanReport {
  scannedAt: string;
  query: string;
  feedsChecked: DiscoveryFeedReport[];
  totalDiscovered: number;
  verifiedReachableCount: number;
  acceptedForReviewCount: number;
  rejectedCount: number;
  items: VerifiedOpportunityPipelineItem[];
  summary: OpportunitySummary;
}

export const BUILTIN_PUBLIC_OPPORTUNITY_FEEDS: OpportunitySourceFeed[] = [
  {
    id: "remoteok_api",
    name: "RemoteOK 公开远程技术与自动化职位源",
    url: "https://remoteok.com/api",
    kind: "json_jobs",
    defaultCategory: "software_tech",
    defaultCurrency: "USD",
  },
  {
    id: "weworkremotely_rss",
    name: "WeWorkRemotely 公开远程自由职业 RSS",
    url: "https://weworkremotely.com/remote-jobs.rss",
    kind: "rss_atom",
    defaultCategory: "freelance_remote",
    defaultCurrency: "USD",
  },
];

const CLOSED_OR_EXPIRED_RE = /\b(expired|closed|position filled|no longer accepting|archived)\b|(已结束|已截止|已招满|已下线|已失效)/i;
const LOGIN_OR_CHALLENGE_RE = /\b(sign in to continue|log in to view|please log in|enable javascript|cf-browser-verification|attention required!?\s*\|\s*cloudflare|just a moment\.\.\.|verify you are human|captcha|access denied)\b|(请先登录|登录后查看|验证您是真人|安全验证)/i;
const SOFT_404_RE = /\b(404 not found|page not found|job not found|listing not found|this page (?:doesn't|does not) exist)\b|(页面不存在|该职位不存在|找不到该页面)/i;
const MY_OR_GLOBAL_ELIGIBLE_RE = /\b(malaysia|kuala lumpur|apac|asia|worldwide|anywhere|global|remote anywhere|100% remote)\b|(马来西亚|全球远程|不限地区)/i;
const OTHER_REGION_ONLY_RE = /\b(us only|usa only|united states only|u\.s\. residents only|uk only|eu only|canada only|must reside in the us|work authorization in the us)\b|(仅限美国|仅限欧盟|仅限英国)/i;

function stripHtmlTags(raw: string): string {
  return raw
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/\s+/g, " ")
    .trim();
}

function decodeXmlEntities(text: string): string {
  return text
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, "\"")
    .replace(/&#39;/g, "'");
}

function parseRssOrAtomItems(xmlText: string): Array<{
  title: string;
  link: string;
  description: string;
  pubDate: string;
}> {
  const items: Array<{ title: string; link: string; description: string; pubDate: string }> = [];
  const itemMatches = xmlText.match(/<(item|entry)\b[\s\S]*?<\/\1>/gi) ?? [];
  for (const block of itemMatches.slice(0, 25)) {
    const pick = (tag: string): string => {
      const m = block.match(new RegExp(`<${tag}\\b[^>]*>([\\s\\S]*?)<\\/${tag}>`, "i"));
      return m ? decodeXmlEntities(m[1]).trim() : "";
    };
    const atomLinkMatch = block.match(/<link\b[^>]*href=["']([^"']+)["']/i);
    const title = stripHtmlTags(pick("title")).slice(0, 140);
    const link = (pick("link") || (atomLinkMatch ? atomLinkMatch[1] : "")).trim();
    const description = stripHtmlTags(pick("description") || pick("summary") || pick("content")).slice(0, 1200);
    const pubDate = stripHtmlTags(pick("pubDate") || pick("updated") || pick("published")).slice(0, 64);
    if (title && link) {
      items.push({ title, link, description, pubDate });
    }
  }
  return items;
}

function extractMalaysiaEligibility(text: string): OpportunityCredibilityReport["malaysiaEligibility"] {
  if (OTHER_REGION_ONLY_RE.test(text)) return "restricted_other_region";
  if (MY_OR_GLOBAL_ELIGIBLE_RE.test(text)) return "eligible";
  return "unknown";
}

function inferEstimatedRevenue(text: string): {
  amount: number;
  currency: string | null;
  known: boolean;
} {
  const rmMatch = text.match(/\b(?:RM|MYR)\s?([0-9][0-9,]{0,7}(?:\.[0-9]{1,2})?)\b/i);
  if (rmMatch) {
    const parsed = Number(rmMatch[1].replace(/,/g, ""));
    if (Number.isFinite(parsed) && parsed > 0) return { amount: parsed, currency: "RM", known: true };
  }
  const usdMatch = text.match(/(?:USD\s?|\$)\s?([0-9][0-9,]{0,7}(?:\.[0-9]{1,2})?)\b/i);
  if (usdMatch) {
    const parsed = Number(usdMatch[1].replace(/,/g, ""));
    if (Number.isFinite(parsed) && parsed > 0) return { amount: parsed, currency: "USD", known: true };
  }
  // P0-2 fix: never fabricate default revenue (e.g. 300 USD) when no compensation figure is disclosed.
  return { amount: 0, currency: null, known: false };
}

function parseExplicitHours(value: unknown): { hours: number; known: boolean } {
  if (value === undefined || value === null || value === "") return { hours: 0, known: false };
  const parsed = Number(value);
  if (Number.isFinite(parsed) && parsed > 0) return { hours: parsed, known: true };
  return { hours: 0, known: false };
}

function normalizeFeedCurrency(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const upper = value.trim().toUpperCase();
  if (upper === "MYR") return "RM";
  return /^[A-Z]{2,6}$/.test(upper) ? upper : null;
}

/**
 * Stage 1 (Discovery Only):
 * Fetches public feeds via SSRF-safe `callExternalApi`. Never evaluates risk or claims verification here.
 */
export async function discoverOpportunityCandidates(options?: {
  query?: string;
  feeds?: OpportunitySourceFeed[];
  maxCandidatesPerFeed?: number;
  signal?: AbortSignal;
  dispatcher?: Dispatcher;
}): Promise<{
  candidates: DiscoveredCandidate[];
  feedReports: DiscoveryFeedReport[];
}> {
  const feeds =
    Array.isArray(options?.feeds) && options.feeds.length > 0
      ? options.feeds.slice(0, 6)
      : BUILTIN_PUBLIC_OPPORTUNITY_FEEDS;
  const maxPerFeed = Math.max(1, Math.min(20, options?.maxCandidatesPerFeed ?? 8));
  const queryTerms = sanitizeString(options?.query || "", 120)
    .toLowerCase()
    .split(/\s+/)
    .filter((w) => w.length >= 2);

  const candidates: DiscoveredCandidate[] = [];
  const feedReports: DiscoveryFeedReport[] = [];

  for (const feed of feeds) {
    if (options?.signal?.aborted) break;
    const fetchedAt = new Date().toISOString();
    const res = await callExternalApi(
      {
        url: feed.url,
        method: "GET",
        sideEffect: "read",
        allowAutoRetry: false,
        headers: {
          Accept: feed.kind === "json_jobs" ? "application/json" : "application/rss+xml, application/xml, text/xml",
          "User-Agent": "UniversalAI-OpportunityDiscovery/1.0",
        },
      },
      options?.signal,
      options?.dispatcher
    );

    if (!res.ok) {
      feedReports.push({
        feedId: feed.id,
        feedName: feed.name,
        url: feed.url,
        status: res.status === 0 ? "blocked_or_failed" : "unreachable",
        candidateCount: 0,
        error: res.error || `HTTP ${res.status}`,
      });
      continue;
    }

    if (res.truncated) {
      feedReports.push({
        feedId: feed.id,
        feedName: feed.name,
        url: feed.url,
        status: "blocked_or_failed",
        candidateCount: 0,
        error: "RESPONSE_TRUNCATED: 数据源响应超出安全字节限制并被截断，已拒绝不完整解析。",
      });
      continue;
    }

    let addedForFeed = 0;

    if (feed.kind === "json_jobs") {
      const hasValidJsonShape =
        Array.isArray(res.data) ||
        (res.data !== null &&
          typeof res.data === "object" &&
          !Array.isArray(res.data) &&
          Array.isArray((res.data as { jobs?: unknown[] }).jobs));
      if (!hasValidJsonShape) {
        feedReports.push({
          feedId: feed.id,
          feedName: feed.name,
          url: feed.url,
          status: "blocked_or_failed",
          candidateCount: 0,
          error: "INVALID_JSON_FEED: 数据源返回内容不是有效的职位列表 JSON 结构。",
        });
        continue;
      }

      const rawRows = Array.isArray(res.data)
        ? res.data
        : (res.data as { jobs: unknown[] }).jobs;
      for (const row of rawRows) {
        if (addedForFeed >= maxPerFeed) break;
        if (!row || typeof row !== "object" || Array.isArray(row)) continue;
        const r = row as Record<string, unknown>;
        const title = sanitizeString(r.position || r.title || r.name, 140);
        const sourceUrl = sanitizeString(r.url || r.apply_url || r.link, 1024);
        if (!title || !sourceUrl) continue;
        const desc = stripHtmlTags(sanitizeString(r.description || r.summary || "", 1500));
        const locationHint = sanitizeString(r.location || r.region || "", 100);
        const combined = `${title} ${desc} ${locationHint}`.toLowerCase();
        if (queryTerms.length > 0 && !queryTerms.some((term) => combined.includes(term))) {
          continue;
        }
        const rawCost = Number(r.upfront_cost ?? r.estimatedCost ?? 0);
        const explicitSalary = Number(r.salary_min);
        const rowCurrency = normalizeFeedCurrency(r.salary_currency ?? r.currency);
        const feedCurrency = normalizeFeedCurrency(feed.defaultCurrency);
        const revGuess =
          Number.isFinite(explicitSalary) && explicitSalary > 0
            ? {
                amount: explicitSalary,
                currency: rowCurrency || inferEstimatedRevenue(`${title} ${desc}`).currency || feedCurrency || "USD",
                known: true,
              }
            : inferEstimatedRevenue(`${title} ${desc}`);
        // Preserve explicitly parsed currency (e.g. RM) instead of letting feed.defaultCurrency overwrite it.
        const resolvedCurrency = revGuess.currency || rowCurrency || feedCurrency || "RM";
        const hoursParsed = parseExplicitHours(r.estimated_hours ?? r.estimatedHours);

        candidates.push({
          candidateId: `cand_${crypto.createHash("sha256").update(`${feed.id}|${sourceUrl}|${title}`).digest("hex").slice(0, 12)}`,
          feedId: feed.id,
          feedName: feed.name,
          fetchedAt,
          locationHint: locationHint || undefined,
          publishedAt: typeof r.date === "string" ? r.date : undefined,
          revenueKnown: revGuess.known,
          estimatedHoursKnown: hoursParsed.known,
          rawInput: {
            title,
            description: desc || `${title}（来源：${feed.name}）`,
            category: feed.defaultCategory,
            sourceName: feed.name,
            sourceUrl,
            currency: resolvedCurrency,
            estimatedRevenue: revGuess.amount,
            estimatedCost: Number.isFinite(rawCost) && rawCost >= 0 ? rawCost : 0,
            estimatedHours: hoursParsed.hours,
            evidence: [
              {
                summary: `发现于公开数据源 ${feed.name}（抓取时间 ${fetchedAt}）${revGuess.known ? "" : "；未披露薪资"}`,
                sourceUrl,
              },
            ],
          },
        });
        addedForFeed += 1;
      }
    } else {
      const xmlText = typeof res.data === "string" ? res.data : "";
      if (!xmlText || !/<(rss|feed|item|entry)\b/i.test(xmlText)) {
        feedReports.push({
          feedId: feed.id,
          feedName: feed.name,
          url: feed.url,
          status: "blocked_or_failed",
          candidateCount: 0,
          error: "INVALID_RSS_FEED: 数据源返回内容不是有效的 RSS/Atom XML 文档。",
        });
        continue;
      }
      const parsed = parseRssOrAtomItems(xmlText);
      const feedCurrency = normalizeFeedCurrency(feed.defaultCurrency);
      for (const item of parsed) {
        if (addedForFeed >= maxPerFeed) break;
        const combined = `${item.title} ${item.description}`.toLowerCase();
        if (queryTerms.length > 0 && !queryTerms.some((term) => combined.includes(term))) {
          continue;
        }
        const revGuess = inferEstimatedRevenue(`${item.title} ${item.description}`);
        const resolvedCurrency = revGuess.currency || feedCurrency || "RM";
        candidates.push({
          candidateId: `cand_${crypto.createHash("sha256").update(`${feed.id}|${item.link}|${item.title}`).digest("hex").slice(0, 12)}`,
          feedId: feed.id,
          feedName: feed.name,
          fetchedAt,
          publishedAt: item.pubDate || undefined,
          revenueKnown: revGuess.known,
          estimatedHoursKnown: false,
          rawInput: {
            title: item.title,
            description: item.description || `${item.title}（来源：${feed.name}）`,
            category: feed.defaultCategory,
            sourceName: feed.name,
            sourceUrl: item.link,
            currency: resolvedCurrency,
            estimatedRevenue: revGuess.amount,
            estimatedCost: 0,
            estimatedHours: 0,
            evidence: [
              {
                summary: `发现于公开 RSS 源 ${feed.name}（抓取时间 ${fetchedAt}）${revGuess.known ? "" : "；未披露薪资"}`,
                sourceUrl: item.link,
              },
            ],
          },
        });
        addedForFeed += 1;
      }
    }

    feedReports.push({
      feedId: feed.id,
      feedName: feed.name,
      url: feed.url,
      status: "ok",
      candidateCount: addedForFeed,
    });
  }

  return { candidates, feedReports };
}

/**
 * Stage 2 (Credibility & Eligibility Verification Only):
 * Probes candidate `sourceUrl` via SSRF-safe HTTP GET to verify reachability, expiry, and Malaysia eligibility.
 */
export async function verifyOpportunitySource(params: {
  sourceUrl: string;
  title?: string;
  description?: string;
  locationHint?: string;
  signal?: AbortSignal;
  dispatcher?: Dispatcher;
}): Promise<OpportunityCredibilityReport> {
  const checkedAt = new Date().toISOString();
  const normalized = normalizeSourceUrl(params.sourceUrl);
  const contextText = `${params.title || ""} ${params.description || ""} ${params.locationHint || ""}`;

  if (!normalized.valid) {
    return {
      sourceUrl: String(params.sourceUrl || ""),
      sourceUrlValid: false,
      sourceReachable: false,
      httpStatus: 0,
      validityStatus: "unreachable",
      malaysiaEligibility: extractMalaysiaEligibility(contextText),
      checkedAt,
      evidenceSummary: normalized.reason || "来源 URL 格式或安全校验未通过。",
    };
  }

  const probe = await callExternalApi(
    {
      url: normalized.normalizedUrl,
      method: "GET",
      sideEffect: "read",
      allowAutoRetry: false,
      headers: {
        Accept: "text/html,application/json;q=0.9",
        "User-Agent": "UniversalAI-SourceVerifier/1.0",
      },
    },
    params.signal,
    optionsSafeDispatcher(params.dispatcher)
  );

  const pageText =
    typeof probe.data === "string"
      ? stripHtmlTags(probe.data).slice(0, 6000)
      : probe.data
        ? JSON.stringify(probe.data).slice(0, 4000)
        : "";
  const combinedText = `${contextText} ${pageText}`;

  const reachable = probe.ok && probe.status >= 200 && probe.status < 400;
  const expired = CLOSED_OR_EXPIRED_RE.test(combinedText);
  const isSoft404 = SOFT_404_RE.test(pageText);
  const isLoginOrChallenge = LOGIN_OR_CHALLENGE_RE.test(pageText);
  const validityStatus: OpportunityCredibilityReport["validityStatus"] = !reachable || isSoft404
    ? "unreachable"
    : expired
      ? "likely_expired"
      : isLoginOrChallenge
        ? "unverified"
        : pageText.trim().length === 0
          ? "unverified"
          : "active_listing";

  const effectiveReachable = reachable && !isSoft404;

  return {
    sourceUrl: normalized.normalizedUrl,
    sourceUrlValid: true,
    sourceReachable: effectiveReachable,
    httpStatus: probe.status,
    validityStatus,
    malaysiaEligibility: extractMalaysiaEligibility(combinedText),
    checkedAt,
    evidenceSummary: !effectiveReachable
      ? isSoft404
        ? `来源页面返回软 404 / 不存在提示（HTTP ${probe.status}）`
        : `来源链接实测不可达（${probe.error || `HTTP ${probe.status}`}）`
      : validityStatus === "likely_expired"
        ? `实测 HTTP ${probe.status}，检测到已过期/关闭提示`
        : validityStatus === "unverified"
          ? isLoginOrChallenge
            ? `实测 HTTP ${probe.status}，但检测到登录墙/反爬验证页，无法核实岗位真实内容（标记为 unverified）`
            : `实测 HTTP ${probe.status}，但响应正文为空，无法核实岗位真实内容（标记为 unverified）`
          : `实测 HTTP ${probe.status} 可访问（页面处于有效招募状态）`,
  };
}

function optionsSafeDispatcher(d?: Dispatcher): Dispatcher | undefined {
  return d;
}

/**
 * Full 4-stage separated scanning pipeline:
 *   1. Discover candidates from public feeds (or caller-supplied raw candidates tagged as unverified)
 *   2. Independently verify live source reachability, expiry & Malaysia eligibility
 *   3. Evaluate RM 0 capital + risk rules (`evaluateOpportunity`)
 *   4. Deduplicate & calculate net income / hourly ranking (`deduplicateOpportunities` + `rankOpportunities`)
 */
export async function scanAndEvaluateOpportunities(options?: {
  query?: string;
  feeds?: OpportunitySourceFeed[];
  candidates?: DiscoveredCandidate[];
  verifyLiveUrls?: boolean;
  evalConfig?: OpportunityEvaluationConfig;
  signal?: AbortSignal;
  dispatcher?: Dispatcher;
}): Promise<OpportunityScanReport> {
  const scannedAt = new Date().toISOString();
  let discovered: DiscoveredCandidate[] = [];
  let feedReports: DiscoveryFeedReport[] = [];

  if (Array.isArray(options?.candidates)) {
    discovered = options.candidates;
  } else {
    const discResult = await discoverOpportunityCandidates({
      query: options?.query,
      feeds: options?.feeds,
      signal: options?.signal,
      dispatcher: options?.dispatcher,
    });
    discovered = discResult.candidates;
    feedReports = discResult.feedReports;
  }

  const verifyLive = options?.verifyLiveUrls !== false;
  const credibilityByCandidate = new Map<string, OpportunityCredibilityReport>();
  const discoveryByFingerprint = new Map<string, DiscoveredCandidate>();
  const credibilityByFingerprint = new Map<string, OpportunityCredibilityReport>();
  const evaluatedRecords: OpportunityRecord[] = [];

  for (const cand of discovered) {
    if (options?.signal?.aborted) break;

    const credibility = verifyLive
      ? await verifyOpportunitySource({
          sourceUrl: cand.rawInput.sourceUrl || "",
          title: cand.rawInput.title,
          description: cand.rawInput.description,
          locationHint: cand.locationHint,
          signal: options?.signal,
          dispatcher: options?.dispatcher,
        })
      : {
          sourceUrl: String(cand.rawInput.sourceUrl || ""),
          sourceUrlValid: normalizeSourceUrl(cand.rawInput.sourceUrl || "").valid,
          sourceReachable: false,
          httpStatus: 0,
          validityStatus: "unverified" as const,
          malaysiaEligibility: extractMalaysiaEligibility(
            `${cand.rawInput.title || ""} ${cand.rawInput.description || ""} ${cand.locationHint || ""}`
          ),
          checkedAt: scannedAt,
          evidenceSummary: "尚未执行在线 URL 可达性验证。",
        };

    credibilityByCandidate.set(cand.candidateId, credibility);

    // Stage 3: Pure RM 0 & risk assessment (always enforces isVerified=false, canAutoExecute=false)
    const evaluated = evaluateOpportunity(
      {
        ...cand.rawInput,
        evidence: [
          ...(Array.isArray(cand.rawInput.evidence) ? cand.rawInput.evidence : []),
          {
            summary: credibility.evidenceSummary,
            sourceUrl: credibility.sourceUrlValid ? credibility.sourceUrl : undefined,
          },
        ],
      },
      options?.evalConfig
    );

    evaluatedRecords.push(evaluated);
    discoveryByFingerprint.set(evaluated.dedupeFingerprint, cand);
    const existingCred = credibilityByFingerprint.get(evaluated.dedupeFingerprint);
    if (
      !existingCred ||
      credibility.validityStatus === "likely_expired" ||
      credibility.malaysiaEligibility === "restricted_other_region" ||
      (verifyLive && !credibility.sourceReachable)
    ) {
      credibilityByFingerprint.set(evaluated.dedupeFingerprint, credibility);
    }
  }

  // Stage 4: Pure deduplication first, then enforce Stage 2 credibility rejections on deduped records
  const deduped = deduplicateOpportunities(evaluatedRecords);
  for (const rec of deduped) {
    const credibility = credibilityByFingerprint.get(rec.dedupeFingerprint);
    if (!credibility) continue;
    if (
      credibility.validityStatus === "likely_expired" ||
      (verifyLive && !credibility.sourceReachable) ||
      credibility.malaysiaEligibility === "restricted_other_region"
    ) {
      const extraFlag =
        credibility.validityStatus === "likely_expired"
          ? "OPPORTUNITY_EXPIRED_OR_CLOSED"
          : credibility.malaysiaEligibility === "restricted_other_region"
            ? "REGION_NOT_ELIGIBLE_FOR_MALAYSIA"
            : "SOURCE_UNREACHABLE";
      rec.status = "rejected";
      rec.requiresManualReview = true;
      rec.riskFlags = Array.from(new Set([...rec.riskFlags, extraFlag]));
      rec.reviewReasons = Array.from(
        new Set([...rec.reviewReasons, `阶段2验证拦截：${credibility.evidenceSummary}`])
      );
      rec.qualityScore = 0;
    }
  }

  const ranked = rankOpportunities(deduped);
  const rejected = deduped.filter((r) => r.status === "rejected");
  const ordered = [...ranked, ...rejected];

  const items: VerifiedOpportunityPipelineItem[] = ordered.map((record) => {
    // P0-2 fix: never fall back to discovered[0] when a fingerprint lookup misses.
    const matched = discoveryByFingerprint.get(record.dedupeFingerprint);
    const cred =
      credibilityByFingerprint.get(record.dedupeFingerprint) ??
      (matched && credibilityByCandidate.get(matched.candidateId)) ?? {
        sourceUrl: record.sourceUrl,
        sourceUrlValid: record.sourceUrlValid,
        sourceReachable: false,
        httpStatus: 0,
        validityStatus: "unverified" as const,
        malaysiaEligibility: "unknown" as const,
        checkedAt: scannedAt,
        evidenceSummary: matched ? "无抓取记录" : "未匹配到对应抓取记录（已禁止回退到其他候选来源）。",
      };
    return {
      opportunity: record,
      discovery: {
        feedId: matched?.feedId || "unmatched",
        feedName: matched?.feedName || record.sourceName,
        fetchedAt: matched?.fetchedAt || scannedAt,
        locationHint: matched?.locationHint,
        publishedAt: matched?.publishedAt,
      },
      credibility: cred,
    };
  });

  return {
    scannedAt,
    query: sanitizeString(options?.query || "", 120),
    feedsChecked: feedReports,
    totalDiscovered: discovered.length,
    verifiedReachableCount: Array.from(credibilityByCandidate.values()).filter((c) => c.sourceReachable).length,
    acceptedForReviewCount: ranked.length,
    rejectedCount: rejected.length,
    items,
    summary: getOpportunitySummary(deduped),
  };
}

/**
 * Stage 5 (Authorization Gate):
 * Any action involving spending money, account registration, or legal commitment MUST pass explicit user authorization.
 */
export function requestOpportunityActionAuthorization(params: {
  sessionId: string;
  opportunityId: string;
  opportunityTitle: string;
  sourceUrl: string;
  actionKind: "signup" | "apply" | "payment" | "contract";
  estimatedCost?: number;
}): {
  requiresAuthorization: true;
  blockedReason: string;
  confirmation: PendingConfirmation;
} {
  const highRiskReason =
    detectHighRiskCommitment({
      url: params.sourceUrl,
      toolName: `opportunity_${params.actionKind}`,
      description: `${params.actionKind}: ${params.opportunityTitle}`,
      body: { estimatedCost: params.estimatedCost ?? 0, actionKind: params.actionKind },
    }) ||
    (params.actionKind === "signup"
      ? "外部平台账户注册与条款同意操作"
      : params.actionKind === "contract"
        ? "协议签署与法律承诺操作"
        : params.actionKind === "payment" || (params.estimatedCost ?? 0) > 0
          ? "资金支出或付款操作"
          : "外部平台投递与授权操作");

  const confirmation = enqueuePendingConfirmation({
    sessionId: params.sessionId,
    actionType: "external_api_write",
    summary: `【赚钱机会人工授权门禁：${highRiskReason}】目标「${params.opportunityTitle}」(${params.sourceUrl})`,
    payload: {
      opportunityId: params.opportunityId,
      actionKind: params.actionKind,
      sourceUrl: params.sourceUrl,
      estimatedCost: params.estimatedCost ?? 0,
    },
  });

  return {
    requiresAuthorization: true,
    blockedReason: `${highRiskReason}已强制拦截自动执行，必须由用户明确授权确认。`,
    confirmation,
  };
}
