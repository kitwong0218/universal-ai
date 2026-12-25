import dns from "node:dns";
import { Agent, type Dispatcher, fetch as undiciFetch } from "undici";
import { assertSafeExternalUrl, isBlockedIpAddress } from "../security.ts";
import { resolveExternalToolPolicy, type ExternalToolMethod, type ToolSideEffect } from "./definitions.ts";
import {
  ExecutionLedger,
  assertValidIdempotencyScope,
  executionLedger,
  type LedgerStatus,
} from "./executionLedger.ts";

export interface ExternalApiIdempotencyContext {
  sessionId: string;
  workflowId: string;
  taskId: string;
  toolName: string;
  args?: unknown;
  userConfirmedUncertainRetry?: boolean;
  ledger?: ExecutionLedger;
}

export interface ExternalApiRequest {
  url: string;
  method?: ExternalToolMethod;
  headers?: Record<string, string>;
  body?: unknown;
  sideEffect?: ToolSideEffect;
  allowAutoRetry?: boolean;
  idempotencyContext?: ExternalApiIdempotencyContext;
}

export interface ExternalApiResult {
  ok: boolean;
  status: number;
  statusText: string;
  url: string;
  contentType: string;
  data: unknown;
  truncated: boolean;
  durationMs: number;
  error?: string;
  sideEffect?: ToolSideEffect;
  idempotencyKey?: string;
  ledgerStatus?: LedgerStatus;
  replayedFromCache?: boolean;
  requiresUserConfirmation?: boolean;
}

const REQUEST_TIMEOUT_MS = 8000;
const MAX_RESPONSE_BYTES = 128 * 1024;
const MAX_REDIRECTS = 2;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const WRITE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
const CROSS_ORIGIN_SENSITIVE_HEADERS = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "x-api-key",
]);
const FORBIDDEN_HEADER_NAMES = new Set([
  "host",
  "cookie",
  "set-cookie",
  "connection",
  "content-length",
  "transfer-encoding",
  "origin",
  "referer",
]);

export type DnsLookupAllFn = (
  hostname: string,
  options: { all: true },
  callback: (err: NodeJS.ErrnoException | null, addresses: dns.LookupAddress[]) => void
) => void;

/**
 * Validated Undici Agent with connect-time DNS validation.
 * Connects directly to the verified safe IP while preserving TLS SNI and certificate validation.
 * Eliminates TOCTOU DNS Rebinding attacks completely.
 */
export function createSafeUndiciAgent(lookupImpl: DnsLookupAllFn = dns.lookup as DnsLookupAllFn): Agent {
  return new Agent({
    connect: {
      lookup: (hostname, options: { all?: boolean } | undefined, callback: any) => {
        const wantAll = Boolean(options?.all);
        lookupImpl(hostname, { all: true }, (err, addresses) => {
          if (err) {
            if (wantAll) {
              callback(err, []);
            } else {
              callback(err, "", 4);
            }
            return;
          }
          if (!addresses || addresses.length === 0) {
            const noAddrErr = new Error(`DNS resolution returned no valid addresses for [${hostname}]`);
            if (wantAll) {
              callback(noAddrErr, []);
            } else {
              callback(noAddrErr, "", 4);
            }
            return;
          }

          // Validate ALL resolved IPv4 and IPv6 addresses
          for (const item of addresses) {
            if (isBlockedIpAddress(item.address)) {
              const ssrfErr = new Error(
                `SSRF_BLOCKED: Hostname [${hostname}] resolved to protected IP (${item.address}). Socket connection aborted before connection.`
              );
              if (wantAll) {
                callback(ssrfErr, []);
              } else {
                callback(ssrfErr, "", item.family === 6 ? 6 : 4);
              }
              return;
            }
          }

          // Pass safe validated addresses to establish the underlying TCP socket
          if (wantAll) {
            callback(null, addresses);
          } else {
            callback(null, addresses[0].address, addresses[0].family);
          }
        });
      },
    },
  });
}

export const safeUndiciAgent = createSafeUndiciAgent();

function sanitizeHeaders(input?: Record<string, string>): Record<string, string> {
  const result: Record<string, string> = {
    Accept: "application/json, text/plain;q=0.9, */*;q=0.5",
    "User-Agent": "UniversalAI-MVP/1.0",
  };
  if (!input || typeof input !== "object") return result;

  for (const [rawKey, rawVal] of Object.entries(input)) {
    const key = rawKey.trim().toLowerCase();
    if (!key || FORBIDDEN_HEADER_NAMES.has(key) || typeof rawVal !== "string") continue;
    if (key.length > 64 || rawVal.length > 512) continue;
    if (/[\r\n]/.test(rawKey) || /[\r\n]/.test(rawVal)) continue;
    result[rawKey.trim()] = rawVal.trim();
  }
  return result;
}

function stripCrossOriginSensitiveHeaders(headers: Record<string, string>): Record<string, string> {
  const next: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    if (!CROSS_ORIGIN_SENSITIVE_HEADERS.has(k.trim().toLowerCase())) {
      next[k] = v;
    }
  }
  return next;
}

async function readLimitedText(response: { body: ReadableStream<Uint8Array> | null; text: () => Promise<string> }): Promise<{ text: string; truncated: boolean }> {
  const reader = response.body?.getReader();
  if (!reader) {
    const text = await response.text();
    if (text.length > MAX_RESPONSE_BYTES) {
      return { text: text.slice(0, MAX_RESPONSE_BYTES), truncated: true };
    }
    return { text, truncated: false };
  }

  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;

  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    if (value) {
      const remaining = MAX_RESPONSE_BYTES - total;
      if (value.byteLength > remaining) {
        chunks.push(value.subarray(0, remaining));
        total += remaining;
        truncated = true;
        await reader.cancel().catch(() => undefined);
        break;
      }
      chunks.push(value);
      total += value.byteLength;
    }
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { text: new TextDecoder("utf-8", { fatal: false }).decode(merged), truncated };
}

function isConfirmedPreSendFailure(err: unknown): boolean {
  const msg =
    err instanceof Error
      ? `${err.message} ${(err.cause as Error | undefined)?.message ?? ""}`
      : String(err ?? "");
  const code =
    typeof err === "object" && err !== null
      ? String((err as { code?: unknown; cause?: { code?: unknown } }).code ?? (err as { cause?: { code?: unknown } }).cause?.code ?? "")
      : "";

  if (
    msg.includes("SSRF_BLOCKED") ||
    msg.includes("安全拦截") ||
    msg.includes("非法目标协议") ||
    msg.includes("无权") ||
    msg.includes("请求体过大") ||
    msg.includes("无效的目标 URL") ||
    msg.includes("必须以 http")
  ) {
    return true;
  }

  const preConnectCodes = new Set([
    "ENOTFOUND",
    "EAI_AGAIN",
    "ECONNREFUSED",
    "ERR_TLS_CERT_ALTNAME_INVALID",
    "DEPTH_ZERO_SELF_SIGNED_CERT",
    "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
    "CERT_HAS_EXPIRED",
    "ERR_TLS_HANDSHAKE_TIMEOUT",
  ]);
  return preConnectCodes.has(code);
}

export async function callExternalApi(
  req: ExternalApiRequest,
  signal?: AbortSignal,
  dispatcher: Dispatcher = safeUndiciAgent
): Promise<ExternalApiResult> {
  const start = Date.now();
  const policy = resolveExternalToolPolicy({
    method: req.method,
    sideEffect: req.sideEffect,
    allowAutoRetry: req.allowAutoRetry,
  });
  const method = policy.method;
  let headers = sanitizeHeaders(req.headers);

  const ledger = req.idempotencyContext?.ledger ?? executionLedger;
  let activeIdempotencyKey: string | undefined;

  if (policy.sideEffect === "write") {
    if (!req.idempotencyContext) {
      return {
        ok: false,
        status: 400,
        statusText: "IDEMPOTENCY_CONTEXT_REQUIRED",
        url: req.url,
        contentType: "",
        data: null,
        truncated: false,
        durationMs: Date.now() - start,
        error: "外部写操作必须提供 idempotencyContext（强制经由 Execution Ledger），已拒绝并确保 0 请求外发。",
        sideEffect: "write",
        requiresUserConfirmation: true,
      };
    }

    let validatedScope: { sessionId: string; workflowId: string; taskId: string; toolName: string };
    try {
      validatedScope = assertValidIdempotencyScope({
        sessionId: req.idempotencyContext.sessionId,
        workflowId: req.idempotencyContext.workflowId,
        taskId: req.idempotencyContext.taskId,
        toolName: req.idempotencyContext.toolName,
      });
    } catch (scopeErr) {
      return {
        ok: false,
        status: 400,
        statusText: "IDEMPOTENCY_CONTEXT_INVALID",
        url: req.url,
        contentType: "",
        data: null,
        truncated: false,
        durationMs: Date.now() - start,
        error: scopeErr instanceof Error ? scopeErr.message : "幂等上下文参数无效，已拒绝并确保 0 请求外发。",
        sideEffect: "write",
        requiresUserConfirmation: true,
      };
    }

    const slot = ledger.acquireWriteSlot({
      sessionId: validatedScope.sessionId,
      workflowId: validatedScope.workflowId,
      taskId: validatedScope.taskId,
      toolName: validatedScope.toolName,
      method,
      url: req.url,
      args: req.idempotencyContext.args ?? req.body ?? null,
      userConfirmedUncertainRetry: req.idempotencyContext.userConfirmedUncertainRetry,
    });

    if (slot.action === "blocked_ledger_unavailable") {
      return {
        ok: false,
        status: 503,
        statusText: "LEDGER_UNAVAILABLE",
        url: req.url,
        contentType: "",
        data: null,
        truncated: false,
        durationMs: Date.now() - start,
        error: slot.error || "幂等账本不可用，已按 fail-closed 拦截外部写操作。",
        sideEffect: "write",
        ...(slot.idempotencyKey ? { idempotencyKey: slot.idempotencyKey } : {}),
        requiresUserConfirmation: true,
      };
    }

    activeIdempotencyKey = slot.idempotencyKey;

    if (slot.action === "return_cached") {
      if (!slot.record?.cachedResult) {
        return {
          ok: false,
          status: 409,
          statusText: "LEDGER_CACHE_MISSING",
          url: req.url,
          contentType: "",
          data: null,
          truncated: false,
          durationMs: Date.now() - start,
          error: "该幂等键已记录为 succeeded 但缓存结果缺失，已按 fail-closed 阻止重复执行。",
          sideEffect: "write",
          idempotencyKey: slot.idempotencyKey,
          ledgerStatus: "uncertain_side_effect",
          requiresUserConfirmation: true,
        };
      }
      return {
        ...slot.record.cachedResult,
        sideEffect: "write",
        idempotencyKey: slot.idempotencyKey,
        ledgerStatus: "succeeded",
        replayedFromCache: true,
      };
    }

    if (slot.action === "conflict_pending") {
      return {
        ok: false,
        status: 409,
        statusText: "CONFLICT_PENDING",
        url: req.url,
        contentType: "",
        data: null,
        truncated: false,
        durationMs: Date.now() - start,
        error: "相同幂等键的写操作正在执行中（pending），已拦截并发重复调用。",
        sideEffect: "write",
        idempotencyKey: slot.idempotencyKey,
        ledgerStatus: "pending",
      };
    }

    if (slot.action === "blocked_uncertain") {
      return {
        ok: false,
        status: 409,
        statusText: "UNCERTAIN_SIDE_EFFECT",
        url: req.url,
        contentType: "",
        data: null,
        truncated: false,
        durationMs: Date.now() - start,
        error:
          "该写操作此前已发出但结果未确认（uncertain_side_effect），系统禁止自动重试以防重复副作用，需用户明确确认后方可重试。",
        sideEffect: "write",
        idempotencyKey: slot.idempotencyKey,
        ledgerStatus: "uncertain_side_effect",
        requiresUserConfirmation: true,
      };
    }

    // Best-effort standard Idempotency-Key header for external endpoints that support it
    headers["Idempotency-Key"] = activeIdempotencyKey;
  }

  let currentUrl = req.url;
  let response: any = null;
  let finalUrl = currentUrl;
  let attemptSentToNetwork = false;

  try {
    for (let hops = 0; hops <= MAX_REDIRECTS; hops += 1) {
      if (signal?.aborted) {
        const abortErr = new Error("外部请求已被用户取消。");
        abortErr.name = "AbortError";
        throw abortErr;
      }

      // Step 1: Pre-validation of URL structure, IPv4/IPv6 semantics, and DNS resolution
      const safeUrl = await assertSafeExternalUrl(currentUrl);
      finalUrl = safeUrl.toString();

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
      const onAbort = () => controller.abort();
      signal?.addEventListener("abort", onAbort, { once: true });

      try {
        const init: any = {
          method,
          headers,
          redirect: "manual",
          signal: controller.signal,
          dispatcher, // Connect-time DNS validation with SNI intact
        };

        if ((WRITE_METHODS.has(method) || policy.sideEffect === "write") && req.body !== undefined) {
          headers["Content-Type"] = headers["Content-Type"] || "application/json";
          const serialized = typeof req.body === "string" ? req.body : JSON.stringify(req.body);
          if (serialized.length > 32 * 1024) {
            throw new Error("请求体过大（最多 32KB）。");
          }
          init.body = serialized;
        }

        attemptSentToNetwork = true;
        response = await undiciFetch(finalUrl, init);
      } finally {
        clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
      }

      if (REDIRECT_STATUSES.has(response.status)) {
        const location = response.headers.get("location");
        await response.body?.cancel?.().catch(() => undefined);

        // Security: Never follow redirects on write methods (301/302/303/307/308)
        if (WRITE_METHODS.has(method)) {
          throw new Error(
            `出于安全策略，写操作 (${method}) 禁止跟随 HTTP ${response.status} 重定向。`
          );
        }

        if (!location || hops === MAX_REDIRECTS) {
          throw new Error("重定向次数过多或缺少重定向地址。");
        }

        const nextUrlObj = new URL(location, finalUrl);
        if (nextUrlObj.origin !== safeUrl.origin) {
          headers = stripCrossOriginSensitiveHeaders(headers);
        }
        currentUrl = nextUrlObj.toString();
        continue;
      }

      if (response.status >= 300 && response.status < 400) {
        await response.body?.cancel?.().catch(() => undefined);
        throw new Error(`不支持的 HTTP 重定向状态码：${response.status}。`);
      }

      break;
    }

    if (!response) {
      throw new Error("未收到外部 API 响应。");
    }

    const contentType = response.headers.get("content-type") ?? "text/plain";
    const { text, truncated } = await readLimitedText(response);

    let data: unknown = text;
    if (contentType.includes("application/json") && !truncated) {
      try {
        data = JSON.parse(text);
      } catch {
        data = text;
      }
    }

    let ledgerStatus: LedgerStatus | undefined;
    let requiresUserConfirmation = false;

    if (activeIdempotencyKey) {
      if (response.ok) {
        ledgerStatus = "succeeded";
      } else if (response.status >= 500 || response.status === 408 || response.status === 429) {
        // Remote server returned 5xx/timeout/429 after receiving write payload -> uncertain outcome
        ledgerStatus = "uncertain_side_effect";
        requiresUserConfirmation = true;
      } else {
        // Deterministic 4xx client rejection (400/401/403/404/422) -> confirmed failed
        ledgerStatus = "failed";
      }
    }

    const result: ExternalApiResult = {
      ok: response.ok,
      status: response.status,
      statusText: response.statusText,
      url: finalUrl,
      contentType,
      data,
      truncated,
      durationMs: Date.now() - start,
      sideEffect: policy.sideEffect,
      ...(activeIdempotencyKey ? { idempotencyKey: activeIdempotencyKey, ledgerStatus } : {}),
      ...(requiresUserConfirmation ? { requiresUserConfirmation: true } : {}),
    };

    if (activeIdempotencyKey) {
      try {
        if (ledgerStatus === "succeeded") {
          ledger.markSucceeded(activeIdempotencyKey, result);
        } else if (ledgerStatus === "uncertain_side_effect") {
          ledger.markUncertain(
            activeIdempotencyKey,
            `远端返回 HTTP ${response.status}，无法确认写操作是否已落地，已标记为 uncertain_side_effect。`
          );
        } else {
          ledger.markFailed(activeIdempotencyKey, `远端拒绝写请求（HTTP ${response.status}）。`);
        }
      } catch (persistErr: any) {
        return {
          ...result,
          ok: false,
          ledgerStatus: "uncertain_side_effect",
          requiresUserConfirmation: true,
          error: `远端已响应 HTTP ${response.status}，但幂等账本落盘失败（${persistErr?.message || String(persistErr)}），已标记 uncertain_side_effect 防止自动重试。`,
        };
      }
    }

    return result;
  } catch (err: any) {
    const isAbort =
      (err instanceof Error && err.name === "AbortError") ||
      (err?.cause instanceof Error && err.cause.name === "AbortError") ||
      Boolean(signal?.aborted);

    const errMsg =
      err?.cause instanceof Error && err.cause.message.includes("SSRF_BLOCKED")
        ? err.cause.message
        : err instanceof Error
          ? err.message
          : String(err);

    let ledgerStatus: LedgerStatus | undefined;
    let requiresUserConfirmation = false;

    if (activeIdempotencyKey) {
      const preSendConfirmedFailure = !attemptSentToNetwork || isConfirmedPreSendFailure(err);
      if (preSendConfirmedFailure) {
        ledgerStatus = "failed";
        try {
          ledger.markFailed(activeIdempotencyKey, errMsg);
        } catch {
          ledgerStatus = "uncertain_side_effect";
          requiresUserConfirmation = true;
        }
      } else {
        ledgerStatus = "uncertain_side_effect";
        requiresUserConfirmation = true;
        try {
          ledger.markUncertain(
            activeIdempotencyKey,
            isAbort
              ? "写请求在发送阶段被中断或超时，远端可能已收到该操作（uncertain_side_effect）。"
              : `写请求遇到传输异常 (${errMsg})，无法确认远端是否已执行。`
          );
        } catch {
          // Already marked uncertain_side_effect with requiresUserConfirmation=true
        }
      }
    }

    return {
      ok: false,
      status: 0,
      statusText: isAbort ? "ABORTED" : "ERROR",
      url: finalUrl,
      contentType: "",
      data: null,
      truncated: false,
      durationMs: Date.now() - start,
      error: isAbort ? "外部 API 请求已被取消或超时。" : errMsg,
      sideEffect: policy.sideEffect,
      ...(activeIdempotencyKey ? { idempotencyKey: activeIdempotencyKey, ledgerStatus } : {}),
      ...(requiresUserConfirmation ? { requiresUserConfirmation: true } : {}),
    };
  }
}
