import {
  DEFAULT_MODEL,
  FREE_MODELS,
  abortableSleep,
  createAbortError,
  getGeminiClient,
  isAbortLikeError,
  isGeminiConfigured,
  type FreeModelId,
} from "./gemini.ts";
import { sanitizeString } from "./security.ts";
import { getDeterministicMockGeminiClient, isGeminiTestMockEnabled } from "./testGeminiMock.ts";
import { recordModelUsage } from "./tools/usageQuota.ts";

export type ModelProviderId = "gemini" | "ollama" | "openai_compat";
export type FallbackProviderKey = "gemini-3.5-flash-lite" | "openai_compat" | "ollama";

export interface FallbackConfig {
  enabled: boolean;
  order: FallbackProviderKey[];
}

export const DEFAULT_FALLBACK_ORDER: FallbackProviderKey[] = [
  "gemini-3.5-flash-lite",
  "openai_compat",
  "ollama",
];

const VALID_FALLBACK_KEYS = new Set<FallbackProviderKey>(DEFAULT_FALLBACK_ORDER);
const SAFE_MODEL_TAG_RE = /^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,63}$/;
const DEFAULT_OLLAMA_BASE_URL = "http://127.0.0.1:11434";
const DEFAULT_OLLAMA_MODEL = "llama3.2";
const DEFAULT_OPENAI_COMPAT_MODEL = "gpt-4o-mini";

export interface ParsedModelRef {
  id: string;
  provider: ModelProviderId;
  modelName: string;
}

export interface FallbackAttemptRecord {
  model: string;
  provider: ModelProviderId;
  error?: string;
  statusCode?: number;
}

export interface UnifiedGenerationResult {
  /** Interaction-shaped object compatible with orchestrator/planner/collaborative callers */
  interaction: {
    output_text?: string;
    steps?: Array<Record<string, unknown>>;
  };
  usedModel: string;
  usedProvider: ModelProviderId;
  requestedModel: string;
  fallbackUsed: boolean;
  fallbackReason?: string;
  attempts: FallbackAttemptRecord[];
}

export interface GeminiClientLike {
  interactions: {
    create: (payload: any, opts?: any) => Promise<any>;
  };
}

export interface OpenAiCompatConfig {
  configured: boolean;
  baseUrl: string;
  apiKey: string;
  defaultModel: string;
}

export interface OllamaConfig {
  baseUrl: string;
  defaultModel: string;
  enabled: boolean;
}

export interface ModelCatalogInfo {
  defaultModel: string;
  gemini: {
    configured: boolean;
    models: Array<{ id: FreeModelId; label: string; description: string }>;
  };
  ollama: {
    configured: boolean;
    reachable: boolean;
    endpointLabel: string;
    defaultModel: string;
    models: string[];
  };
  openaiCompat: {
    configured: boolean;
    endpointLabel: string;
    defaultModel: string;
  };
  defaultFallbackConfig: FallbackConfig;
}

/**
 * Strictly validates an env-provided HTTP/HTTPS base URL without allowing
 * credentials, query strings, or fragments. Never accepts client-supplied URLs.
 */
function parseTrustedEnvBaseUrl(rawUrl: string | undefined, fallback?: string): string {
  const candidate = (rawUrl ?? "").trim() || fallback || "";
  if (!candidate) return "";
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return "";
    if (parsed.username || parsed.password) return "";
    const pathname = parsed.pathname.replace(/\/+$/, "");
    return `${parsed.origin}${pathname}`;
  } catch {
    return "";
  }
}

function getSafeEndpointLabel(baseUrl: string): string {
  if (!baseUrl) return "未配置";
  try {
    return new URL(baseUrl).origin;
  } catch {
    return "无效端点";
  }
}

/**
 * Reads Ollama config strictly from trusted server environment variables.
 * Never exposed to externalApi.ts SSRF rules — isolated exclusively to this LLM gateway.
 */
export function getOllamaEnvConfig(): OllamaConfig {
  const explicitDisabled =
    process.env.OLLAMA_DISABLED === "1" || process.env.OLLAMA_DISABLED === "true";
  const baseUrl = parseTrustedEnvBaseUrl(process.env.OLLAMA_BASE_URL, DEFAULT_OLLAMA_BASE_URL);
  const rawModel = (process.env.OLLAMA_DEFAULT_MODEL ?? "").trim();
  const defaultModel = SAFE_MODEL_TAG_RE.test(rawModel) ? rawModel : DEFAULT_OLLAMA_MODEL;
  return {
    baseUrl,
    defaultModel,
    enabled: Boolean(baseUrl) && !explicitDisabled,
  };
}

/**
 * Reads OpenAI-compatible config strictly from trusted server environment variables.
 * API key stays strictly server-side and is never serialized to clients.
 */
export function getOpenAiCompatEnvConfig(): OpenAiCompatConfig {
  const baseUrl = parseTrustedEnvBaseUrl(process.env.OPENAI_COMPAT_BASE_URL);
  const apiKey = (process.env.OPENAI_COMPAT_API_KEY ?? "").trim();
  const rawModel = (process.env.OPENAI_COMPAT_MODEL ?? "").trim();
  const defaultModel = SAFE_MODEL_TAG_RE.test(rawModel) ? rawModel : DEFAULT_OPENAI_COMPAT_MODEL;
  return {
    configured: Boolean(baseUrl && apiKey),
    baseUrl,
    apiKey,
    defaultModel,
  };
}

export function sanitizeModelTag(raw: string, fallback: string): string {
  const trimmed = raw.trim();
  if (!trimmed || !SAFE_MODEL_TAG_RE.test(trimmed)) return fallback;
  if (trimmed.includes("..") || trimmed.includes("\\")) return fallback;
  return trimmed;
}

/**
 * Resolves a requested model ID into a safe provider + model name pair.
 * Only allows whitelisted Gemini free models or validated `ollama:<tag>` / `openai:<tag>`.
 */
export function parseModelRef(requested?: unknown): ParsedModelRef {
  if (typeof requested === "string") {
    const trimmed = requested.trim();
    if ((FREE_MODELS as readonly string[]).includes(trimmed)) {
      return { id: trimmed, provider: "gemini", modelName: trimmed };
    }
    if (trimmed.startsWith("ollama:")) {
      const ollamaCfg = getOllamaEnvConfig();
      const tag = sanitizeModelTag(trimmed.slice("ollama:".length), ollamaCfg.defaultModel);
      return { id: `ollama:${tag}`, provider: "ollama", modelName: tag };
    }
    if (trimmed.startsWith("openai:")) {
      const oaCfg = getOpenAiCompatEnvConfig();
      const tag = sanitizeModelTag(trimmed.slice("openai:".length), oaCfg.defaultModel);
      return { id: `openai:${tag}`, provider: "openai_compat", modelName: tag };
    }
  }
  return { id: DEFAULT_MODEL, provider: "gemini", modelName: DEFAULT_MODEL };
}

export function normalizeFallbackConfig(raw?: unknown): FallbackConfig {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return { enabled: true, order: [...DEFAULT_FALLBACK_ORDER] };
  }
  const obj = raw as Record<string, unknown>;
  const enabled = typeof obj.enabled === "boolean" ? obj.enabled : true;

  const order: FallbackProviderKey[] = [];
  if (Array.isArray(obj.order)) {
    for (const item of obj.order) {
      if (
        typeof item === "string" &&
        VALID_FALLBACK_KEYS.has(item as FallbackProviderKey) &&
        !order.includes(item as FallbackProviderKey)
      ) {
        order.push(item as FallbackProviderKey);
      }
    }
  }
  // Ensure callers passing a partial list still get remaining default fallbacks omitted?
  // Respect explicit order if non-empty; otherwise revert to default order.
  return {
    enabled,
    order: order.length > 0 ? order : [...DEFAULT_FALLBACK_ORDER],
  };
}

/**
 * Builds the deduplicated candidate execution chain:
 * Primary model -> (if fallback enabled) configured fallback order.
 */
export function buildFallbackChain(
  primaryRequested?: unknown,
  fallbackConfigRaw?: unknown
): { primary: ParsedModelRef; chain: ParsedModelRef[]; fallbackConfig: FallbackConfig } {
  const primary = parseModelRef(primaryRequested);
  const fallbackConfig = normalizeFallbackConfig(fallbackConfigRaw);
  const chain: ParsedModelRef[] = [primary];
  const seen = new Set<string>([primary.id]);

  if (!fallbackConfig.enabled) {
    return { primary, chain, fallbackConfig };
  }

  const oaCfg = getOpenAiCompatEnvConfig();
  const ollamaCfg = getOllamaEnvConfig();

  for (const key of fallbackConfig.order) {
    let candidate: ParsedModelRef | null = null;
    if (key === "gemini-3.5-flash-lite") {
      candidate = {
        id: "gemini-3.5-flash-lite",
        provider: "gemini",
        modelName: "gemini-3.5-flash-lite",
      };
    } else if (key === "openai_compat") {
      if (oaCfg.configured) {
        candidate = {
          id: `openai:${oaCfg.defaultModel}`,
          provider: "openai_compat",
          modelName: oaCfg.defaultModel,
        };
      }
    } else if (key === "ollama") {
      if (ollamaCfg.enabled) {
        candidate = {
          id: `ollama:${ollamaCfg.defaultModel}`,
          provider: "ollama",
          modelName: ollamaCfg.defaultModel,
        };
      }
    }

    if (candidate && !seen.has(candidate.id)) {
      seen.add(candidate.id);
      chain.push(candidate);
    }
  }

  return { primary, chain, fallbackConfig };
}

export function extractErrorStatusCode(error: unknown): number {
  if (typeof error !== "object" || error === null) return 0;
  const e = error as { statusCode?: unknown; status?: unknown; response?: { status?: unknown } };
  const candidate = Number(e.statusCode ?? e.status ?? e.response?.status ?? 0);
  if (Number.isFinite(candidate) && candidate > 0) return candidate;
  const msg = error instanceof Error ? error.message : String(error);
  const match = msg.match(/\b(429|500|502|503|504)\b/);
  return match ? Number(match[1]) : 0;
}

/**
 * Determines if an upstream failure justifies switching to the next fallback model.
 * NEVER triggers on user AbortError or 400/401/403 client/auth errors.
 */
export function isFallbackEligibleError(error: unknown, signal?: AbortSignal): boolean {
  if (isAbortLikeError(error, signal)) return false;

  const status = extractErrorStatusCode(error);
  if (status === 429 || status === 502 || status === 503 || status === 504) {
    return true;
  }
  if (status === 400 || status === 401 || status === 403 || status === 404) {
    return false;
  }

  const msg = (error instanceof Error ? error.message : String(error ?? "")).toLowerCase();
  return (
    msg.includes("resource_exhausted") ||
    msg.includes("rate limit") ||
    msg.includes("quota") ||
    msg.includes("too many requests") ||
    msg.includes("unavailable") ||
    msg.includes("overloaded") ||
    msg.includes("econnrefused") ||
    msg.includes("econnreset") ||
    msg.includes("etimedout") ||
    msg.includes("fetch failed") ||
    msg.includes("gemini_api_key")
  );
}

function summarizeSwitchReason(primaryId: string, error: unknown, targetId: string): string {
  const status = extractErrorStatusCode(error);
  const msg = error instanceof Error ? error.message : String(error ?? "");
  if (status === 429 || /resource_exhausted|quota|rate limit/i.test(msg)) {
    return `主模型 ${primaryId} 触发额度/频率限制（429），已自动切换至 ${targetId}`;
  }
  if (status === 503 || /unavailable|overloaded/i.test(msg)) {
    return `主模型 ${primaryId} 暂不可用（${status || 503}），已自动切换至 ${targetId}`;
  }
  if (/econnrefused|fetch failed|etimedout/i.test(msg)) {
    return `主模型 ${primaryId} 连接失败，已自动切换至 ${targetId}`;
  }
  if (msg.includes("GEMINI_API_KEY")) {
    return `主模型 ${primaryId} 未配置密钥，已自动切换至 ${targetId}`;
  }
  return `主模型 ${primaryId} 调用异常（${status || "unavailable"}），已自动切换至 ${targetId}`;
}

/**
 * Converts Gemini Interactions-style `input` (string or step array) into standard chat messages
 * suitable for Ollama `/api/chat` and OpenAI-compatible `/chat/completions`.
 */
export function convertInputToChatMessages(
  input: unknown,
  systemInstruction?: string
): Array<{ role: "system" | "user" | "assistant"; content: string }> {
  const messages: Array<{ role: "system" | "user" | "assistant"; content: string }> = [];
  if (systemInstruction && systemInstruction.trim()) {
    messages.push({ role: "system", content: systemInstruction.trim() });
  }

  if (typeof input === "string") {
    messages.push({ role: "user", content: input });
    return messages;
  }

  if (Array.isArray(input)) {
    // Handle direct multimodal input block arrays (e.g. [{type:"image"|"audio", ...}, {type:"text", text}])
    const looksLikeBlockArray = input.every(
      (item) =>
        item &&
        typeof item === "object" &&
        ["text", "image", "audio", "document", "video"].includes(
          String((item as Record<string, unknown>).type ?? "")
        )
    );
    if (looksLikeBlockArray && input.length > 0) {
      const parts: string[] = [];
      for (const raw of input) {
        const block = raw as Record<string, unknown>;
        if (block.type === "text" && typeof block.text === "string") {
          parts.push(block.text);
        } else if (block.type === "image") {
          parts.push(`[用户附带了一张图片 (${String(block.mime_type ?? "image")})，当前降级文本模型无法直接查看图像内容]`);
        } else if (block.type === "audio") {
          parts.push(`[用户附带了一段语音 (${String(block.mime_type ?? "audio")})，当前降级文本模型无法直接解析音频内容]`);
        }
      }
      if (parts.length > 0) {
        messages.push({ role: "user", content: parts.join("\n") });
        return messages;
      }
    }

    for (const step of input) {
      if (!step || typeof step !== "object") continue;
      const s = step as Record<string, unknown>;
      if (s.type === "user_input" && Array.isArray(s.content)) {
        const text = s.content
          .filter((b): b is { type?: string; text?: string; mime_type?: string } => Boolean(b && typeof b === "object"))
          .map((b) => {
            if (b.type === "text" && typeof b.text === "string") return b.text;
            if (b.type === "image") return `[附带图片: ${b.mime_type ?? "image"}]`;
            if (b.type === "audio") return `[附带语音: ${b.mime_type ?? "audio"}]`;
            return "";
          })
          .filter(Boolean)
          .join("\n");
        if (text) messages.push({ role: "user", content: text });
      } else if (s.type === "model_output" && Array.isArray(s.content)) {
        const text = s.content
          .filter((b): b is { type?: string; text?: string } => Boolean(b && typeof b === "object"))
          .filter((b) => b.type === "text" && typeof b.text === "string")
          .map((b) => b.text ?? "")
          .join("\n");
        if (text) messages.push({ role: "assistant", content: text });
      } else if (s.type === "function_result") {
        const fnName = String(s.name ?? "tool");
        const resultText = typeof s.result === "string" ? s.result : JSON.stringify(s.result ?? {});
        messages.push({
          role: "user",
          content: `[工具执行结果 ${fnName}]: ${resultText.slice(0, 6000)}`,
        });
      }
    }
  }

  if (messages.filter((m) => m.role !== "system").length === 0) {
    messages.push({ role: "user", content: sanitizeString(JSON.stringify(input ?? ""), 4000) });
  }
  return messages;
}

export function stripJsonCodeFence(raw: string): string {
  const trimmed = raw.trim();
  const fenced = trimmed.match(/^```(?:json)?\s*([\s\S]*?)\s*```$/i);
  return fenced ? fenced[1].trim() : trimmed;
}

function combineTimeoutSignal(
  externalSignal: AbortSignal | undefined,
  timeoutMs: number
): { signal: AbortSignal; dispose: () => void } {
  const controller = new AbortController();
  let timedOut = false;

  const timer = setTimeout(() => {
    timedOut = true;
    const err = new Error(`模型服务响应超时（>${timeoutMs}ms）。`);
    (err as Error & { statusCode?: number }).statusCode = 504;
    controller.abort(err);
  }, timeoutMs);

  const onExternalAbort = () => {
    controller.abort(createAbortError());
  };

  if (externalSignal) {
    if (externalSignal.aborted) {
      clearTimeout(timer);
      controller.abort(createAbortError());
    } else {
      externalSignal.addEventListener("abort", onExternalAbort, { once: true });
    }
  }

  return {
    signal: controller.signal,
    dispose: () => {
      clearTimeout(timer);
      if (externalSignal) {
        externalSignal.removeEventListener("abort", onExternalAbort);
      }
      void timedOut;
    },
  };
}

/**
 * Invokes local Ollama via trusted env URL (OLLAMA_BASE_URL, default http://127.0.0.1:11434).
 * Completely isolated from externalApi.ts SSRF policies.
 */
async function callOllamaChat(params: {
  modelName: string;
  messages: Array<{ role: "system" | "user" | "assistant"; content: string }>;
  jsonMode?: boolean;
  signal?: AbortSignal;
}): Promise<string> {
  const cfg = getOllamaEnvConfig();
  if (!cfg.enabled || !cfg.baseUrl) {
    const err = new Error("本地 Ollama 服务未启用或地址无效。");
    (err as Error & { statusCode?: number }).statusCode = 503;
    throw err;
  }

  const endpoint = `${cfg.baseUrl}/api/chat`;
  const { signal, dispose } = combineTimeoutSignal(params.signal, 90_000);
  try {
    const res = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        model: params.modelName,
        messages: params.messages,
        stream: false,
        ...(params.jsonMode ? { format: "json" } : {}),
      }),
      signal,
    });

    if (!res.ok) {
      const errBody = await res.text().catch(() => "");
      const err = new Error(`Ollama 调用失败（HTTP ${res.status}）：${errBody.slice(0, 200)}`);
      (err as Error & { statusCode?: number }).statusCode = res.status;
      throw err;
    }

    const data = (await res.json()) as { message?: { content?: string }; response?: string };
    const text =
      typeof data.message?.content === "string"
        ? data.message.content
        : typeof data.response === "string"
          ? data.response
          : "";
    if (!text.trim()) {
      const err = new Error("Ollama 返回了空响应内容。");
      (err as Error & { statusCode?: number }).statusCode = 502;
      throw err;
    }
    return text.trim();
  } catch (err) {
    if (params.signal?.aborted) {
      throw createAbortError();
    }
    if (signal.aborted && signal.reason instanceof Error) {
      throw signal.reason;
    }
    throw err;
  } finally {
    dispose();
  }
}

/**
 * Invokes standard OpenAI-compatible `/chat/completions` using trusted env vars
 * (`OPENAI_COMPAT_BASE_URL` and `OPENAI_COMPAT_API_KEY`).
 */
async function callOpenAiCompatChat(params: {
  modelName: string;
  messages: Array<{ role: "system" | "user" | "assistant"; content: string }>;
  jsonMode?: boolean;
  signal?: AbortSignal;
}): Promise<string> {
  const cfg = getOpenAiCompatEnvConfig();
  if (!cfg.configured) {
    const err = new Error("服务端尚未配置 OPENAI_COMPAT_BASE_URL 或 OPENAI_COMPAT_API_KEY。");
    (err as Error & { statusCode?: number }).statusCode = 503;
    throw err;
  }

  const endpoint = cfg.baseUrl.endsWith("/chat/completions")
    ? cfg.baseUrl
    : cfg.baseUrl.endsWith("/v1")
      ? `${cfg.baseUrl}/chat/completions`
      : `${cfg.baseUrl}/v1/chat/completions`;

  const { signal, dispose } = combineTimeoutSignal(params.signal, 90_000);
  try {
    const res = await fetch(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${cfg.apiKey}`,
      },
      body: JSON.stringify({
        model: params.modelName,
        messages: params.messages,
        stream: false,
        ...(params.jsonMode ? { response_format: { type: "json_object" } } : {}),
      }),
      signal,
    });

    if (!res.ok) {
      const errBody = await res.text().catch(() => "");
      const err = new Error(`OpenAI 兼容接口调用失败（HTTP ${res.status}）：${errBody.slice(0, 200)}`);
      (err as Error & { statusCode?: number }).statusCode = res.status;
      throw err;
    }

    const data = (await res.json()) as {
      choices?: Array<{ message?: { content?: string } }>;
    };
    const text = data.choices?.[0]?.message?.content ?? "";
    if (!text.trim()) {
      const err = new Error("OpenAI 兼容接口返回了空响应内容。");
      (err as Error & { statusCode?: number }).statusCode = 502;
      throw err;
    }
    return text.trim();
  } catch (err) {
    if (params.signal?.aborted) {
      throw createAbortError();
    }
    if (signal.aborted && signal.reason instanceof Error) {
      throw signal.reason;
    }
    throw err;
  } finally {
    dispose();
  }
}

export interface GenerateWithFallbackParams {
  model?: unknown;
  fallbackConfig?: unknown;
  input: unknown;
  system_instruction?: string;
  tools?: unknown[];
  response_format?: Record<string, unknown>;
  signal?: AbortSignal;
  /** Marks call as low-priority background scheduled task for daily quota accounting */
  isScheduled?: boolean;
  /** Retries strictly for transient 503/network glitches on non-fallback calls */
  maxGeminiRetries?: number;
  /** Test injection hooks — never exposed over HTTP */
  geminiClientOverride?: GeminiClientLike;
  ollamaCallerOverride?: (params: {
    modelName: string;
    messages: Array<{ role: "system" | "user" | "assistant"; content: string }>;
    jsonMode?: boolean;
    signal?: AbortSignal;
  }) => Promise<string>;
  openAiCompatCallerOverride?: (params: {
    modelName: string;
    messages: Array<{ role: "system" | "user" | "assistant"; content: string }>;
    jsonMode?: boolean;
    signal?: AbortSignal;
  }) => Promise<string>;
}

/**
 * Executes an LLM generation request across the configured provider fallback chain:
 * primary model -> Gemini Flash-Lite -> OpenAI-compatible API -> local Ollama.
 *
 * Strictly honors AbortSignal: user cancellation NEVER triggers fallback.
 */
export async function generateWithFallback(
  params: GenerateWithFallbackParams
): Promise<UnifiedGenerationResult> {
  if (params.signal?.aborted) {
    throw createAbortError();
  }

  const { primary, chain } = buildFallbackChain(params.model, params.fallbackConfig);
  const attempts: FallbackAttemptRecord[] = [];
  const wantsJson = Boolean(
    params.response_format && params.response_format.mime_type === "application/json"
  );
  const maxRetries = Math.max(0, Math.min(2, params.maxGeminiRetries ?? 1));

  let primaryError: unknown = null;
  let lastError: unknown = null;

  for (let i = 0; i < chain.length; i += 1) {
    const candidate = chain[i];
    if (params.signal?.aborted) {
      throw createAbortError();
    }

    try {
      if (candidate.provider === "gemini") {
        const ai =
          params.geminiClientOverride ??
          (isGeminiTestMockEnabled() ? getDeterministicMockGeminiClient() : getGeminiClient());
        const requestPayload = {
          model: candidate.modelName,
          input: params.input as never,
          ...(params.system_instruction ? { system_instruction: params.system_instruction } : {}),
          ...(params.tools && params.tools.length > 0 ? { tools: params.tools as never } : {}),
          ...(params.response_format ? { response_format: params.response_format as never } : {}),
          store: false,
        };

        let attempt = 0;
        let interaction: any;
        while (true) {
          if (params.signal?.aborted) {
            throw createAbortError();
          }
          try {
            interaction = await ai.interactions.create(
              requestPayload as never,
              (params.signal ? { signal: params.signal } : undefined) as never
            );
            break;
          } catch (err) {
            if (isAbortLikeError(err, params.signal)) {
              throw err instanceof Error && err.name === "AbortError" ? err : createAbortError();
            }
            const status = extractErrorStatusCode(err);
            // Fast-fail on 429 so we immediately switch to the fallback model instead of stalling!
            const isTransient =
              status !== 429 &&
              (status === 503 ||
                /unavailable|econnreset|fetch failed/i.test(
                  err instanceof Error ? err.message : String(err)
                ));
            const hasMoreFallbacks = i < chain.length - 1;
            if (!isTransient || attempt >= (hasMoreFallbacks ? 0 : maxRetries)) {
              throw err;
            }
            await abortableSleep(400 * Math.pow(2, attempt), params.signal);
            attempt += 1;
          }
        }

        attempts.push({ model: candidate.id, provider: candidate.provider });
        const fallbackUsed = i > 0;
        try {
          recordModelUsage({
            provider: candidate.provider,
            model: candidate.id,
            isScheduled: params.isScheduled,
            isFallback: fallbackUsed,
          });
        } catch {
          // Non-fatal quota telemetry failure
        }
        return {
          interaction: interaction ?? { output_text: "", steps: [] },
          usedModel: candidate.id,
          usedProvider: candidate.provider,
          requestedModel: primary.id,
          fallbackUsed,
          ...(fallbackUsed
            ? { fallbackReason: summarizeSwitchReason(primary.id, primaryError, candidate.id) }
            : {}),
          attempts,
        };
      }

      // Text-based chat providers (Ollama / OpenAI-compatible)
      const jsonHint =
        wantsJson && params.response_format
          ? `\n\n请仅输出严格符合以下要求的合法 JSON，不要包含额外解释：\n${JSON.stringify(params.response_format.schema ?? {})}`
          : "";
      const sysPrompt = `${params.system_instruction ?? ""}${jsonHint}`.trim() || undefined;
      const messages = convertInputToChatMessages(params.input, sysPrompt);

      const text =
        candidate.provider === "ollama"
          ? await (params.ollamaCallerOverride ?? callOllamaChat)({
              modelName: candidate.modelName,
              messages,
              jsonMode: wantsJson,
              signal: params.signal,
            })
          : await (params.openAiCompatCallerOverride ?? callOpenAiCompatChat)({
              modelName: candidate.modelName,
              messages,
              jsonMode: wantsJson,
              signal: params.signal,
            });

      attempts.push({ model: candidate.id, provider: candidate.provider });
      const fallbackUsed = i > 0;
      const normalizedText = wantsJson ? stripJsonCodeFence(text) : text;
      try {
        recordModelUsage({
          provider: candidate.provider,
          model: candidate.id,
          isScheduled: params.isScheduled,
          isFallback: fallbackUsed,
        });
      } catch {
        // Non-fatal quota telemetry failure
      }

      return {
        interaction: {
          output_text: normalizedText,
          steps: [
            {
              type: "model_output",
              content: [{ type: "text", text: normalizedText }],
            },
          ],
        },
        usedModel: candidate.id,
        usedProvider: candidate.provider,
        requestedModel: primary.id,
        fallbackUsed,
        ...(fallbackUsed
          ? { fallbackReason: summarizeSwitchReason(primary.id, primaryError, candidate.id) }
          : {}),
        attempts,
      };
    } catch (error) {
      if (isAbortLikeError(error, params.signal)) {
        throw error instanceof Error && error.name === "AbortError" ? error : createAbortError();
      }
      if (i === 0) primaryError = error;
      lastError = error;

      const statusCode = extractErrorStatusCode(error);
      const errMsg = error instanceof Error ? error.message : String(error ?? "未知错误");
      attempts.push({
        model: candidate.id,
        provider: candidate.provider,
        statusCode: statusCode || undefined,
        error: errMsg.slice(0, 180),
      });

      const canFallback = i < chain.length - 1 && isFallbackEligibleError(error, params.signal);
      if (!canFallback) {
        throw error;
      }
    }
  }

  throw lastError ?? new Error("所有候选模型均调用失败。");
}

/**
 * Discovers locally available Ollama models via a short-timeout GET /api/tags probe.
 * Returns empty list safely if Ollama is offline.
 */
export async function probeOllamaModels(timeoutMs = 1500): Promise<{
  reachable: boolean;
  models: string[];
}> {
  const cfg = getOllamaEnvConfig();
  if (!cfg.enabled || !cfg.baseUrl) {
    return { reachable: false, models: [] };
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(`${cfg.baseUrl}/api/tags`, {
      method: "GET",
      signal: controller.signal,
    });
    if (!res.ok) {
      return { reachable: false, models: [] };
    }
    const data = (await res.json()) as { models?: Array<{ name?: string; model?: string }> };
    const names = Array.isArray(data.models)
      ? data.models
          .map((m) => String(m.name ?? m.model ?? "").trim())
          .filter((name) => Boolean(name) && SAFE_MODEL_TAG_RE.test(name))
          .slice(0, 30)
      : [];
    return { reachable: true, models: names };
  } catch {
    return { reachable: false, models: [] };
  } finally {
    clearTimeout(timer);
  }
}

export async function getModelCatalog(): Promise<ModelCatalogInfo> {
  const ollamaCfg = getOllamaEnvConfig();
  const oaCfg = getOpenAiCompatEnvConfig();
  const probe = await probeOllamaModels();

  return {
    defaultModel: DEFAULT_MODEL,
    gemini: {
      configured: isGeminiConfigured(),
      models: [
        { id: "gemini-3.5-flash-lite", label: "Gemini Flash-Lite", description: "极速轻量 · 默认备用" },
        { id: "gemini-helium", label: "Gemini Pro (Helium)", description: "推荐深度推理" },
      ],
    },
    ollama: {
      configured: ollamaCfg.enabled,
      reachable: probe.reachable,
      endpointLabel: getSafeEndpointLabel(ollamaCfg.baseUrl),
      defaultModel: ollamaCfg.defaultModel,
      models: probe.models,
    },
    openaiCompat: {
      configured: oaCfg.configured,
      endpointLabel: getSafeEndpointLabel(oaCfg.baseUrl),
      defaultModel: oaCfg.defaultModel,
    },
    defaultFallbackConfig: {
      enabled: true,
      order: [...DEFAULT_FALLBACK_ORDER],
    },
  };
}
