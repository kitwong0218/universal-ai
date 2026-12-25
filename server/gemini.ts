import { GoogleGenAI } from "@google/genai";

export const FREE_MODELS = ["gemini-3.5-flash-lite", "gemini-helium"] as const;
export type FreeModelId = (typeof FREE_MODELS)[number];
export const DEFAULT_MODEL: FreeModelId = "gemini-3.5-flash-lite";

let cachedClient: GoogleGenAI | null = null;
let cachedKey = "";

export function isGeminiConfigured(): boolean {
  return Boolean(process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY.trim().length > 0);
}

export function resolveFreeModel(requested?: unknown): FreeModelId {
  if (typeof requested === "string" && (FREE_MODELS as readonly string[]).includes(requested)) {
    return requested as FreeModelId;
  }
  return DEFAULT_MODEL;
}

export function getGeminiClient(): GoogleGenAI {
  const apiKey = process.env.GEMINI_API_KEY?.trim() ?? "";
  if (!apiKey) {
    const err = new Error("服务端尚未配置 GEMINI_API_KEY，请在运行环境 Settings > Secrets 中添加密钥。");
    (err as Error & { statusCode?: number }).statusCode = 503;
    throw err;
  }

  if (!cachedClient || cachedKey !== apiKey) {
    cachedClient = new GoogleGenAI({
      apiKey,
      httpOptions: { headers: { "User-Agent": "aistudio-build" } },
    });
    cachedKey = apiKey;
  }
  return cachedClient;
}

export interface FormattedApiError {
  statusCode: number;
  code: string;
  message: string;
}

export function formatGeminiError(error: unknown): FormattedApiError {
  const rawMessage = error instanceof Error ? error.message : String(error ?? "未知错误");
  const statusMaybe =
    typeof error === "object" && error !== null && "statusCode" in error
      ? Number((error as { statusCode?: unknown }).statusCode)
      : typeof error === "object" && error !== null && "status" in error
        ? Number((error as { status?: unknown }).status)
        : 0;

  if (rawMessage.includes("GEMINI_API_KEY")) {
    return { statusCode: 503, code: "MISSING_API_KEY", message: rawMessage };
  }
  if (rawMessage.includes("API_KEY_INVALID") || rawMessage.includes("PERMISSION_DENIED") || statusMaybe === 403) {
    return {
      statusCode: 403,
      code: "AUTH_ERROR",
      message: "Gemini API 鉴权失败，请检查 Settings > Secrets 中的 GEMINI_API_KEY 是否有效。",
    };
  }
  if (rawMessage.includes("RESOURCE_EXHAUSTED") || statusMaybe === 429) {
    return {
      statusCode: 429,
      code: "RATE_LIMIT",
      message: "当前免费额度或请求频率已达上限（429），请稍后重试或切换为 gemini-3.5-flash-lite。",
    };
  }
  if (rawMessage.includes("NOT_FOUND") || statusMaybe === 404) {
    return {
      statusCode: 404,
      code: "MODEL_NOT_FOUND",
      message: "请求的模型暂不可用（404），请确认使用免费模型 gemini-helium 或 gemini-3.5-flash-lite。",
    };
  }
  if (statusMaybe >= 400 && statusMaybe < 500) {
    return {
      statusCode: statusMaybe,
      code: "BAD_REQUEST",
      message: `请求参数被拒绝：${rawMessage.slice(0, 260)}`,
    };
  }
  return {
    statusCode: statusMaybe >= 500 ? statusMaybe : 500,
    code: "UPSTREAM_ERROR",
    message: `调用 Gemini 服务失败：${rawMessage.slice(0, 260)}`,
  };
}

export function createAbortError(message = "操作已被用户主动取消。"): Error {
  const abortErr = new Error(message);
  abortErr.name = "AbortError";
  return abortErr;
}

export function isAbortLikeError(error: unknown, signal?: AbortSignal): boolean {
  if (signal?.aborted) return true;
  if (!error || typeof error !== "object") return false;
  const err = error as { name?: unknown; cause?: { name?: unknown } };
  return (
    err.name === "AbortError" ||
    err.name === "APIUserAbortError" ||
    err.cause?.name === "AbortError"
  );
}

/**
 * Sleeps for `ms` unless `signal` aborts first. Always removes listeners/timers cleanly.
 */
export function abortableSleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) {
    return Promise.reject(createAbortError());
  }
  if (ms <= 0) {
    return Promise.resolve();
  }
  return new Promise<void>((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      reject(createAbortError());
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

export async function withRetry<T>(
  fn: () => Promise<T>,
  maxRetries = 2,
  signal?: AbortSignal
): Promise<T> {
  let attempt = 0;
  let lastError: unknown;

  while (attempt <= maxRetries) {
    if (signal?.aborted) {
      throw createAbortError();
    }

    try {
      return await fn();
    } catch (error) {
      lastError = error;
      if (isAbortLikeError(error, signal)) {
        if (error instanceof Error && error.name === "AbortError") {
          throw error;
        }
        throw createAbortError();
      }

      const msg = error instanceof Error ? error.message : String(error);
      const retryable =
        msg.includes("503") ||
        msg.includes("UNAVAILABLE") ||
        msg.includes("ECONNRESET") ||
        msg.includes("fetch failed");

      if (!retryable || attempt === maxRetries) {
        break;
      }
      const delayMs = 450 * Math.pow(2, attempt);
      await abortableSleep(delayMs, signal);
      attempt += 1;
    }
  }
  throw lastError;
}
