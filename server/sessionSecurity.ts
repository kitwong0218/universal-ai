import crypto from "node:crypto";
import type express from "express";
import { reportSecurityEvent } from "./securityAlert.ts";

export const SESSION_COOKIE_NAME = "uai_sid";
export const AUTH_COOKIE_NAME = "uai_auth";
export const SESSION_TTL_SECONDS = 86400; // 24 hours
export const AUTH_TTL_SECONDS = 7 * 86400; // 7 days
export const MAX_CLOCK_SKEW_SECONDS = 60;
export const CSRF_CUSTOM_HEADER_NAME = "x-requested-with";
export const CSRF_CUSTOM_HEADER_VALUE = "UniversalAI";

export interface VerifiedSessionToken {
  sessionId: string;
  iat: number;
  exp: number;
}

export interface VerifiedAuthToken {
  userId: string;
  tokenVersion: number;
  iat: number;
  exp: number;
}

export interface SessionManager {
  signSessionToken(sessionId: string, nowSec?: number, ttlSec?: number): string;
  verifySessionToken(token: string, nowSec?: number): VerifiedSessionToken | null;
  parseAndVerifyCookieHeader(cookieHeader?: string, nowSec?: number): VerifiedSessionToken | null;
  signAuthToken(userId: string, tokenVersion: number, nowSec?: number, ttlSec?: number): string;
  verifyAuthToken(token: string, nowSec?: number): VerifiedAuthToken | null;
  parseAndVerifyAuthCookieHeader(cookieHeader?: string, nowSec?: number): VerifiedAuthToken | null;
}

/**
 * Validates SESSION_SECRET strength and rejects missing secrets in production.
 * In non-production environments, falls back to an ephemeral 256-bit random secret in memory.
 */
export function resolveSessionSigningKey(options?: {
  secret?: string;
  isProduction?: boolean;
}): Buffer {
  const isProduction = options?.isProduction ?? process.env.NODE_ENV === "production";
  const rawSecret = (options?.secret !== undefined ? options.secret : process.env.SESSION_SECRET ?? "").trim();

  if (rawSecret.length > 0) {
    if (rawSecret.length < 32) {
      throw new Error(
        `SESSION_SECRET 强度不足：当前长度为 ${rawSecret.length}，至少需要 32 个字符。`
      );
    }
    const uniqueChars = new Set(rawSecret).size;
    if (uniqueChars < 8) {
      throw new Error(
        `SESSION_SECRET 熵值过低（仅包含 ${uniqueChars} 个不同字符），请使用高随机度密钥。`
      );
    }
    return crypto.createHash("sha256").update(rawSecret, "utf-8").digest();
  }

  if (isProduction) {
    throw new Error(
      "生产环境启动失败：未配置 SESSION_SECRET 环境变量。生产环境和多实例部署必须使用一致的高强度 SESSION_SECRET（>= 32 字符），禁止静默回退为随机内存密钥。"
    );
  }

  return crypto.randomBytes(32);
}

/**
 * Creates a self-contained HMAC-SHA256 session token manager with server-enforced iat/exp validation.
 * Token format: <sid>.<iat>.<exp>.<hmac_base64url>
 */
export function createSessionManager(signingKey: Buffer): SessionManager {
  if (!Buffer.isBuffer(signingKey) || signingKey.length < 32) {
    throw new Error("签名密钥长度无效，至少需要 32 字节。");
  }

  function signPayload(payload: string): string {
    return crypto.createHmac("sha256", signingKey).update(payload).digest("base64url");
  }

  function signSessionToken(
    sessionId: string,
    nowSec = Math.floor(Date.now() / 1000),
    ttlSec = SESSION_TTL_SECONDS
  ): string {
    if (!/^[a-zA-Z0-9-]{16,64}$/.test(sessionId)) {
      throw new Error("无效的会话 ID 格式。");
    }
    const iat = Math.floor(nowSec);
    const exp = iat + Math.floor(ttlSec);
    const payload = `${sessionId}.${iat}.${exp}`;
    const sig = signPayload(payload);
    return `${payload}.${sig}`;
  }

  function verifySessionToken(
    token: string,
    nowSec = Math.floor(Date.now() / 1000)
  ): VerifiedSessionToken | null {
    if (typeof token !== "string" || token.length > 256) return null;
    const parts = token.split(".");
    if (parts.length !== 4) return null;

    const [sessionId, iatStr, expStr, providedSig] = parts;
    if (!/^[a-zA-Z0-9-]{16,64}$/.test(sessionId)) return null;
    if (!/^\d{1,12}$/.test(iatStr) || !/^\d{1,12}$/.test(expStr)) return null;
    if (!/^[A-Za-z0-9_-]{40,64}$/.test(providedSig)) return null;

    const payload = `${sessionId}.${iatStr}.${expStr}`;
    const expectedSig = signPayload(payload);

    const bufA = Buffer.from(providedSig, "utf-8");
    const bufB = Buffer.from(expectedSig, "utf-8");
    if (bufA.length !== bufB.length || !crypto.timingSafeEqual(bufA, bufB)) {
      return null;
    }

    const iat = Number(iatStr);
    const exp = Number(expStr);
    if (!Number.isSafeInteger(iat) || !Number.isSafeInteger(exp)) return null;

    // Strict server-side time-range and expiry validation
    if (exp <= iat) return null;
    if (exp - iat > SESSION_TTL_SECONDS + MAX_CLOCK_SKEW_SECONDS) return null;
    if (iat > nowSec + MAX_CLOCK_SKEW_SECONDS) return null;
    if (nowSec >= exp) return null;

    return { sessionId, iat, exp };
  }

  function parseAndVerifyCookieHeader(
    cookieHeader?: string,
    nowSec = Math.floor(Date.now() / 1000)
  ): VerifiedSessionToken | null {
    if (!cookieHeader || typeof cookieHeader !== "string") return null;
    const pairs = cookieHeader.split(";");
    for (const rawPair of pairs) {
      const idx = rawPair.indexOf("=");
      if (idx === -1) continue;
      const key = rawPair.slice(0, idx).trim();
      if (key !== SESSION_COOKIE_NAME) continue;
      const val = rawPair.slice(idx + 1).trim();
      return verifySessionToken(val, nowSec);
    }
    return null;
  }

  function signAuthToken(
    userId: string,
    tokenVersion: number,
    nowSec = Math.floor(Date.now() / 1000),
    ttlSec = AUTH_TTL_SECONDS
  ): string {
    if (!/^usr_[a-f0-9]{24}$/.test(userId) || !Number.isInteger(tokenVersion) || tokenVersion < 1) {
      throw new Error("非法的认证用户令牌参数。");
    }
    const iat = Math.floor(nowSec);
    const exp = iat + Math.floor(ttlSec);
    const payload = `auth.${userId}.${tokenVersion}.${iat}.${exp}`;
    const sig = signPayload(payload);
    return `${payload}.${sig}`;
  }

  function verifyAuthToken(
    token: string,
    nowSec = Math.floor(Date.now() / 1000)
  ): VerifiedAuthToken | null {
    if (typeof token !== "string" || token.length > 256) return null;
    const parts = token.split(".");
    if (parts.length !== 6 || parts[0] !== "auth") return null;
    const [, userId, verStr, iatStr, expStr, providedSig] = parts;
    if (!/^usr_[a-f0-9]{24}$/.test(userId)) return null;
    if (!/^\d{1,6}$/.test(verStr) || !/^\d{1,12}$/.test(iatStr) || !/^\d{1,12}$/.test(expStr)) {
      return null;
    }
    if (!/^[A-Za-z0-9_-]{40,64}$/.test(providedSig)) return null;

    const payload = `auth.${userId}.${verStr}.${iatStr}.${expStr}`;
    const expectedSig = signPayload(payload);
    const bufA = Buffer.from(providedSig, "utf-8");
    const bufB = Buffer.from(expectedSig, "utf-8");
    if (bufA.length !== bufB.length || !crypto.timingSafeEqual(bufA, bufB)) {
      return null;
    }

    const tokenVersion = Number(verStr);
    const iat = Number(iatStr);
    const exp = Number(expStr);
    if (
      !Number.isSafeInteger(tokenVersion) ||
      tokenVersion < 1 ||
      !Number.isSafeInteger(iat) ||
      !Number.isSafeInteger(exp)
    ) {
      return null;
    }
    if (exp <= iat) return null;
    if (exp - iat > AUTH_TTL_SECONDS + MAX_CLOCK_SKEW_SECONDS) return null;
    if (iat > nowSec + MAX_CLOCK_SKEW_SECONDS) return null;
    if (nowSec >= exp) return null;

    return { userId, tokenVersion, iat, exp };
  }

  function parseAndVerifyAuthCookieHeader(
    cookieHeader?: string,
    nowSec = Math.floor(Date.now() / 1000)
  ): VerifiedAuthToken | null {
    if (!cookieHeader || typeof cookieHeader !== "string") return null;
    const pairs = cookieHeader.split(";");
    for (const rawPair of pairs) {
      const idx = rawPair.indexOf("=");
      if (idx === -1) continue;
      const key = rawPair.slice(0, idx).trim();
      if (key !== AUTH_COOKIE_NAME) continue;
      const val = rawPair.slice(idx + 1).trim();
      return verifyAuthToken(val, nowSec);
    }
    return null;
  }

  return {
    signSessionToken,
    verifySessionToken,
    parseAndVerifyCookieHeader,
    signAuthToken,
    verifyAuthToken,
    parseAndVerifyAuthCookieHeader,
  };
}

export function resolveTrustProxyConfig(): string | number | boolean {
  const raw = process.env.TRUST_PROXY?.trim();
  if (!raw) {
    // Only trust standard proxy ranges by default; never blindly trust arbitrary X-Forwarded-* from untrusted peers
    return "loopback, linklocal, uniquelocal";
  }
  if (/^\d+$/.test(raw)) return Number(raw);
  if (raw === "true") return true;
  if (raw === "false") return false;
  return raw;
}

export function isTrustedHttpsRequest(req: express.Request): boolean {
  // 1. Express req.secure respects the configured trust proxy rules (never raw untrusted x-forwarded-proto)
  if (req.secure) return true;

  // 2. If running behind managed platform ingress configured via APP_URL=https://<host>
  const appUrl = process.env.APP_URL?.trim();
  if (appUrl) {
    try {
      const parsed = new URL(appUrl);
      const reqHost = typeof req.headers.host === "string" ? req.headers.host.toLowerCase() : "";
      if (parsed.protocol === "https:" && reqHost && parsed.host.toLowerCase() === reqHost) {
        return true;
      }
    } catch {
      // Ignore invalid APP_URL
    }
  }
  return false;
}

export function buildAllowedOrigins(req: express.Request): Set<string> {
  const allowed = new Set<string>();

  const appUrl = process.env.APP_URL?.trim();
  if (appUrl) {
    try {
      const parsed = new URL(appUrl);
      if (parsed.protocol === "http:" || parsed.protocol === "https:") {
        allowed.add(parsed.origin);
      }
    } catch {
      // Ignore invalid APP_URL
    }
  }

  const extra = process.env.ALLOWED_ORIGINS?.trim();
  if (extra) {
    for (const entry of extra.split(",")) {
      const candidate = entry.trim();
      if (!candidate) continue;
      try {
        const parsed = new URL(candidate);
        if (parsed.protocol === "http:" || parsed.protocol === "https:") {
          allowed.add(parsed.origin);
        }
      } catch {
        // Ignore invalid origin entries
      }
    }
  }

  // Same-origin computed from validated Host + trusted protocol
  const rawHost = typeof req.headers.host === "string" ? req.headers.host.trim() : "";
  if (rawHost && /^[a-zA-Z0-9._-]+(?::\d{1,5})?$/.test(rawHost)) {
    const scheme = isTrustedHttpsRequest(req) ? "https" : "http";
    allowed.add(`${scheme}://${rawHost.toLowerCase()}`);
  }

  return allowed;
}

function parseStrictHttpOrigin(rawValue: string): string | null {
  const trimmed = rawValue.trim();
  if (!trimmed || trimmed === "null") return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    if (parsed.origin !== trimmed) return null;
    return parsed.origin.toLowerCase();
  } catch {
    return null;
  }
}

function extractCookiePresence(cookieHeader?: string): boolean {
  if (!cookieHeader || typeof cookieHeader !== "string") return false;
  return cookieHeader
    .split(";")
    .some((pair) => {
      const key = pair.split("=")[0]?.trim();
      return key === SESSION_COOKIE_NAME || key === AUTH_COOKIE_NAME;
    });
}

const MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

/**
 * Enforces strict CORS allowlist, Content-Type verification, and Origin/Referer/CSRF-header
 * validation across ALL mutating /api/* endpoints.
 */
export function apiCsrfAndCorsMiddleware(
  req: express.Request,
  res: express.Response,
  next: express.NextFunction
): void {
  const allowedOrigins = buildAllowedOrigins(req);
  const rawOrigin = typeof req.headers.origin === "string" ? req.headers.origin : undefined;
  const parsedOrigin = rawOrigin !== undefined ? parseStrictHttpOrigin(rawOrigin) : null;
  const originAllowed = parsedOrigin !== null && allowedOrigins.has(parsedOrigin);

  // Strict CORS allowlist (never Access-Control-Allow-Origin: *)
  if (originAllowed && parsedOrigin) {
    res.setHeader("Access-Control-Allow-Origin", parsedOrigin);
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Credentials", "true");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type, X-Requested-With");
  } else if (rawOrigin !== undefined) {
    res.setHeader("Vary", "Origin");
  }

  if (req.method === "OPTIONS") {
    if (!originAllowed) {
      reportSecurityEvent({
        category: "csrf_403",
        detail: `CORS OPTIONS 拒绝：path=${req.path}`,
      });
      res.status(403).json({ error: "CORS 预检失败：不允许的跨域来源。", code: "CORS_FORBIDDEN" });
      return;
    }
    res.status(204).end();
    return;
  }

  if (!MUTATING_METHODS.has(req.method.toUpperCase())) {
    next();
    return;
  }

  // 1. Strict Content-Type enforcement for all mutating JSON endpoints (blocks text/plain, form-urlencoded, multipart)
  const rawContentType = typeof req.headers["content-type"] === "string" ? req.headers["content-type"] : "";
  const mediaType = rawContentType.split(";")[0]?.trim().toLowerCase() ?? "";
  if (mediaType !== "application/json") {
    res.status(415).json({
      error: "安全校验拒绝：变更接口仅接受 application/json 请求体。",
      code: "UNSUPPORTED_MEDIA_TYPE",
    });
    return;
  }

  // 2. Reject explicit cross-site browser fetches
  const secFetchSite =
    typeof req.headers["sec-fetch-site"] === "string"
      ? req.headers["sec-fetch-site"].trim().toLowerCase()
      : "";
  if (secFetchSite === "cross-site") {
    reportSecurityEvent({
      category: "csrf_403",
      detail: `跨站 Sec-Fetch-Site 拒绝：${req.method} ${req.path}`,
    });
    res.status(403).json({
      error: "CSRF 安全拦截：拒绝来自跨站上下文的变更请求。",
      code: "CSRF_FORBIDDEN",
    });
    return;
  }

  // 3. Validate Origin header when present
  if (rawOrigin !== undefined) {
    if (!originAllowed) {
      reportSecurityEvent({
        category: "csrf_403",
        detail: `非法 Origin 拒绝：${req.method} ${req.path}`,
      });
      res.status(403).json({
        error: "CSRF 安全拦截：Origin 缺失格式或非同源请求被拒绝。",
        code: "CSRF_FORBIDDEN",
      });
      return;
    }
  } else {
    // 4. Explicit policy when Origin header is missing:
    //    - Validate Referer if present
    //    - Reject ANY cookie-bearing or browser Sec-Fetch-* request missing Origin
    const rawReferer = typeof req.headers.referer === "string" ? req.headers.referer : undefined;
    if (rawReferer !== undefined) {
      try {
        const refOrigin = new URL(rawReferer.trim()).origin.toLowerCase();
        if (!allowedOrigins.has(refOrigin)) {
          reportSecurityEvent({
            category: "csrf_403",
            detail: `非法 Referer 拒绝：${req.method} ${req.path}`,
          });
          res.status(403).json({
            error: "CSRF 安全拦截：Referer 与同源策略不匹配。",
            code: "CSRF_FORBIDDEN",
          });
          return;
        }
      } catch {
        reportSecurityEvent({
          category: "csrf_403",
          detail: `畸形 Referer 拒绝：${req.method} ${req.path}`,
        });
        res.status(403).json({
          error: "CSRF 安全拦截：无效的 Referer 头。",
          code: "CSRF_FORBIDDEN",
        });
        return;
      }
    }

    const hasSessionCookie = extractCookiePresence(req.headers.cookie);
    if (hasSessionCookie || Boolean(secFetchSite)) {
      reportSecurityEvent({
        category: "csrf_403",
        detail: `缺少 Origin 头拒绝：${req.method} ${req.path}`,
      });
      res.status(403).json({
        error: "CSRF 安全拦截：携带会话凭据或浏览器上下文的变更请求缺少 Origin 头。",
        code: "CSRF_ORIGIN_REQUIRED",
      });
      return;
    }
  }

  // 5. Enforce custom CSRF header when session cookie or browser Origin is present
  const hasSessionCookie = extractCookiePresence(req.headers.cookie);
  if (hasSessionCookie || rawOrigin !== undefined) {
    const customHdr = req.headers[CSRF_CUSTOM_HEADER_NAME];
    if (customHdr !== CSRF_CUSTOM_HEADER_VALUE) {
      reportSecurityEvent({
        category: "csrf_403",
        detail: `缺少 X-Requested-With 拒绝：${req.method} ${req.path}`,
      });
      res.status(403).json({
        error: "CSRF 安全拦截：缺少有效的自定义防跨站请求头。",
        code: "CSRF_HEADER_REQUIRED",
      });
      return;
    }
  }

  next();
}
