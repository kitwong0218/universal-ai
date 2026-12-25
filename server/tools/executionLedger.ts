import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { ExternalApiResult } from "./externalApi.ts";

export type ToolSideEffect = "read" | "write";
export type LedgerStatus = "pending" | "succeeded" | "failed" | "uncertain_side_effect";

export interface ExecutionLedgerRecord {
  idempotencyKey: string;
  sessionId: string;
  workflowId: string;
  taskId: string;
  toolName: string;
  sideEffect: ToolSideEffect;
  method: string;
  url: string;
  status: LedgerStatus;
  executionAttempt: number;
  cachedResult?: ExternalApiResult;
  lastError?: string;
  pendingLeaseExpiresAt?: number;
  createdAt: number;
  updatedAt: number;
  expiresAt: number;
}

export interface AcquireWriteSlotResult {
  action:
    | "proceed"
    | "return_cached"
    | "conflict_pending"
    | "blocked_uncertain"
    | "blocked_ledger_unavailable";
  idempotencyKey: string;
  record?: ExecutionLedgerRecord;
  error?: string;
}

export type LedgerHealthState =
  | "ok"
  | "corrupt"
  | "symlink_rejected"
  | "non_file_rejected"
  | "persist_failed"
  | "integrity_failed"
  | "key_missing"
  | "key_invalid";

export interface LedgerHmacEnvelopeV2 {
  schemaVersion: 2;
  keyId: string;
  updatedAt: number;
  recordCount: number;
  records: ExecutionLedgerRecord[];
  integrityMac: string;
}

export interface LedgerKeyringConfig {
  activeKeyId: string;
  activeSecret: string;
  previousSecrets: Map<string, string>;
}

export interface SideEffectExecutionTrace {
  toolName: string;
  method: string;
  sideEffect: ToolSideEffect;
  idempotencyKey: string;
  status: LedgerStatus | "not_applicable";
  replayedFromCache?: boolean;
  requiresUserConfirmation?: boolean;
  timestamp: string;
}

export const LEDGER_TTL_MS = 2 * 60 * 60 * 1000; // 2 hours
export const PENDING_LEASE_TIMEOUT_MS = 15_000; // 15 seconds (exceeds 8s HTTP request timeout)
export const MAX_LEDGER_ENTRIES = 2000;
export const MAX_LEDGER_FILE_BYTES = 16 * 1024 * 1024; // 16 MB safety limit
export const MIN_LEDGER_HMAC_SECRET_LENGTH = 32;

const DANGEROUS_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const VALID_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);
const VALID_KEY_ID_RE = /^[a-zA-Z0-9._-]{1,48}$/;
const HEX_SHA256_RE = /^[a-f0-9]{64}$/i;
const IDEMPOTENCY_SCOPE_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9._:@/-]{0,127}$/;

export const FORBIDDEN_IDEMPOTENCY_PLACEHOLDERS = new Set([
  "default-session",
  "default",
  "default-task",
  "direct-tool",
  "manual-call",
  "unknown",
  "none",
  "null",
  "undefined",
  "n/a",
]);

export interface IdempotencyScopeValidationResult {
  ok: true;
  value: string;
}

export interface IdempotencyScopeValidationError {
  ok: false;
  code: "IDEMPOTENCY_CONTEXT_INVALID";
  error: string;
}

export function validateIdempotencyScopeField(
  fieldName: "sessionId" | "workflowId" | "taskId" | "toolName",
  raw: unknown,
  maxLength: number
): IdempotencyScopeValidationResult | IdempotencyScopeValidationError {
  if (typeof raw !== "string") {
    return {
      ok: false,
      code: "IDEMPOTENCY_CONTEXT_INVALID",
      error: `IDEMPOTENCY_CONTEXT_INVALID: 缺少有效的 ${fieldName} 字段，禁止使用默认值回退。`,
    };
  }
  if (raw.length === 0 || raw.trim().length === 0) {
    return {
      ok: false,
      code: "IDEMPOTENCY_CONTEXT_INVALID",
      error: `IDEMPOTENCY_CONTEXT_INVALID: ${fieldName} 不能为空白，禁止使用默认值回退。`,
    };
  }
  if (raw !== raw.trim() || /[\x00-\x1f\x7f\s]/.test(raw)) {
    return {
      ok: false,
      code: "IDEMPOTENCY_CONTEXT_INVALID",
      error: `IDEMPOTENCY_CONTEXT_INVALID: ${fieldName} 包含非法空白或控制字符。`,
    };
  }
  if (raw.length > maxLength) {
    return {
      ok: false,
      code: "IDEMPOTENCY_CONTEXT_INVALID",
      error: `IDEMPOTENCY_CONTEXT_INVALID: ${fieldName} 长度超出限制（最大 ${maxLength}）。`,
    };
  }
  if (!IDEMPOTENCY_SCOPE_ID_RE.test(raw)) {
    return {
      ok: false,
      code: "IDEMPOTENCY_CONTEXT_INVALID",
      error: `IDEMPOTENCY_CONTEXT_INVALID: ${fieldName} 格式非法，仅允许安全标识符字符。`,
    };
  }
  if (FORBIDDEN_IDEMPOTENCY_PLACEHOLDERS.has(raw.toLowerCase())) {
    return {
      ok: false,
      code: "IDEMPOTENCY_CONTEXT_INVALID",
      error: `IDEMPOTENCY_CONTEXT_INVALID: 禁止使用占位默认值 "${raw}" 作为 ${fieldName}。`,
    };
  }
  return { ok: true, value: raw };
}

export function assertValidIdempotencyScope(params: {
  sessionId: unknown;
  workflowId: unknown;
  taskId: unknown;
  toolName: unknown;
}): { sessionId: string; workflowId: string; taskId: string; toolName: string } {
  const s = validateIdempotencyScopeField("sessionId", params.sessionId, 128);
  if (!s.ok) throw new Error(s.error);
  const w = validateIdempotencyScopeField("workflowId", params.workflowId, 64);
  if (!w.ok) throw new Error(w.error);
  const t = validateIdempotencyScopeField("taskId", params.taskId, 64);
  if (!t.ok) throw new Error(t.error);
  const n = validateIdempotencyScopeField("toolName", params.toolName, 80);
  if (!n.ok) throw new Error(n.error);
  return {
    sessionId: s.value,
    workflowId: w.value,
    taskId: t.value,
    toolName: n.value,
  };
}

// Single in-memory dev/test key when NODE_ENV !== "production" and LEDGER_HMAC_SECRET is unset.
// Never persisted to disk; production strictly fails closed without LEDGER_HMAC_SECRET.
let devEphemeralLedgerKey: string | null = null;
let devEphemeralKeyWarned = false;

export function isSecretEqual(a: string, b: string): boolean {
  const hashA = crypto.createHash("sha256").update(a, "utf-8").digest();
  const hashB = crypto.createHash("sha256").update(b, "utf-8").digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

export function validateLedgerHmacSecret(rawSecret: string): string | null {
  const secret = rawSecret.trim();
  if (secret.length < MIN_LEDGER_HMAC_SECRET_LENGTH) {
    return `LEDGER_HMAC_SECRET 强度不足：当前长度 ${secret.length}，至少需要 ${MIN_LEDGER_HMAC_SECRET_LENGTH} 字符。`;
  }
  const uniqueChars = new Set(secret).size;
  if (uniqueChars < 8) {
    return `LEDGER_HMAC_SECRET 熵值过低（仅含 ${uniqueChars} 个不同字符），请使用高随机度密钥。`;
  }
  return null;
}

function sanitizeKeyId(raw: string | undefined): string {
  const trimmed = (raw ?? "").trim();
  return VALID_KEY_ID_RE.test(trimmed) ? trimmed : "k1";
}

function parsePreviousSecrets(raw: string | Record<string, string> | undefined): Map<string, string> {
  const map = new Map<string, string>();
  if (!raw) return map;
  if (typeof raw === "object") {
    for (const [k, v] of Object.entries(raw)) {
      if (VALID_KEY_ID_RE.test(k) && typeof v === "string" && !validateLedgerHmacSecret(v)) {
        map.set(k, v.trim());
      }
    }
    return map;
  }
  const text = raw.trim();
  if (!text) return map;
  if (text.startsWith("{")) {
    try {
      const parsed = JSON.parse(text);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        for (const [k, v] of Object.entries(parsed)) {
          if (VALID_KEY_ID_RE.test(k) && typeof v === "string" && !validateLedgerHmacSecret(v)) {
            map.set(k, v.trim());
          }
        }
      }
    } catch {
      // Ignore malformed optional previous keyring JSON
    }
    return map;
  }
  // Comma-separated "keyId:secret,keyId2:secret2" or bare secret entries
  const parts = text.split(",").map((s) => s.trim()).filter(Boolean);
  for (let i = 0; i < parts.length; i += 1) {
    const entry = parts[i];
    const sepIdx = entry.indexOf(":");
    if (sepIdx > 0) {
      const id = entry.slice(0, sepIdx).trim();
      const sec = entry.slice(sepIdx + 1).trim();
      if (VALID_KEY_ID_RE.test(id) && !validateLedgerHmacSecret(sec)) {
        map.set(id, sec);
      }
    } else if (!validateLedgerHmacSecret(entry)) {
      map.set(`__legacy_${i}`, entry);
    }
  }
  return map;
}

export function resolveLedgerKeyring(options?: {
  hmacSecret?: string | null;
  hmacKeyId?: string;
  previousHmacSecrets?: string | Record<string, string>;
  sessionSecret?: string;
  writeAuthSecret?: string;
  isProduction?: boolean;
}):
  | { ok: true; keyring: LedgerKeyringConfig }
  | { ok: false; state: "key_missing" | "key_invalid"; error: string } {
  const isProduction = options?.isProduction ?? process.env.NODE_ENV === "production";
  const activeKeyId = sanitizeKeyId(options?.hmacKeyId ?? process.env.LEDGER_HMAC_KEY_ID);
  const previousSecrets = parsePreviousSecrets(
    options?.previousHmacSecrets ?? process.env.LEDGER_HMAC_PREVIOUS_SECRETS
  );

  const sessionSecret = (
    options !== undefined && "sessionSecret" in options
      ? (options.sessionSecret ?? "")
      : (process.env.SESSION_SECRET ?? "")
  ).trim();
  const writeAuthSecret = (
    options !== undefined && "writeAuthSecret" in options
      ? (options.writeAuthSecret ?? "")
      : (process.env.WRITE_AUTH_HMAC_SECRET ?? "")
  ).trim();

  const checkKeySeparation = (candidate: string, label: string): string | null => {
    if (sessionSecret && isSecretEqual(candidate, sessionSecret)) {
      return `LEDGER_KEY_REUSE_FORBIDDEN: ${label} 不得与 SESSION_SECRET 相同；必须配置独立服务端密钥以遵循密钥分离原则（fail-closed）。`;
    }
    if (writeAuthSecret && isSecretEqual(candidate, writeAuthSecret)) {
      return `LEDGER_KEY_REUSE_FORBIDDEN: ${label} 不得与 WRITE_AUTH_HMAC_SECRET 相同；必须配置独立服务端密钥以遵循密钥分离原则（fail-closed）。`;
    }
    return null;
  };

  for (const [prevId, prevSecret] of previousSecrets.entries()) {
    const prevReuseErr = checkKeySeparation(prevSecret, `LEDGER_HMAC_PREVIOUS_SECRETS[${prevId}]`);
    if (prevReuseErr) {
      return { ok: false, state: "key_invalid", error: prevReuseErr };
    }
  }

  const explicitProvided = options !== undefined && "hmacSecret" in options;
  const rawSecret = explicitProvided
    ? (options.hmacSecret ?? "").trim()
    : (process.env.LEDGER_HMAC_SECRET ?? "").trim();

  if (rawSecret) {
    const strengthErr = validateLedgerHmacSecret(rawSecret);
    if (strengthErr) {
      return { ok: false, state: "key_invalid", error: `LEDGER_KEY_INVALID: ${strengthErr}` };
    }
    const reuseErr = checkKeySeparation(rawSecret, "LEDGER_HMAC_SECRET");
    if (reuseErr) {
      return { ok: false, state: "key_invalid", error: reuseErr };
    }
    return { ok: true, keyring: { activeKeyId, activeSecret: rawSecret, previousSecrets } };
  }

  // Strictly fail-closed when production OR caller explicitly passed an empty/null secret
  if (isProduction || explicitProvided) {
    return {
      ok: false,
      state: "key_missing",
      error:
        "LEDGER_KEY_MISSING: 未配置独立服务端 LEDGER_HMAC_SECRET（生产环境或显式空密钥配置禁止静默回退），已按 fail-closed 阻断写操作。",
    };
  }

  if (!devEphemeralLedgerKey) {
    devEphemeralLedgerKey = crypto.randomBytes(32).toString("hex");
  }
  if (!devEphemeralKeyWarned) {
    devEphemeralKeyWarned = true;
    console.warn(
      "[ledger-warning] 非生产环境未设置 LEDGER_HMAC_SECRET，已生成仅限本进程生命周期的随机内存密钥；生产环境必须配置固定高强度 LEDGER_HMAC_SECRET。"
    );
  }
  return {
    ok: true,
    keyring: { activeKeyId, activeSecret: devEphemeralLedgerKey, previousSecrets },
  };
}

/**
 * Recursively canonicalizes arbitrary JSON-like values with sorted object keys
 * so logically identical arguments produce identical SHA-256 idempotency keys.
 * Protects against circular references, -0 variance, BigInt, Date, and dangerous keys.
 */
export function canonicalizeJson(value: unknown, seen = new WeakSet<object>()): string {
  if (value === null || value === undefined) return "null";
  if (typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isFinite(value)) return "null";
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (typeof value === "bigint") {
    return JSON.stringify(`bigint:${value.toString()}`);
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (value instanceof Date) {
    return JSON.stringify(Number.isFinite(value.getTime()) ? value.toISOString() : "invalid-date");
  }
  if (typeof value === "object") {
    if (seen.has(value)) {
      throw new Error("LEDGER_CANONICALIZE_CIRCULAR: 幂等参数包含循环引用，已拒绝计算幂等键。");
    }
    seen.add(value);
    try {
      if (Array.isArray(value)) {
        return `[${value.map((item) => canonicalizeJson(item, seen)).join(",")}]`;
      }
      if (value instanceof Set) {
        const items = Array.from(value).map((item) => canonicalizeJson(item, seen)).sort();
        return `{"$set":[${items.join(",")}]}`;
      }
      if (value instanceof Map) {
        const entries = Array.from(value.entries())
          .map(([k, v]) => `${canonicalizeJson(k, seen)}:${canonicalizeJson(v, seen)}`)
          .sort();
        return `{"$map":{${entries.join(",")}}}`;
      }
      const obj = value as Record<string, unknown>;
      const keys = Object.keys(obj)
        .filter((k) => !DANGEROUS_KEYS.has(k) && obj[k] !== undefined)
        .sort();
      return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(obj[k], seen)}`).join(",")}}`;
    } finally {
      seen.delete(value);
    }
  }
  return JSON.stringify(String(value));
}

/**
 * Generates a deterministic SHA-256 idempotency key scoped by session, workflow, task,
 * tool name, HTTP method, URL, and canonicalized arguments.
 */
export function generateIdempotencyKey(params: {
  sessionId: string;
  workflowId: string;
  taskId: string;
  toolName: string;
  method: string;
  url: string;
  args: unknown;
}): string {
  const scope = assertValidIdempotencyScope({
    sessionId: params.sessionId,
    workflowId: params.workflowId,
    taskId: params.taskId,
    toolName: params.toolName,
  });
  const canonicalPayload = canonicalizeJson({
    v: 1,
    sessionId: scope.sessionId,
    workflowId: scope.workflowId,
    taskId: scope.taskId,
    toolName: scope.toolName,
    method: params.method.toUpperCase(),
    url: params.url,
    args: params.args ?? null,
  });
  return crypto.createHash("sha256").update(canonicalPayload, "utf-8").digest("hex");
}

export function computeLedgerEnvelopeMac(
  secret: string,
  envelope: {
    schemaVersion: 2;
    keyId: string;
    updatedAt: number;
    recordCount: number;
    records: unknown[];
  }
): string {
  const canonical = canonicalizeJson({
    schemaVersion: envelope.schemaVersion,
    keyId: envelope.keyId,
    updatedAt: envelope.updatedAt,
    recordCount: envelope.recordCount,
    records: envelope.records,
  });
  return crypto.createHmac("sha256", secret).update(canonical, "utf-8").digest("hex");
}

function timingSafeHexEqual(a: string, b: string): boolean {
  if (!HEX_SHA256_RE.test(a) || !HEX_SHA256_RE.test(b)) return false;
  const bufA = Buffer.from(a.toLowerCase(), "hex");
  const bufB = Buffer.from(b.toLowerCase(), "hex");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function verifyLedgerEnvelopeMac(
  keyring: LedgerKeyringConfig,
  envelope: {
    schemaVersion: 2;
    keyId: string;
    updatedAt: number;
    recordCount: number;
    records: unknown[];
    integrityMac: string;
  }
): { valid: boolean; rotatedFromPrevious: boolean; matchedKeyId?: string } {
  if (!HEX_SHA256_RE.test(envelope.integrityMac)) {
    return { valid: false, rotatedFromPrevious: false };
  }

  // Primary active key check (preferred when keyId matches)
  if (envelope.keyId === keyring.activeKeyId) {
    const expected = computeLedgerEnvelopeMac(keyring.activeSecret, envelope);
    if (timingSafeHexEqual(expected, envelope.integrityMac)) {
      return { valid: true, rotatedFromPrevious: false, matchedKeyId: keyring.activeKeyId };
    }
  }

  // Check matching previous keyId first for zero-downtime key rotation
  const prevMatch = keyring.previousSecrets.get(envelope.keyId);
  if (prevMatch) {
    const expected = computeLedgerEnvelopeMac(prevMatch, envelope);
    if (timingSafeHexEqual(expected, envelope.integrityMac)) {
      return { valid: true, rotatedFromPrevious: true, matchedKeyId: envelope.keyId };
    }
  }

  // Fallback check against legacy bare previous secrets (no explicit keyId)
  for (const [prevId, prevSecret] of keyring.previousSecrets.entries()) {
    if (!prevId.startsWith("__legacy_")) continue;
    const expected = computeLedgerEnvelopeMac(prevSecret, envelope);
    if (timingSafeHexEqual(expected, envelope.integrityMac)) {
      return { valid: true, rotatedFromPrevious: true, matchedKeyId: prevId };
    }
  }

  return { valid: false, rotatedFromPrevious: false };
}

const VALID_LEDGER_STATUSES = new Set<LedgerStatus>([
  "pending",
  "succeeded",
  "failed",
  "uncertain_side_effect",
]);

function resolveDefaultLedgerPath(): string {
  const configured = process.env.LOCAL_DATA_DIR?.trim();
  const base = configured ? path.resolve(configured) : path.resolve(process.cwd(), "data");
  return path.join(base, "execution_ledger.json");
}

export class ExecutionLedger {
  private readonly records = new Map<string, ExecutionLedgerRecord>();
  private readonly ttlMs: number;
  private readonly pendingTimeoutMs: number;
  private readonly maxEntries: number;
  private readonly cleanupTimer: NodeJS.Timeout;
  private readonly fixedPersistPath: string | null | undefined;
  private readonly useEnvDataDir: boolean;
  private readonly keyringOptions?: {
    hmacSecret?: string | null;
    hmacKeyId?: string;
    previousHmacSecrets?: string | Record<string, string>;
    sessionSecret?: string;
    writeAuthSecret?: string;
    isProduction?: boolean;
  };
  private readonly allowUnsignedV1Migration?: boolean;
  private activeKeyId = "k1";
  private loadedForPath = "";
  private healthState: LedgerHealthState = "ok";
  private healthError: string | undefined;

  constructor(options?: {
    ttlMs?: number;
    pendingTimeoutMs?: number;
    maxEntries?: number;
    persistPath?: string | null;
    useEnvDataDir?: boolean;
    hmacSecret?: string | null;
    hmacKeyId?: string;
    previousHmacSecrets?: string | Record<string, string>;
    sessionSecret?: string;
    writeAuthSecret?: string;
    isProduction?: boolean;
    allowUnsignedV1Migration?: boolean;
  }) {
    this.ttlMs = options?.ttlMs ?? LEDGER_TTL_MS;
    this.pendingTimeoutMs = options?.pendingTimeoutMs ?? PENDING_LEASE_TIMEOUT_MS;
    this.maxEntries = options?.maxEntries ?? MAX_LEDGER_ENTRIES;
    this.fixedPersistPath = options?.persistPath;
    this.useEnvDataDir = Boolean(options?.useEnvDataDir);
    if (
      options &&
      ("hmacSecret" in options ||
        "hmacKeyId" in options ||
        "previousHmacSecrets" in options ||
        "sessionSecret" in options ||
        "writeAuthSecret" in options ||
        "isProduction" in options)
    ) {
      this.keyringOptions = {
        ...("hmacSecret" in options ? { hmacSecret: options.hmacSecret } : {}),
        ...(options.hmacKeyId !== undefined ? { hmacKeyId: options.hmacKeyId } : {}),
        ...(options.previousHmacSecrets !== undefined
          ? { previousHmacSecrets: options.previousHmacSecrets }
          : {}),
        ...("sessionSecret" in options ? { sessionSecret: options.sessionSecret } : {}),
        ...("writeAuthSecret" in options ? { writeAuthSecret: options.writeAuthSecret } : {}),
        ...(options.isProduction !== undefined ? { isProduction: options.isProduction } : {}),
      };
    }
    this.allowUnsignedV1Migration = options?.allowUnsignedV1Migration;

    this.cleanupTimer = setInterval(() => {
      try {
        this.purgeExpiredAndRecoverPending();
      } catch {
        // Health state is recorded on persistence failure
      }
    }, 60_000);
    this.cleanupTimer.unref?.();
  }

  getHealthStatus(): {
    healthy: boolean;
    state: LedgerHealthState;
    schemaVersion: 2;
    keyId: string;
    error?: string;
  } {
    return {
      healthy: this.healthState === "ok",
      state: this.healthState,
      schemaVersion: 2,
      keyId: this.activeKeyId,
      ...(this.healthError ? { error: this.healthError } : {}),
    };
  }

  private getPersistPath(): string | null {
    if (this.fixedPersistPath !== undefined) return this.fixedPersistPath;
    if (this.useEnvDataDir) return resolveDefaultLedgerPath();
    return null;
  }

  private setUnhealthy(state: LedgerHealthState, message: string): void {
    this.healthState = state;
    this.healthError = message;
  }

  private getKeyringOrSetUnhealthy(): LedgerKeyringConfig | null {
    const resolved = resolveLedgerKeyring(this.keyringOptions);
    if (!resolved.ok) {
      this.setUnhealthy(resolved.state, resolved.error);
      return null;
    }
    this.activeKeyId = resolved.keyring.activeKeyId;
    return resolved.keyring;
  }

  /**
   * Loads and cryptographically verifies the persisted execution ledger envelope (schemaVersion 2).
   *
   * Security note:
   * - HMAC-SHA256 protects against local record/field tampering, fake keys, and record truncation.
   * - It does NOT prevent whole-file rollback to an older validly-signed snapshot, nor does it provide
   *   multi-instance distributed locking. Use PostgreSQL/Redis with monotonic constraints for multi-instance prod.
   */
  private ensureLoaded(nowMs = Date.now()): void {
    const filePath = this.getPersistPath();
    if (!filePath) return;
    if (this.loadedForPath === filePath) return;
    this.loadedForPath = filePath;
    this.records.clear();
    this.healthState = "ok";
    this.healthError = undefined;

    const keyring = this.getKeyringOrSetUnhealthy();
    if (!keyring) return;

    let st: fs.Stats;
    try {
      st = fs.lstatSync(filePath);
    } catch (err: any) {
      if (err?.code === "ENOENT") return;
      this.setUnhealthy(
        "corrupt",
        `LEDGER_STAT_FAILED: 无法检查幂等账本文件状态（${err?.message || String(err)}），已按 fail-closed 拦截写操作。`
      );
      return;
    }

    if (st.isSymbolicLink()) {
      this.setUnhealthy(
        "symlink_rejected",
        "LEDGER_SYMLINK_REJECTED: 检测到幂等账本路径为符号链接，已按 fail-closed 拒绝加载并阻断写操作。"
      );
      return;
    }

    if (!st.isFile()) {
      this.setUnhealthy(
        "non_file_rejected",
        "LEDGER_NON_FILE_REJECTED: 检测到幂等账本路径非普通文件（如目录或管道），已按 fail-closed 拒绝加载并阻断写操作。"
      );
      return;
    }

    if (st.size > MAX_LEDGER_FILE_BYTES) {
      this.setUnhealthy(
        "corrupt",
        `LEDGER_TOO_LARGE: 幂等账本文件超出安全大小上限（${st.size} > ${MAX_LEDGER_FILE_BYTES} 字节），已按 fail-closed 阻断写操作。`
      );
      return;
    }

    let parsed: unknown;
    try {
      const rawContent = fs.readFileSync(filePath, "utf-8");
      parsed = JSON.parse(rawContent);
    } catch (err: any) {
      this.setUnhealthy(
        "corrupt",
        `LEDGER_CORRUPT: 幂等账本文件损坏或 JSON 无法解析（${err?.message || String(err)}），已按 fail-closed 阻断写操作。`
      );
      return;
    }

    let list: unknown[];
    let needsResign = false;
    const allowV1Migration =
      this.allowUnsignedV1Migration ?? process.env.LEDGER_ALLOW_UNSIGNED_V1_MIGRATION === "1";

    if (
      parsed !== null &&
      typeof parsed === "object" &&
      !Array.isArray(parsed) &&
      (parsed as { schemaVersion?: unknown }).schemaVersion === 2
    ) {
      const env = parsed as Record<string, unknown>;
      const keyId = typeof env.keyId === "string" ? env.keyId.trim() : "";
      const updatedAt = Number(env.updatedAt);
      const recordCount = Number(env.recordCount);
      const integrityMac = typeof env.integrityMac === "string" ? env.integrityMac.trim() : "";
      const rawRecords = env.records;

      if (
        !VALID_KEY_ID_RE.test(keyId) ||
        !Number.isFinite(updatedAt) ||
        !Number.isInteger(recordCount) ||
        recordCount < 0 ||
        !Array.isArray(rawRecords) ||
        recordCount !== rawRecords.length ||
        !HEX_SHA256_RE.test(integrityMac)
      ) {
        this.setUnhealthy(
          "integrity_failed",
          "LEDGER_INTEGRITY_FAILED: v2 账本信封结构或记录计数校验失败（疑似篡改或截断），已按 fail-closed 阻断写操作。"
        );
        return;
      }

      const verified = verifyLedgerEnvelopeMac(keyring, {
        schemaVersion: 2,
        keyId,
        updatedAt,
        recordCount,
        records: rawRecords,
        integrityMac,
      });
      if (!verified.valid) {
        this.setUnhealthy(
          "integrity_failed",
          `LEDGER_INTEGRITY_FAILED: 幂等账本 HMAC-SHA256 完整性验签失败（keyId=${keyId}，可能已被篡改或密钥不匹配），已按 fail-closed 阻断写操作。`
        );
        return;
      }
      if (verified.rotatedFromPrevious) {
        needsResign = true;
        console.info(
          `[ledger-rotation] 已通过旧密钥 (${verified.matchedKeyId}) 验证账本完整性，将使用当前密钥 (${keyring.activeKeyId}) 重新签名升级。`
        );
      }
      list = rawRecords;
    } else if (
      Array.isArray(parsed) ||
      (parsed !== null &&
        typeof parsed === "object" &&
        !Array.isArray(parsed) &&
        Array.isArray((parsed as { records?: unknown[] }).records) &&
        ((parsed as { schemaVersion?: unknown }).schemaVersion === undefined ||
          (parsed as { schemaVersion?: unknown }).schemaVersion === 1))
    ) {
      if (!allowV1Migration) {
        this.setUnhealthy(
          "integrity_failed",
          "LEDGER_UNSIGNED_V1_REJECTED: 检测到未签名的旧版 v1 幂等账本，默认拒绝静默信任；请先完成人工核对并显式设置 LEDGER_ALLOW_UNSIGNED_V1_MIGRATION=1 进行一次性迁移签发 v2。"
        );
        return;
      }
      list = Array.isArray(parsed) ? parsed : (parsed as { records: unknown[] }).records;
      needsResign = true;
      console.warn(
        "[ledger-migration] LEDGER_ALLOW_UNSIGNED_V1_MIGRATION=1 已启用：正在将校验通过的旧版 v1 账本迁移为 HMAC-SHA256 签名的 schemaVersion 2。完成后请立即关闭该环境变量。"
      );
    } else {
      this.setUnhealthy(
        "corrupt",
        "LEDGER_SCHEMA_INVALID: 幂等账本顶层结构无效，已按 fail-closed 阻断写操作。"
      );
      return;
    }

    if (list.length > this.maxEntries) {
      this.setUnhealthy(
        "corrupt",
        `LEDGER_RECORD_OVERFLOW: 幂等账本记录数超出上限（${list.length} > ${this.maxEntries}），已按 fail-closed 阻断写操作。`
      );
      return;
    }

    let recoveredOnLoad = false;
    const seenKeys = new Set<string>();
    for (const raw of list) {
      if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
        this.records.clear();
        this.setUnhealthy(
          "corrupt",
          "LEDGER_RECORD_INVALID: 幂等账本存在非对象记录，已按 fail-closed 阻断写操作。"
        );
        return;
      }
      const r = raw as Record<string, unknown>;
      const key = typeof r.idempotencyKey === "string" ? r.idempotencyKey.trim() : "";
      if (!key || DANGEROUS_KEYS.has(key) || !/^[a-f0-9]{32,128}$/i.test(key) || seenKeys.has(key)) {
        this.records.clear();
        this.setUnhealthy(
          "corrupt",
          "LEDGER_KEY_INVALID: 幂等账本包含非法或重复幂等键，已按 fail-closed 阻断写操作。"
        );
        return;
      }
      const status = String(r.status ?? "") as LedgerStatus;
      const method = typeof r.method === "string" ? r.method.toUpperCase() : "";
      const expiresAt = Number(r.expiresAt);
      const createdAt = Number(r.createdAt);
      const updatedAt = Number(r.updatedAt);
      const executionAttempt = Number(r.executionAttempt);
      const urlValid = typeof r.url === "string" && r.url.length <= 2048;

      if (
        !VALID_LEDGER_STATUSES.has(status) ||
        !VALID_METHODS.has(method) ||
        !Number.isFinite(expiresAt) ||
        !Number.isFinite(createdAt) ||
        !Number.isFinite(updatedAt) ||
        !Number.isInteger(executionAttempt) ||
        executionAttempt < 1 ||
        !urlValid ||
        (r.sideEffect !== undefined && r.sideEffect !== "write")
      ) {
        this.records.clear();
        this.setUnhealthy(
          "corrupt",
          "LEDGER_RECORD_SCHEMA_INVALID: 幂等账本记录字段校验失败（疑似损坏或篡改），已按 fail-closed 阻断写操作。"
        );
        return;
      }
      seenKeys.add(key);

      if (expiresAt <= nowMs) continue;

      if (
        status === "succeeded" &&
        (!r.cachedResult || typeof r.cachedResult !== "object" || Array.isArray(r.cachedResult))
      ) {
        this.records.clear();
        this.setUnhealthy(
          "corrupt",
          "LEDGER_CACHED_RESULT_INVALID: succeeded 记录缺少有效 cachedResult，已按 fail-closed 阻断写操作。"
        );
        return;
      }

      // Crash safety: any persisted "pending" entry from a previous process MUST become uncertain_side_effect
      const safeStatus: LedgerStatus = status === "pending" ? "uncertain_side_effect" : status;
      if (status === "pending") recoveredOnLoad = true;

      let validatedScope: { sessionId: string; workflowId: string; taskId: string; toolName: string };
      try {
        validatedScope = assertValidIdempotencyScope({
          sessionId: r.sessionId,
          workflowId: r.workflowId,
          taskId: r.taskId,
          toolName: r.toolName,
        });
      } catch (scopeErr: any) {
        this.records.clear();
        this.setUnhealthy(
          "corrupt",
          `LEDGER_RECORD_SCOPE_INVALID: 幂等账本记录作用域字段无效或为禁止占位值（${scopeErr?.message || String(scopeErr)}），已按 fail-closed 阻断写操作。`
        );
        return;
      }

      this.records.set(key, {
        idempotencyKey: key,
        sessionId: validatedScope.sessionId,
        workflowId: validatedScope.workflowId,
        taskId: validatedScope.taskId,
        toolName: validatedScope.toolName,
        sideEffect: "write",
        method,
        url: r.url as string,
        status: safeStatus,
        executionAttempt,
        cachedResult:
          safeStatus === "succeeded" ? (r.cachedResult as ExternalApiResult) : undefined,
        lastError:
          status === "pending"
            ? "服务重启前该写操作处于 pending 状态，无法确认是否已落地，已自动转为 uncertain_side_effect 防止重放。"
            : typeof r.lastError === "string"
              ? r.lastError.slice(0, 500)
              : undefined,
        createdAt,
        updatedAt,
        expiresAt,
      });
    }

    if (recoveredOnLoad || needsResign) {
      this.persistOrThrow();
    }
  }

  private persistOrThrow(): void {
    const filePath = this.getPersistPath();
    if (!filePath) return;

    const keyring = this.getKeyringOrSetUnhealthy();
    if (!keyring) {
      throw new Error(this.healthError || "LEDGER_KEY_MISSING");
    }

    let tmpPath = "";
    let fd: number | null = null;
    try {
      const dir = path.dirname(filePath);
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });

      try {
        const existingSt = fs.lstatSync(filePath);
        if (existingSt.isSymbolicLink()) {
          this.setUnhealthy(
            "symlink_rejected",
            "LEDGER_SYMLINK_REJECTED: 持久化目标为符号链接，已拒绝写入。"
          );
          throw new Error(this.healthError);
        }
        if (!existingSt.isFile()) {
          this.setUnhealthy(
            "non_file_rejected",
            "LEDGER_NON_FILE_REJECTED: 持久化目标非普通文件（如目录或管道），已拒绝写入。"
          );
          throw new Error(this.healthError);
        }
      } catch (statErr: any) {
        if (statErr?.code !== "ENOENT") {
          throw statErr;
        }
      }

      const recordsArray = Array.from(this.records.values());
      const envelopeBase = {
        schemaVersion: 2 as const,
        keyId: keyring.activeKeyId,
        updatedAt: Date.now(),
        recordCount: recordsArray.length,
        records: recordsArray,
      };
      const integrityMac = computeLedgerEnvelopeMac(keyring.activeSecret, envelopeBase);
      const payload: LedgerHmacEnvelopeV2 = {
        ...envelopeBase,
        integrityMac,
      };
      const serialized = JSON.stringify(payload, null, 2);
      tmpPath = `${filePath}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`;
      // Exclusive create prevents symlink pre-creation attacks on temp path
      fd = fs.openSync(tmpPath, "wx", 0o600);
      fs.writeFileSync(fd, serialized, "utf-8");
      fs.fsyncSync(fd);
      fs.closeSync(fd);
      fd = null;
      fs.renameSync(tmpPath, filePath);
      tmpPath = "";
      try {
        const dirFd = fs.openSync(dir, "r");
        try {
          fs.fsyncSync(dirFd);
        } finally {
          fs.closeSync(dirFd);
        }
      } catch {
        // Directory fsync may be unsupported on some virtual filesystems
      }
      if (this.healthState === "persist_failed") {
        this.healthState = "ok";
        this.healthError = undefined;
      }
    } catch (err: any) {
      if (fd !== null) {
        try { fs.closeSync(fd); } catch {}
      }
      if (tmpPath) {
        try { fs.unlinkSync(tmpPath); } catch {}
      }
      if (this.healthState === "ok") {
        this.setUnhealthy(
          "persist_failed",
          `LEDGER_PERSIST_FAILED: 幂等账本原子落盘失败（${err?.message || String(err)}），已按 fail-closed 阻断写操作。`
        );
      }
      throw new Error(this.healthError || "LEDGER_PERSIST_FAILED");
    }
  }

  reloadFromDiskForTests(nowMs = Date.now()): void {
    this.loadedForPath = "";
    this.ensureLoaded(nowMs);
  }

  size(): number {
    this.ensureLoaded();
    return this.records.size;
  }

  getRecord(idempotencyKey: string, nowMs = Date.now()): ExecutionLedgerRecord | undefined {
    this.ensureLoaded(nowMs);
    if (this.healthState !== "ok") return undefined;
    this.purgeExpiredAndRecoverPending(nowMs);
    return this.records.get(idempotencyKey);
  }

  clearForTests(): void {
    this.records.clear();
    this.healthState = "ok";
    this.healthError = undefined;
    const filePath = this.getPersistPath();
    this.loadedForPath = filePath ?? "";
    if (filePath) {
      try {
        const st = fs.lstatSync(filePath);
        if (st.isFile() || st.isSymbolicLink()) fs.unlinkSync(filePath);
      } catch {
        // Ignore cleanup failure
      }
    }
  }

  purgeExpiredAndRecoverPending(nowMs = Date.now()): { expiredCount: number; recoveredPendingCount: number } {
    let expiredCount = 0;
    let recoveredPendingCount = 0;

    for (const [key, rec] of this.records.entries()) {
      if (rec.expiresAt <= nowMs) {
        this.records.delete(key);
        expiredCount++;
        continue;
      }

      if (
        rec.status === "pending" &&
        typeof rec.pendingLeaseExpiresAt === "number" &&
        rec.pendingLeaseExpiresAt <= nowMs
      ) {
        rec.status = "uncertain_side_effect";
        rec.pendingLeaseExpiresAt = undefined;
        rec.updatedAt = nowMs;
        rec.lastError =
          "写操作处于 pending 状态超过租约超时时间，无法确认远端是否已执行，已转入 uncertain_side_effect 防止自动重放。";
        recoveredPendingCount++;
      }
    }

    if (expiredCount > 0 || recoveredPendingCount > 0) {
      this.persistOrThrow();
    }

    return { expiredCount, recoveredPendingCount };
  }

  private tryEvictOnlyFailed(): boolean {
    if (this.records.size < this.maxEntries) return true;

    // Security invariant: NEVER evict pending, uncertain_side_effect, or unexpired succeeded entries.
    const evictableFailed = Array.from(this.records.values())
      .filter((r) => r.status === "failed")
      .sort((a, b) => a.updatedAt - b.updatedAt);

    const needed = this.records.size - this.maxEntries + 1;
    if (evictableFailed.length < needed) {
      return false;
    }
    for (let i = 0; i < needed; i++) {
      this.records.delete(evictableFailed[i].idempotencyKey);
    }
    return true;
  }

  /**
   * Synchronously and atomically checks & acquires an execution slot for a write operation
   * BEFORE any async network I/O begins. Prevents concurrent duplicate execution and fails closed
   * if ledger storage is corrupt, symlinked, saturated, or unwritable.
   */
  acquireWriteSlot(params: {
    sessionId: string;
    workflowId: string;
    taskId: string;
    toolName: string;
    method: string;
    url: string;
    args: unknown;
    userConfirmedUncertainRetry?: boolean;
    nowMs?: number;
  }): AcquireWriteSlotResult {
    const nowMs = params.nowMs ?? Date.now();
    this.ensureLoaded(nowMs);

    if (this.healthState !== "ok") {
      return {
        action: "blocked_ledger_unavailable",
        idempotencyKey: "",
        error:
          this.healthError ||
          "LEDGER_UNAVAILABLE: 幂等账本不可用，已按 fail-closed 拒绝执行写操作。",
      };
    }

    try {
      this.purgeExpiredAndRecoverPending(nowMs);
    } catch (err: any) {
      return {
        action: "blocked_ledger_unavailable",
        idempotencyKey: "",
        error: err?.message || this.healthError || "LEDGER_PERSIST_FAILED",
      };
    }

    let idempotencyKey: string;
    try {
      idempotencyKey = generateIdempotencyKey({
        sessionId: params.sessionId,
        workflowId: params.workflowId,
        taskId: params.taskId,
        toolName: params.toolName,
        method: params.method,
        url: params.url,
        args: params.args,
      });
    } catch (err: any) {
      return {
        action: "blocked_ledger_unavailable",
        idempotencyKey: "",
        error: err?.message || "LEDGER_KEY_GENERATION_FAILED",
      };
    }

    const existing = this.records.get(idempotencyKey);
    if (existing) {
      if (existing.status === "succeeded") {
        return { action: "return_cached", idempotencyKey, record: existing };
      }
      if (existing.status === "pending") {
        return { action: "conflict_pending", idempotencyKey, record: existing };
      }
      if (existing.status === "uncertain_side_effect") {
        if (!params.userConfirmedUncertainRetry) {
          return { action: "blocked_uncertain", idempotencyKey, record: existing };
        }
        const prev: ExecutionLedgerRecord = { ...existing };
        existing.status = "pending";
        existing.executionAttempt += 1;
        existing.pendingLeaseExpiresAt = nowMs + this.pendingTimeoutMs;
        existing.updatedAt = nowMs;
        existing.lastError = undefined;
        try {
          this.persistOrThrow();
        } catch (err: any) {
          this.records.set(idempotencyKey, prev);
          return {
            action: "blocked_ledger_unavailable",
            idempotencyKey,
            error: err?.message || this.healthError || "LEDGER_PERSIST_FAILED",
          };
        }
        return { action: "proceed", idempotencyKey, record: existing };
      }
      // status === "failed" (confirmed pre-send failure): allow controlled transition back to pending
      const prev: ExecutionLedgerRecord = { ...existing };
      existing.status = "pending";
      existing.executionAttempt += 1;
      existing.pendingLeaseExpiresAt = nowMs + this.pendingTimeoutMs;
      existing.updatedAt = nowMs;
      existing.lastError = undefined;
      try {
        this.persistOrThrow();
      } catch (err: any) {
        this.records.set(idempotencyKey, prev);
        return {
          action: "blocked_ledger_unavailable",
          idempotencyKey,
          error: err?.message || this.healthError || "LEDGER_PERSIST_FAILED",
        };
      }
      return { action: "proceed", idempotencyKey, record: existing };
    }

    const evictedSnapshot = new Map(this.records);
    if (!this.tryEvictOnlyFailed()) {
      return {
        action: "blocked_ledger_unavailable",
        idempotencyKey,
        error:
          "LEDGER_CAPACITY_EXHAUSTED: 幂等账本已达容量上限且无 failed 记录可驱逐，已禁止驱逐 succeeded/uncertain_side_effect 并按 fail-closed 拦截新写操作。",
      };
    }

    const record: ExecutionLedgerRecord = {
      idempotencyKey,
      sessionId: params.sessionId,
      workflowId: params.workflowId,
      taskId: params.taskId,
      toolName: params.toolName,
      sideEffect: "write",
      method: params.method.toUpperCase(),
      url: params.url,
      status: "pending",
      executionAttempt: 1,
      pendingLeaseExpiresAt: nowMs + this.pendingTimeoutMs,
      createdAt: nowMs,
      updatedAt: nowMs,
      expiresAt: nowMs + this.ttlMs,
    };
    this.records.set(idempotencyKey, record);
    try {
      this.persistOrThrow();
    } catch (err: any) {
      this.records.clear();
      for (const [k, v] of evictedSnapshot.entries()) this.records.set(k, v);
      return {
        action: "blocked_ledger_unavailable",
        idempotencyKey,
        error: err?.message || this.healthError || "LEDGER_PERSIST_FAILED",
      };
    }
    return { action: "proceed", idempotencyKey, record };
  }

  markSucceeded(idempotencyKey: string, result: ExternalApiResult, nowMs = Date.now()): void {
    this.ensureLoaded(nowMs);
    const rec = this.records.get(idempotencyKey);
    if (!rec) return;
    const prev: ExecutionLedgerRecord = { ...rec };
    rec.status = "succeeded";
    rec.cachedResult = { ...result, idempotencyKey, ledgerStatus: "succeeded" };
    rec.pendingLeaseExpiresAt = undefined;
    rec.lastError = undefined;
    rec.updatedAt = nowMs;
    rec.expiresAt = nowMs + this.ttlMs;
    try {
      this.persistOrThrow();
    } catch (err) {
      this.records.set(idempotencyKey, prev);
      throw err;
    }
  }

  markFailed(idempotencyKey: string, errorMessage: string, nowMs = Date.now()): void {
    this.ensureLoaded(nowMs);
    const rec = this.records.get(idempotencyKey);
    if (!rec) return;
    const prev: ExecutionLedgerRecord = { ...rec };
    rec.status = "failed";
    rec.pendingLeaseExpiresAt = undefined;
    rec.lastError = errorMessage;
    rec.updatedAt = nowMs;
    rec.expiresAt = nowMs + this.ttlMs;
    try {
      this.persistOrThrow();
    } catch (err) {
      this.records.set(idempotencyKey, prev);
      throw err;
    }
  }

  markUncertain(idempotencyKey: string, errorMessage: string, nowMs = Date.now()): void {
    this.ensureLoaded(nowMs);
    const rec = this.records.get(idempotencyKey);
    if (!rec) return;
    const prev: ExecutionLedgerRecord = { ...rec };
    rec.status = "uncertain_side_effect";
    rec.pendingLeaseExpiresAt = undefined;
    rec.lastError = errorMessage;
    rec.updatedAt = nowMs;
    rec.expiresAt = nowMs + this.ttlMs;
    try {
      this.persistOrThrow();
    } catch (err) {
      this.records.set(idempotencyKey, prev);
      throw err;
    }
  }
}

export const executionLedger = new ExecutionLedger({ useEnvDataDir: true });
