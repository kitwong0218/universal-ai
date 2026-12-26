import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  assertValidIdempotencyScope,
  canonicalizeJson,
  generateIdempotencyKey,
  isSecretEqual,
  validateLedgerHmacSecret,
} from "./executionLedger.ts";

export type WriteAuthStatus = "pending" | "approved" | "consumed" | "revoked";

export interface WriteAuthorizationRecord {
  id: string;
  sessionId: string;
  workflowId: string;
  taskId: string;
  toolName: string;
  method: string;
  url: string;
  bodyHash: string;
  idempotencyKey: string;
  status: WriteAuthStatus;
  createdAt: number;
  expiresAt: number;
  approvedAt?: number;
  consumedAt?: number;
}

export type WriteAuthHealthState =
  | "ok"
  | "corrupt"
  | "symlink_rejected"
  | "non_file_rejected"
  | "persist_failed"
  | "integrity_failed"
  | "key_missing"
  | "key_invalid";

export interface WriteAuthEnvelopeV2 {
  schemaVersion: 2;
  keyId: string;
  updatedAt: number;
  recordCount: number;
  records: WriteAuthorizationRecord[];
  integrityMac: string;
}

export interface WriteAuthKeyringConfig {
  activeKeyId: string;
  activeSecret: string;
  previousSecrets: Map<string, string>;
}

export class WriteAuthorizationStoreError extends Error {
  readonly statusCode: number;
  readonly code: string;

  constructor(statusCode: number, code: string, message: string) {
    super(message);
    this.name = "WriteAuthorizationStoreError";
    this.statusCode = statusCode;
    this.code = code;
  }
}

export const WRITE_AUTH_TTL_MS = 5 * 60 * 1000;
export const MAX_WRITE_AUTH_RECORDS = 500;
export const MAX_WRITE_AUTH_FILE_BYTES = 4 * 1024 * 1024;
export const MIN_WRITE_AUTH_HMAC_SECRET_LENGTH = 32;

const VALID_ID_RE = /^wauth_[a-f0-9]{24}$/;
const HEX_SHA256_RE = /^[a-f0-9]{64}$/i;
const VALID_KEY_ID_RE = /^[a-zA-Z0-9._-]{1,48}$/;
const VALID_STATUSES = new Set<WriteAuthStatus>(["pending", "approved", "consumed", "revoked"]);
const VALID_WRITE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

let devEphemeralWriteAuthKey: string | null = null;
let devEphemeralWriteAuthWarned = false;

function getDefaultDataDir(): string {
  const configured = process.env.LOCAL_DATA_DIR?.trim();
  return configured ? path.resolve(configured) : path.resolve(process.cwd(), "data");
}

function getDefaultStorePath(): string {
  return path.join(getDefaultDataDir(), "write_authorizations.json");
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

export function resolveWriteAuthKeyring(options?: {
  hmacSecret?: string | null;
  hmacKeyId?: string;
  previousHmacSecrets?: string | Record<string, string>;
  sessionSecret?: string;
  ledgerSecret?: string;
  isProduction?: boolean;
}):
  | { ok: true; keyring: WriteAuthKeyringConfig }
  | { ok: false; state: "key_missing" | "key_invalid"; error: string } {
  const isProduction = options?.isProduction ?? process.env.NODE_ENV === "production";
  const activeKeyId = sanitizeKeyId(options?.hmacKeyId ?? process.env.WRITE_AUTH_HMAC_KEY_ID);
  const previousSecrets = parsePreviousSecrets(
    options?.previousHmacSecrets ?? process.env.WRITE_AUTH_HMAC_PREVIOUS_SECRETS
  );

  const sessionSecret = (
    options !== undefined && "sessionSecret" in options
      ? (options.sessionSecret ?? "")
      : (process.env.SESSION_SECRET ?? "")
  ).trim();
  const ledgerSecret = (
    options !== undefined && "ledgerSecret" in options
      ? (options.ledgerSecret ?? "")
      : (process.env.LEDGER_HMAC_SECRET ?? "")
  ).trim();

  const checkSeparation = (candidate: string, label: string): string | null => {
    if (sessionSecret && isSecretEqual(candidate, sessionSecret)) {
      return `WRITE_AUTH_KEY_REUSE_FORBIDDEN: ${label} 不得与 SESSION_SECRET 相同；必须使用独立服务端密钥（fail-closed）。`;
    }
    if (ledgerSecret && isSecretEqual(candidate, ledgerSecret)) {
      return `WRITE_AUTH_KEY_REUSE_FORBIDDEN: ${label} 不得与 LEDGER_HMAC_SECRET 相同；必须使用独立服务端密钥（fail-closed）。`;
    }
    return null;
  };

  for (const [prevId, prevSecret] of previousSecrets.entries()) {
    const reuseErr = checkSeparation(prevSecret, `WRITE_AUTH_HMAC_PREVIOUS_SECRETS[${prevId}]`);
    if (reuseErr) {
      return { ok: false, state: "key_invalid", error: reuseErr };
    }
  }

  const explicitProvided = options !== undefined && "hmacSecret" in options;
  const rawSecret = explicitProvided
    ? (options.hmacSecret ?? "").trim()
    : (process.env.WRITE_AUTH_HMAC_SECRET ?? "").trim();

  if (rawSecret) {
    if (rawSecret.length < MIN_WRITE_AUTH_HMAC_SECRET_LENGTH) {
      return {
        ok: false,
        state: "key_invalid",
        error: `WRITE_AUTH_KEY_INVALID: WRITE_AUTH_HMAC_SECRET 长度不足（当前 ${rawSecret.length}，至少需要 ${MIN_WRITE_AUTH_HMAC_SECRET_LENGTH} 字符）。`,
      };
    }
    const uniqueChars = new Set(rawSecret).size;
    if (uniqueChars < 8) {
      return {
        ok: false,
        state: "key_invalid",
        error: `WRITE_AUTH_KEY_INVALID: WRITE_AUTH_HMAC_SECRET 熵值过低（仅含 ${uniqueChars} 个不同字符）。`,
      };
    }
    const reuseErr = checkSeparation(rawSecret, "WRITE_AUTH_HMAC_SECRET");
    if (reuseErr) {
      return { ok: false, state: "key_invalid", error: reuseErr };
    }
    return { ok: true, keyring: { activeKeyId, activeSecret: rawSecret, previousSecrets } };
  }

  if (isProduction || explicitProvided) {
    return {
      ok: false,
      state: "key_missing",
      error:
        "WRITE_AUTH_KEY_MISSING: 未配置独立服务端 WRITE_AUTH_HMAC_SECRET（生产环境或显式空密钥配置禁止静默回退），已按 fail-closed 阻断一次性写授权。",
    };
  }

  if (!devEphemeralWriteAuthKey) {
    devEphemeralWriteAuthKey = crypto.randomBytes(32).toString("hex");
  }
  if (!devEphemeralWriteAuthWarned) {
    devEphemeralWriteAuthWarned = true;
    console.warn(
      "[write-auth-warning] 非生产环境未设置 WRITE_AUTH_HMAC_SECRET，已生成仅限本进程生命周期的随机内存密钥；生产环境必须配置固定高强度 WRITE_AUTH_HMAC_SECRET。"
    );
  }
  return {
    ok: true,
    keyring: { activeKeyId, activeSecret: devEphemeralWriteAuthKey, previousSecrets },
  };
}

export function computeWriteAuthEnvelopeMac(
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

function verifyWriteAuthEnvelopeMac(
  keyring: WriteAuthKeyringConfig,
  envelope: {
    schemaVersion: 2;
    keyId: string;
    updatedAt: number;
    recordCount: number;
    records: unknown[];
    integrityMac: string;
  }
): { valid: boolean; rotatedFromPrevious: boolean; matchedKeyId?: string } {
  const activeMac = computeWriteAuthEnvelopeMac(keyring.activeSecret, envelope);
  if (envelope.keyId === keyring.activeKeyId && timingSafeHexEqual(activeMac, envelope.integrityMac)) {
    return { valid: true, rotatedFromPrevious: false, matchedKeyId: keyring.activeKeyId };
  }

  const keyedPrev = keyring.previousSecrets.get(envelope.keyId);
  if (keyedPrev) {
    const mac = computeWriteAuthEnvelopeMac(keyedPrev, envelope);
    if (timingSafeHexEqual(mac, envelope.integrityMac)) {
      return { valid: true, rotatedFromPrevious: true, matchedKeyId: envelope.keyId };
    }
  }

  for (const [prevKeyId, prevSecret] of keyring.previousSecrets.entries()) {
    const mac = computeWriteAuthEnvelopeMac(prevSecret, envelope);
    if (timingSafeHexEqual(mac, envelope.integrityMac)) {
      return { valid: true, rotatedFromPrevious: true, matchedKeyId: prevKeyId };
    }
  }

  if (timingSafeHexEqual(activeMac, envelope.integrityMac)) {
    return { valid: true, rotatedFromPrevious: true, matchedKeyId: keyring.activeKeyId };
  }

  return { valid: false, rotatedFromPrevious: false };
}

function hashCanonicalBody(body: unknown): string {
  return crypto.createHash("sha256").update(canonicalizeJson(body ?? null), "utf-8").digest("hex");
}

export class WriteAuthorizationStore {
  private readonly records = new Map<string, WriteAuthorizationRecord>();
  private readonly maxRecords: number;
  private readonly fixedPersistPath: string | null | undefined;
  private readonly useEnvDataDir: boolean;
  private readonly keyringOptions?: {
    hmacSecret?: string | null;
    hmacKeyId?: string;
    previousHmacSecrets?: string | Record<string, string>;
    sessionSecret?: string;
    ledgerSecret?: string;
    isProduction?: boolean;
  };
  private readonly allowUnsignedV1Migration?: boolean;
  private activeKeyId = "k1";
  private loadedForPath = "";
  private healthState: WriteAuthHealthState = "ok";
  private healthError: string | undefined;

  constructor(options?: {
    maxRecords?: number;
    persistPath?: string | null;
    useEnvDataDir?: boolean;
    hmacSecret?: string | null;
    hmacKeyId?: string;
    previousHmacSecrets?: string | Record<string, string>;
    sessionSecret?: string;
    ledgerSecret?: string;
    isProduction?: boolean;
    allowUnsignedV1Migration?: boolean;
  }) {
    this.maxRecords = options?.maxRecords ?? MAX_WRITE_AUTH_RECORDS;
    this.fixedPersistPath = options?.persistPath;
    this.useEnvDataDir = Boolean(options?.useEnvDataDir);
    if (
      options &&
      ("hmacSecret" in options ||
        "hmacKeyId" in options ||
        "previousHmacSecrets" in options ||
        "sessionSecret" in options ||
        "ledgerSecret" in options ||
        "isProduction" in options)
    ) {
      this.keyringOptions = {
        ...("hmacSecret" in options ? { hmacSecret: options.hmacSecret } : {}),
        ...(options.hmacKeyId !== undefined ? { hmacKeyId: options.hmacKeyId } : {}),
        ...(options.previousHmacSecrets !== undefined
          ? { previousHmacSecrets: options.previousHmacSecrets }
          : {}),
        ...("sessionSecret" in options ? { sessionSecret: options.sessionSecret } : {}),
        ...("ledgerSecret" in options ? { ledgerSecret: options.ledgerSecret } : {}),
        ...(options.isProduction !== undefined ? { isProduction: options.isProduction } : {}),
      };
    }
    this.allowUnsignedV1Migration = options?.allowUnsignedV1Migration;
  }

  getHealthStatus(): {
    healthy: boolean;
    state: WriteAuthHealthState;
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
    if (this.useEnvDataDir) return getDefaultStorePath();
    return null;
  }

  private setUnhealthy(state: WriteAuthHealthState, message: string): void {
    this.healthState = state;
    this.healthError = message;
  }

  private getKeyringOrSetUnhealthy(): WriteAuthKeyringConfig | null {
    const resolved = resolveWriteAuthKeyring(this.keyringOptions);
    if (!resolved.ok) {
      this.setUnhealthy(resolved.state, resolved.error);
      return null;
    }
    this.activeKeyId = resolved.keyring.activeKeyId;
    return resolved.keyring;
  }

  private ensureLoaded(now = Date.now()): void {
    const filePath = this.getPersistPath();
    if (!filePath) {
      const keyring = this.getKeyringOrSetUnhealthy();
      if (!keyring) return;
      return;
    }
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
        `WRITE_AUTH_STAT_FAILED: 无法检查写授权存储文件状态（${err?.message || String(err)}），已按 fail-closed 拦截。`
      );
      return;
    }

    if (st.isSymbolicLink()) {
      this.setUnhealthy(
        "symlink_rejected",
        "WRITE_AUTH_SYMLINK_REJECTED: 检测到写授权文件路径为符号链接，已按 fail-closed 拒绝加载并阻断。"
      );
      return;
    }

    if (!st.isFile()) {
      this.setUnhealthy(
        "non_file_rejected",
        "WRITE_AUTH_NON_FILE_REJECTED: 检测到写授权路径非普通文件（如目录或管道），已按 fail-closed 拒绝加载并阻断。"
      );
      return;
    }

    if (st.size > MAX_WRITE_AUTH_FILE_BYTES) {
      this.setUnhealthy(
        "corrupt",
        `WRITE_AUTH_TOO_LARGE: 写授权文件超出大小限制（${st.size} > ${MAX_WRITE_AUTH_FILE_BYTES} 字节），已按 fail-closed 阻断。`
      );
      return;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(fs.readFileSync(filePath, "utf-8"));
    } catch (err: any) {
      this.setUnhealthy(
        "corrupt",
        `WRITE_AUTH_CORRUPT: 写授权文件损坏或 JSON 无法解析（${err?.message || String(err)}），已按 fail-closed 阻断。`
      );
      return;
    }

    let list: unknown[];
    let needsResign = false;
    const allowV1Migration =
      this.allowUnsignedV1Migration ??
      process.env.WRITE_AUTH_ALLOW_UNSIGNED_V1_MIGRATION === "1";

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
          "WRITE_AUTH_INTEGRITY_FAILED: v2 写授权信封结构或记录计数校验失败（疑似篡改或截断），已按 fail-closed 阻断。"
        );
        return;
      }

      const verified = verifyWriteAuthEnvelopeMac(keyring, {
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
          `WRITE_AUTH_INTEGRITY_FAILED: 写授权存储 HMAC-SHA256 验签失败（keyId=${keyId}，可能已被篡改或密钥不匹配），已按 fail-closed 阻断。`
        );
        return;
      }
      if (verified.rotatedFromPrevious) {
        needsResign = true;
        console.info(
          `[write-auth-rotation] 已通过旧密钥 (${verified.matchedKeyId}) 验证写授权完整性，将使用当前密钥 (${keyring.activeKeyId}) 重新签名升级。`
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
          "WRITE_AUTH_UNSIGNED_V1_REJECTED: 检测到未签名的旧版 v1 写授权存储文件，默认拒绝静默信任；请先人工核对或清理旧文件，或显式设置 WRITE_AUTH_ALLOW_UNSIGNED_V1_MIGRATION=1 进行一次性迁移签发 v2。"
        );
        return;
      }
      list = Array.isArray(parsed) ? parsed : (parsed as { records: unknown[] }).records;
      needsResign = true;
      console.warn(
        "[write-auth-migration] WRITE_AUTH_ALLOW_UNSIGNED_V1_MIGRATION=1 已启用：正在将旧版 v1 写授权记录迁移为 HMAC-SHA256 签名的 schemaVersion 2。"
      );
    } else {
      this.setUnhealthy(
        "corrupt",
        "WRITE_AUTH_SCHEMA_INVALID: 写授权文件顶层结构无效，已按 fail-closed 阻断。"
      );
      return;
    }

    if (list.length > this.maxRecords) {
      this.setUnhealthy(
        "corrupt",
        `WRITE_AUTH_RECORD_OVERFLOW: 写授权记录数超出上限（${list.length} > ${this.maxRecords}），已按 fail-closed 阻断。`
      );
      return;
    }

    const seenIds = new Set<string>();
    for (const entry of list) {
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
        this.records.clear();
        this.setUnhealthy(
          "corrupt",
          "WRITE_AUTH_RECORD_INVALID: 写授权文件包含非对象记录，已按 fail-closed 阻断。"
        );
        return;
      }
      const r = entry as Record<string, unknown>;
      const id = typeof r.id === "string" ? r.id.trim() : "";
      if (!VALID_ID_RE.test(id) || seenIds.has(id)) {
        this.records.clear();
        this.setUnhealthy(
          "corrupt",
          "WRITE_AUTH_ID_INVALID: 写授权文件包含非法或重复授权编号，已按 fail-closed 阻断。"
        );
        return;
      }
      seenIds.add(id);

      const status = String(r.status ?? "") as WriteAuthStatus;
      const method = typeof r.method === "string" ? r.method.toUpperCase() : "";
      const expiresAt = Number(r.expiresAt);
      const createdAt = Number(r.createdAt);
      const bodyHash = typeof r.bodyHash === "string" ? r.bodyHash.trim() : "";
      const idempotencyKey = typeof r.idempotencyKey === "string" ? r.idempotencyKey.trim() : "";
      const urlValid = typeof r.url === "string" && r.url.length <= 2048;

      if (
        !VALID_STATUSES.has(status) ||
        !VALID_WRITE_METHODS.has(method) ||
        !Number.isFinite(expiresAt) ||
        !Number.isFinite(createdAt) ||
        !urlValid ||
        !HEX_SHA256_RE.test(bodyHash) ||
        !HEX_SHA256_RE.test(idempotencyKey)
      ) {
        this.records.clear();
        this.setUnhealthy(
          "corrupt",
          "WRITE_AUTH_RECORD_SCHEMA_INVALID: 写授权记录字段校验失败（疑似损坏或篡改），已按 fail-closed 阻断。"
        );
        return;
      }

      let scope: { sessionId: string; workflowId: string; taskId: string; toolName: string };
      try {
        scope = assertValidIdempotencyScope({
          sessionId: r.sessionId,
          workflowId: r.workflowId,
          taskId: r.taskId,
          toolName: r.toolName,
        });
      } catch (scopeErr: any) {
        this.records.clear();
        this.setUnhealthy(
          "corrupt",
          `WRITE_AUTH_RECORD_SCOPE_INVALID: 写授权记录作用域字段无效（${scopeErr?.message || String(scopeErr)}），已按 fail-closed 阻断。`
        );
        return;
      }

      if (expiresAt <= now) continue;

      this.records.set(id, {
        id,
        sessionId: scope.sessionId,
        workflowId: scope.workflowId,
        taskId: scope.taskId,
        toolName: scope.toolName,
        method,
        url: r.url as string,
        bodyHash,
        idempotencyKey,
        status,
        createdAt,
        expiresAt,
        ...(Number.isFinite(Number(r.approvedAt)) ? { approvedAt: Number(r.approvedAt) } : {}),
        ...(Number.isFinite(Number(r.consumedAt)) ? { consumedAt: Number(r.consumedAt) } : {}),
      });
    }

    if (needsResign) {
      try {
        this.persistOrThrow();
      } catch {
        this.records.clear();
      }
    }
  }

  private persistOrThrow(): void {
    const filePath = this.getPersistPath();
    if (!filePath) return;

    const keyring = this.getKeyringOrSetUnhealthy();
    if (!keyring) {
      throw new Error(this.healthError || "WRITE_AUTH_KEY_MISSING");
    }

    let tmpPath = "";
    let fd: number | null = null;
    try {
      if (fs.existsSync(filePath)) {
        const st = fs.lstatSync(filePath);
        if (st.isSymbolicLink()) {
          this.setUnhealthy(
            "symlink_rejected",
            "WRITE_AUTH_SYMLINK_REJECTED: 检测到写授权文件路径为符号链接，拒绝写入。"
          );
          throw new Error(this.healthError);
        }
        if (!st.isFile()) {
          this.setUnhealthy(
            "non_file_rejected",
            "WRITE_AUTH_NON_FILE_REJECTED: 检测到写授权路径非普通文件，拒绝写入。"
          );
          throw new Error(this.healthError);
        }
      }

      const dir = path.dirname(filePath);
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      const dirSt = fs.lstatSync(dir);
      if (dirSt.isSymbolicLink() || !dirSt.isDirectory()) {
        this.setUnhealthy(
          "persist_failed",
          "WRITE_AUTH_DIR_INVALID: 写授权父目录非法（符号链接或非目录），拒绝写入。"
        );
        throw new Error(this.healthError);
      }

      const updatedAt = Date.now();
      const records = Array.from(this.records.values());
      const unsigned = {
        schemaVersion: 2 as const,
        keyId: keyring.activeKeyId,
        updatedAt,
        recordCount: records.length,
        records,
      };
      const payload: WriteAuthEnvelopeV2 = {
        ...unsigned,
        integrityMac: computeWriteAuthEnvelopeMac(keyring.activeSecret, unsigned),
      };

      tmpPath = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
      fd = fs.openSync(tmpPath, "wx", 0o600);
      fs.writeFileSync(fd, JSON.stringify(payload, null, 2), "utf-8");
      try {
        fs.fsyncSync(fd);
      } catch {
        // Best effort fsync on virtual filesystems that do not support fsync
      }
      fs.closeSync(fd);
      fd = null;
      fs.renameSync(tmpPath, filePath);
      tmpPath = "";
    } catch (err: any) {
      if (fd !== null) {
        try {
          fs.closeSync(fd);
        } catch {
          // Ignore close error during cleanup
        }
      }
      if (tmpPath && fs.existsSync(tmpPath)) {
        try {
          fs.unlinkSync(tmpPath);
        } catch {
          // Ignore tmp cleanup error
        }
      }
      if (this.healthState === "ok") {
        this.setUnhealthy(
          "persist_failed",
          `WRITE_AUTH_PERSIST_FAILED: 写授权状态持久化失败（${err?.message || String(err)}），已按 fail-closed 阻断执行。`
        );
      }
      throw err instanceof Error ? err : new Error(String(err));
    }
  }

  private pruneAndPersistIfChanged(now = Date.now()): void {
    const snapshot = new Map(this.records);
    let changed = false;

    for (const [id, rec] of this.records.entries()) {
      if (rec.expiresAt <= now) {
        this.records.delete(id);
        changed = true;
      }
    }

    // Security invariant: NEVER evict unexpired pending, approved, or consumed records!
    // Evicting consumed records within TTL would reopen replay attacks.
    if (this.records.size >= this.maxRecords) {
      const revocable = Array.from(this.records.values())
        .filter((r) => r.status === "revoked")
        .sort((a, b) => a.createdAt - b.createdAt);
      while (this.records.size >= this.maxRecords && revocable.length > 0) {
        const oldest = revocable.shift()!;
        this.records.delete(oldest.id);
        changed = true;
      }
    }

    if (changed) {
      try {
        this.persistOrThrow();
      } catch (err) {
        this.records.clear();
        for (const [k, v] of snapshot.entries()) this.records.set(k, v);
        throw err;
      }
    }
  }

  issue(params: {
    sessionId: string;
    workflowId: string;
    taskId: string;
    toolName: string;
    method: string;
    url: string;
    body: unknown;
    ttlMs?: number;
    now?: number;
  }): { ok: boolean; statusCode: number; code: string; error?: string; record?: WriteAuthorizationRecord } {
    const now = params.now ?? Date.now();
    this.ensureLoaded(now);

    if (this.healthState !== "ok") {
      return {
        ok: false,
        statusCode: 503,
        code: "WRITE_AUTH_STORE_UNAVAILABLE",
        error:
          this.healthError ||
          "WRITE_AUTH_STORE_UNAVAILABLE: 写授权存储不可用，已按 fail-closed 拒绝签发授权。",
      };
    }

    let scope: { sessionId: string; workflowId: string; taskId: string; toolName: string };
    try {
      scope = assertValidIdempotencyScope({
        sessionId: params.sessionId,
        workflowId: params.workflowId,
        taskId: params.taskId,
        toolName: params.toolName,
      });
    } catch (err: any) {
      return {
        ok: false,
        statusCode: 400,
        code: "IDEMPOTENCY_CONTEXT_INVALID",
        error: err?.message || "无效的写授权作用域标识。",
      };
    }

    const method = String(params.method || "").toUpperCase();
    if (!VALID_WRITE_METHODS.has(method)) {
      return {
        ok: false,
        statusCode: 400,
        code: "INVALID_WRITE_METHOD",
        error: `无效的写操作 HTTP 方法：${method}`,
      };
    }

    const snapshot = new Map(this.records);
    try {
      this.pruneAndPersistIfChanged(now);
    } catch (err: any) {
      return {
        ok: false,
        statusCode: 503,
        code: "WRITE_AUTH_STORE_UNAVAILABLE",
        error: err?.message || this.healthError || "WRITE_AUTH_PERSIST_FAILED",
      };
    }

    if (this.records.size >= this.maxRecords) {
      return {
        ok: false,
        statusCode: 503,
        code: "WRITE_AUTH_CAPACITY_EXHAUSTED",
        error:
          "WRITE_AUTH_CAPACITY_EXHAUSTED: 未过期写授权/防重放记录已达容量上限，禁止淘汰有效或已消费记录，已按 fail-closed 拒绝签发。",
      };
    }

    const bodyHash = hashCanonicalBody(params.body);
    const idempotencyKey = generateIdempotencyKey({
      sessionId: scope.sessionId,
      workflowId: scope.workflowId,
      taskId: scope.taskId,
      toolName: scope.toolName,
      method,
      url: params.url,
      args: { url: params.url, method, body: params.body ?? null },
    });

    const record: WriteAuthorizationRecord = {
      id: `wauth_${crypto.randomBytes(12).toString("hex")}`,
      sessionId: scope.sessionId,
      workflowId: scope.workflowId,
      taskId: scope.taskId,
      toolName: scope.toolName,
      method,
      url: params.url,
      bodyHash,
      idempotencyKey,
      status: "pending",
      createdAt: now,
      expiresAt: now + (params.ttlMs ?? WRITE_AUTH_TTL_MS),
    };

    this.records.set(record.id, record);
    try {
      this.persistOrThrow();
    } catch (err: any) {
      this.records.clear();
      for (const [k, v] of snapshot.entries()) this.records.set(k, v);
      return {
        ok: false,
        statusCode: 503,
        code: "WRITE_AUTH_STORE_UNAVAILABLE",
        error: err?.message || this.healthError || "WRITE_AUTH_PERSIST_FAILED",
      };
    }

    return { ok: true, statusCode: 201, code: "OK", record: { ...record } };
  }

  decide(params: {
    authorizationId: string;
    sessionId: string;
    decision: "confirm" | "cancel";
    now?: number;
  }): { ok: boolean; statusCode: number; code: string; error?: string; record?: WriteAuthorizationRecord } {
    const now = params.now ?? Date.now();
    this.ensureLoaded(now);

    if (this.healthState !== "ok") {
      return {
        ok: false,
        statusCode: 503,
        code: "WRITE_AUTH_STORE_UNAVAILABLE",
        error:
          this.healthError ||
          "WRITE_AUTH_STORE_UNAVAILABLE: 写授权存储不可用，已按 fail-closed 拒绝审批授权。",
      };
    }

    const id = String(params.authorizationId || "").trim();
    if (!VALID_ID_RE.test(id)) {
      return { ok: false, statusCode: 400, code: "INVALID_AUTHORIZATION_ID", error: "无效的授权编号。" };
    }

    try {
      this.pruneAndPersistIfChanged(now);
    } catch (err: any) {
      return {
        ok: false,
        statusCode: 503,
        code: "WRITE_AUTH_STORE_UNAVAILABLE",
        error: err?.message || this.healthError || "WRITE_AUTH_PERSIST_FAILED",
      };
    }

    const rec = this.records.get(id);
    if (!rec) {
      return { ok: false, statusCode: 404, code: "AUTHORIZATION_NOT_FOUND", error: "未找到或已过期的写操作授权请求。" };
    }
    if (rec.sessionId !== params.sessionId) {
      return { ok: false, statusCode: 403, code: "FORBIDDEN", error: "无权批准或取消其他会话的写操作授权。" };
    }
    if (rec.status !== "pending") {
      return {
        ok: false,
        statusCode: 409,
        code: "AUTHORIZATION_NOT_PENDING",
        error: `该授权记录当前状态为 ${rec.status}，禁止重复处理。`,
      };
    }

    const prev: WriteAuthorizationRecord = { ...rec };
    rec.status = params.decision === "confirm" ? "approved" : "revoked";
    if (params.decision === "confirm") {
      rec.approvedAt = now;
    }

    try {
      this.persistOrThrow();
    } catch (err: any) {
      this.records.set(id, prev);
      return {
        ok: false,
        statusCode: 503,
        code: "WRITE_AUTH_STORE_UNAVAILABLE",
        error: err?.message || this.healthError || "WRITE_AUTH_PERSIST_FAILED",
      };
    }

    return { ok: true, statusCode: 200, code: "OK", record: { ...rec } };
  }

  consume(params: {
    authorizationId: string;
    sessionId: string;
    workflowId: string;
    taskId: string;
    toolName: string;
    method: string;
    url: string;
    body: unknown;
    now?: number;
  }): {
    ok: boolean;
    statusCode: number;
    code: string;
    error?: string;
    idempotencyKey?: string;
    record?: WriteAuthorizationRecord;
  } {
    const now = params.now ?? Date.now();
    this.ensureLoaded(now);

    if (this.healthState !== "ok") {
      return {
        ok: false,
        statusCode: 503,
        code: "WRITE_AUTH_STORE_UNAVAILABLE",
        error:
          this.healthError ||
          "WRITE_AUTH_STORE_UNAVAILABLE: 写授权存储不可用，已按 fail-closed 拒绝消费授权并阻止执行。",
      };
    }

    const id = String(params.authorizationId || "").trim();
    if (!VALID_ID_RE.test(id)) {
      return { ok: false, statusCode: 403, code: "WRITE_AUTHORIZATION_INVALID", error: "缺失或非法的服务端一次性写操作授权编号。" };
    }

    try {
      this.pruneAndPersistIfChanged(now);
    } catch (err: any) {
      return {
        ok: false,
        statusCode: 503,
        code: "WRITE_AUTH_STORE_UNAVAILABLE",
        error: err?.message || this.healthError || "WRITE_AUTH_PERSIST_FAILED",
      };
    }

    const rec = this.records.get(id);
    if (!rec) {
      return { ok: false, statusCode: 403, code: "WRITE_AUTHORIZATION_MISSING", error: "未找到有效或未过期的服务端一次性写操作授权记录。" };
    }
    if (rec.sessionId !== params.sessionId) {
      return { ok: false, statusCode: 403, code: "FORBIDDEN", error: "写操作授权属于其他会话，禁止跨用户复用。" };
    }
    if (rec.status === "consumed") {
      return { ok: false, statusCode: 409, code: "WRITE_AUTHORIZATION_REUSED", error: "该一次性写操作授权已被使用，禁止重复执行。" };
    }
    if (rec.status !== "approved") {
      return {
        ok: false,
        statusCode: 403,
        code: "WRITE_AUTHORIZATION_NOT_APPROVED",
        error: `写操作授权尚未获批（当前状态：${rec.status}），禁止执行。`,
      };
    }

    const method = String(params.method || "").toUpperCase();
    const bodyHash = hashCanonicalBody(params.body);
    let idempotencyKey: string;
    try {
      idempotencyKey = generateIdempotencyKey({
        sessionId: params.sessionId,
        workflowId: params.workflowId,
        taskId: params.taskId,
        toolName: params.toolName,
        method,
        url: params.url,
        args: { url: params.url, method, body: params.body ?? null },
      });
    } catch (err: any) {
      return {
        ok: false,
        statusCode: 400,
        code: "IDEMPOTENCY_CONTEXT_INVALID",
        error: err?.message || "无效的幂等作用域参数。",
      };
    }

    if (
      rec.workflowId !== params.workflowId ||
      rec.taskId !== params.taskId ||
      rec.toolName !== params.toolName ||
      rec.method !== method ||
      rec.url !== params.url ||
      rec.bodyHash !== bodyHash ||
      rec.idempotencyKey !== idempotencyKey
    ) {
      return {
        ok: false,
        statusCode: 403,
        code: "WRITE_AUTHORIZATION_MISMATCH",
        error: "请求参数（目标 URL、HTTP 方法、请求体、任务或幂等键）与服务端授权记录不一致，已拒绝执行。",
      };
    }

    // Consume atomically and persist BEFORE async external network call; roll back on persist failure.
    const prev: WriteAuthorizationRecord = { ...rec };
    rec.status = "consumed";
    rec.consumedAt = now;
    try {
      this.persistOrThrow();
    } catch (err: any) {
      this.records.set(id, prev);
      return {
        ok: false,
        statusCode: 503,
        code: "WRITE_AUTH_STORE_UNAVAILABLE",
        error: err?.message || this.healthError || "WRITE_AUTH_PERSIST_FAILED",
      };
    }

    return { ok: true, statusCode: 200, code: "OK", idempotencyKey, record: { ...rec } };
  }

  reloadFromDiskForTests(now = Date.now()): void {
    this.loadedForPath = "";
    this.healthState = "ok";
    this.healthError = undefined;
    this.ensureLoaded(now);
  }

  resetForTests(): void {
    this.records.clear();
    this.healthState = "ok";
    this.healthError = undefined;
    const filePath = this.getPersistPath();
    this.loadedForPath = filePath ?? "";
    if (filePath) {
      try {
        if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
      } catch {
        // Ignore cleanup error
      }
    }
  }
}

export const writeAuthorizationStore = new WriteAuthorizationStore({ useEnvDataDir: true });

export function getWriteAuthorizationHealth() {
  return writeAuthorizationStore.getHealthStatus();
}

export function issueWriteAuthorizationResult(params: {
  sessionId: string;
  workflowId: string;
  taskId: string;
  toolName: string;
  method: string;
  url: string;
  body: unknown;
  ttlMs?: number;
  now?: number;
}) {
  return writeAuthorizationStore.issue(params);
}

export function issueWriteAuthorization(params: {
  sessionId: string;
  workflowId: string;
  taskId: string;
  toolName: string;
  method: string;
  url: string;
  body: unknown;
  ttlMs?: number;
  now?: number;
}): WriteAuthorizationRecord {
  const res = writeAuthorizationStore.issue(params);
  if (!res.ok || !res.record) {
    throw new WriteAuthorizationStoreError(
      res.statusCode,
      res.code,
      res.error || "WRITE_AUTH_STORE_UNAVAILABLE"
    );
  }
  return res.record;
}

export function decideWriteAuthorization(params: {
  authorizationId: string;
  sessionId: string;
  decision: "confirm" | "cancel";
  now?: number;
}): { ok: boolean; statusCode: number; code: string; error?: string; record?: WriteAuthorizationRecord } {
  return writeAuthorizationStore.decide(params);
}

export function consumeWriteAuthorization(params: {
  authorizationId: string;
  sessionId: string;
  workflowId: string;
  taskId: string;
  toolName: string;
  method: string;
  url: string;
  body: unknown;
  now?: number;
}): {
  ok: boolean;
  statusCode: number;
  code: string;
  error?: string;
  idempotencyKey?: string;
  record?: WriteAuthorizationRecord;
} {
  return writeAuthorizationStore.consume(params);
}

export function reloadWriteAuthorizationsFromDiskForTests(now = Date.now()): void {
  writeAuthorizationStore.reloadFromDiskForTests(now);
}

export function resetWriteAuthorizationsForTests(): void {
  writeAuthorizationStore.resetForTests();
}
