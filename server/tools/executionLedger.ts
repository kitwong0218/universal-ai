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
  | "persist_failed";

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

const DANGEROUS_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const VALID_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);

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
  const canonicalPayload = canonicalizeJson({
    v: 1,
    sessionId: params.sessionId || "default-session",
    workflowId: params.workflowId || "default",
    taskId: params.taskId || "default-task",
    toolName: params.toolName,
    method: params.method.toUpperCase(),
    url: params.url,
    args: params.args ?? null,
  });
  return crypto.createHash("sha256").update(canonicalPayload, "utf-8").digest("hex");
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
  private loadedForPath = "";
  private healthState: LedgerHealthState = "ok";
  private healthError: string | undefined;

  constructor(options?: {
    ttlMs?: number;
    pendingTimeoutMs?: number;
    maxEntries?: number;
    persistPath?: string | null;
    useEnvDataDir?: boolean;
  }) {
    this.ttlMs = options?.ttlMs ?? LEDGER_TTL_MS;
    this.pendingTimeoutMs = options?.pendingTimeoutMs ?? PENDING_LEASE_TIMEOUT_MS;
    this.maxEntries = options?.maxEntries ?? MAX_LEDGER_ENTRIES;
    this.fixedPersistPath = options?.persistPath;
    this.useEnvDataDir = Boolean(options?.useEnvDataDir);

    this.cleanupTimer = setInterval(() => {
      try {
        this.purgeExpiredAndRecoverPending();
      } catch {
        // Health state is recorded on persistence failure
      }
    }, 60_000);
    this.cleanupTimer.unref?.();
  }

  getHealthStatus(): { healthy: boolean; state: LedgerHealthState; error?: string } {
    return {
      healthy: this.healthState === "ok",
      state: this.healthState,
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

  private ensureLoaded(nowMs = Date.now()): void {
    const filePath = this.getPersistPath();
    if (!filePath) return;
    if (this.loadedForPath === filePath) return;
    this.loadedForPath = filePath;
    this.records.clear();
    this.healthState = "ok";
    this.healthError = undefined;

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

    if (st.isSymbolicLink() || !st.isFile()) {
      this.setUnhealthy(
        "symlink_rejected",
        "LEDGER_SYMLINK_REJECTED: 检测到幂等账本路径为符号链接或非普通文件，已按 fail-closed 拒绝加载并阻断写操作。"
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
    if (Array.isArray(parsed)) {
      list = parsed;
    } else if (
      parsed !== null &&
      typeof parsed === "object" &&
      !Array.isArray(parsed) &&
      Array.isArray((parsed as { records?: unknown[] }).records) &&
      ((parsed as { schemaVersion?: unknown }).schemaVersion === undefined ||
        (parsed as { schemaVersion?: unknown }).schemaVersion === 1)
    ) {
      list = (parsed as { records: unknown[] }).records;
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

      this.records.set(key, {
        idempotencyKey: key,
        sessionId: typeof r.sessionId === "string" ? r.sessionId.slice(0, 128) : "default-session",
        workflowId: typeof r.workflowId === "string" ? r.workflowId.slice(0, 64) : "default",
        taskId: typeof r.taskId === "string" ? r.taskId.slice(0, 64) : "default-task",
        toolName: typeof r.toolName === "string" ? r.toolName.slice(0, 80) : "external_api",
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

    if (recoveredOnLoad) {
      this.persistOrThrow();
    }
  }

  private persistOrThrow(): void {
    const filePath = this.getPersistPath();
    if (!filePath) return;

    let tmpPath = "";
    let fd: number | null = null;
    try {
      const dir = path.dirname(filePath);
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });

      try {
        const existingSt = fs.lstatSync(filePath);
        if (existingSt.isSymbolicLink() || !existingSt.isFile()) {
          this.setUnhealthy(
            "symlink_rejected",
            "LEDGER_SYMLINK_REJECTED: 持久化目标为符号链接或非普通文件，已拒绝写入。"
          );
          throw new Error(this.healthError);
        }
      } catch (statErr: any) {
        if (statErr?.code !== "ENOENT") {
          throw statErr;
        }
      }

      const payload = {
        schemaVersion: 1,
        updatedAt: Date.now(),
        records: Array.from(this.records.values()),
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
    rec.status = "succeeded";
    rec.cachedResult = { ...result, idempotencyKey, ledgerStatus: "succeeded" };
    rec.pendingLeaseExpiresAt = undefined;
    rec.lastError = undefined;
    rec.updatedAt = nowMs;
    rec.expiresAt = nowMs + this.ttlMs;
    this.persistOrThrow();
  }

  markFailed(idempotencyKey: string, errorMessage: string, nowMs = Date.now()): void {
    this.ensureLoaded(nowMs);
    const rec = this.records.get(idempotencyKey);
    if (!rec) return;
    rec.status = "failed";
    rec.pendingLeaseExpiresAt = undefined;
    rec.lastError = errorMessage;
    rec.updatedAt = nowMs;
    rec.expiresAt = nowMs + this.ttlMs;
    this.persistOrThrow();
  }

  markUncertain(idempotencyKey: string, errorMessage: string, nowMs = Date.now()): void {
    this.ensureLoaded(nowMs);
    const rec = this.records.get(idempotencyKey);
    if (!rec) return;
    rec.status = "uncertain_side_effect";
    rec.pendingLeaseExpiresAt = undefined;
    rec.lastError = errorMessage;
    rec.updatedAt = nowMs;
    rec.expiresAt = nowMs + this.ttlMs;
    this.persistOrThrow();
  }
}

export const executionLedger = new ExecutionLedger({ useEnvDataDir: true });
