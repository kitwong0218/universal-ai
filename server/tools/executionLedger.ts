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
  action: "proceed" | "return_cached" | "conflict_pending" | "blocked_uncertain";
  idempotencyKey: string;
  record: ExecutionLedgerRecord;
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

/**
 * Recursively canonicalizes arbitrary JSON-like values with sorted object keys
 * so logically identical arguments produce identical SHA-256 idempotency keys.
 */
export function canonicalizeJson(value: unknown): string {
  if (value === null || value === undefined) return "null";
  if (typeof value === "boolean" || typeof value === "number") {
    return Number.isFinite(value as number) || typeof value === "boolean" ? JSON.stringify(value) : "null";
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(",")}]`;
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(obj[k])}`).join(",")}}`;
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
const DANGEROUS_KEYS = new Set(["__proto__", "constructor", "prototype"]);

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
      this.purgeExpiredAndRecoverPending();
    }, 60_000);
    this.cleanupTimer.unref?.();
  }

  private getPersistPath(): string | null {
    if (this.fixedPersistPath !== undefined) return this.fixedPersistPath;
    if (this.useEnvDataDir) return resolveDefaultLedgerPath();
    return null;
  }

  private ensureLoaded(nowMs = Date.now()): void {
    const filePath = this.getPersistPath();
    if (!filePath) return;
    if (this.loadedForPath === filePath) return;
    this.loadedForPath = filePath;
    this.records.clear();

    if (!fs.existsSync(filePath)) return;
    try {
      const st = fs.lstatSync(filePath);
      if (st.isSymbolicLink() || !st.isFile()) return;
      const parsed = JSON.parse(fs.readFileSync(filePath, "utf-8"));
      const list = Array.isArray(parsed)
        ? parsed
        : parsed && typeof parsed === "object" && Array.isArray((parsed as { records?: unknown[] }).records)
          ? (parsed as { records: unknown[] }).records
          : [];
      let recoveredOnLoad = false;
      for (const raw of list.slice(0, this.maxEntries)) {
        if (!raw || typeof raw !== "object" || Array.isArray(raw)) continue;
        const r = raw as Record<string, unknown>;
        const key = typeof r.idempotencyKey === "string" ? r.idempotencyKey.trim() : "";
        if (!key || DANGEROUS_KEYS.has(key) || !/^[a-f0-9]{32,128}$/i.test(key)) continue;
        const status = String(r.status ?? "") as LedgerStatus;
        if (!VALID_LEDGER_STATUSES.has(status)) continue;
        const expiresAt = Number(r.expiresAt);
        if (!Number.isFinite(expiresAt) || expiresAt <= nowMs) continue;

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
          method: typeof r.method === "string" ? r.method.toUpperCase().slice(0, 12) : "POST",
          url: typeof r.url === "string" ? r.url.slice(0, 2048) : "",
          status: safeStatus,
          executionAttempt: Math.max(1, Number(r.executionAttempt) || 1),
          cachedResult:
            safeStatus === "succeeded" && r.cachedResult && typeof r.cachedResult === "object"
              ? (r.cachedResult as ExternalApiResult)
              : undefined,
          lastError:
            status === "pending"
              ? "服务重启前该写操作处于 pending 状态，无法确认是否已落地，已自动转为 uncertain_side_effect 防止重放。"
              : typeof r.lastError === "string"
                ? r.lastError.slice(0, 500)
                : undefined,
          createdAt: Number.isFinite(Number(r.createdAt)) ? Number(r.createdAt) : nowMs,
          updatedAt: Number.isFinite(Number(r.updatedAt)) ? Number(r.updatedAt) : nowMs,
          expiresAt,
        });
      }
      if (recoveredOnLoad) {
        this.persist();
      }
    } catch {
      // Corrupt ledger file: fail safely without crashing server
    }
  }

  private persist(): void {
    const filePath = this.getPersistPath();
    if (!filePath) return;
    try {
      const dir = path.dirname(filePath);
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      const payload = {
        schemaVersion: 1,
        updatedAt: Date.now(),
        records: Array.from(this.records.values()),
      };
      const tmpPath = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
      fs.writeFileSync(tmpPath, JSON.stringify(payload, null, 2), {
        encoding: "utf-8",
        mode: 0o600,
      });
      fs.renameSync(tmpPath, filePath);
    } catch {
      // Best-effort atomic persistence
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
    this.purgeExpiredAndRecoverPending(nowMs);
    return this.records.get(idempotencyKey);
  }

  clearForTests(): void {
    this.records.clear();
    const filePath = this.getPersistPath();
    this.loadedForPath = filePath ?? "";
    if (filePath) {
      try {
        if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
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
      this.persist();
    }

    return { expiredCount, recoveredPendingCount };
  }

  private enforceCapacity(): void {
    if (this.records.size < this.maxEntries) return;

    // Evict oldest non-pending entries first
    const nonPending = Array.from(this.records.values())
      .filter((r) => r.status !== "pending")
      .sort((a, b) => a.updatedAt - b.updatedAt);

    const toEvict = this.records.size - this.maxEntries + 1;
    for (let i = 0; i < Math.min(toEvict, nonPending.length); i++) {
      this.records.delete(nonPending[i].idempotencyKey);
    }
  }

  /**
   * Synchronously and atomically checks & acquires an execution slot for a write operation
   * BEFORE any async network I/O begins. Prevents concurrent duplicate execution.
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
    this.purgeExpiredAndRecoverPending(nowMs);

    const idempotencyKey = generateIdempotencyKey({
      sessionId: params.sessionId,
      workflowId: params.workflowId,
      taskId: params.taskId,
      toolName: params.toolName,
      method: params.method,
      url: params.url,
      args: params.args,
    });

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
        // Explicit user confirmation required to re-attempt an uncertain write
        existing.status = "pending";
        existing.executionAttempt += 1;
        existing.pendingLeaseExpiresAt = nowMs + this.pendingTimeoutMs;
        existing.updatedAt = nowMs;
        existing.lastError = undefined;
        this.persist();
        return { action: "proceed", idempotencyKey, record: existing };
      }
      // status === "failed" (confirmed pre-send failure): allow controlled transition back to pending
      existing.status = "pending";
      existing.executionAttempt += 1;
      existing.pendingLeaseExpiresAt = nowMs + this.pendingTimeoutMs;
      existing.updatedAt = nowMs;
      existing.lastError = undefined;
      this.persist();
      return { action: "proceed", idempotencyKey, record: existing };
    }

    this.enforceCapacity();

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
    this.persist();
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
    this.persist();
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
    this.persist();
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
    this.persist();
  }
}

export const executionLedger = new ExecutionLedger({ useEnvDataDir: true });
