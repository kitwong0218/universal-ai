import crypto from "node:crypto";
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

export class ExecutionLedger {
  private readonly records = new Map<string, ExecutionLedgerRecord>();
  private readonly ttlMs: number;
  private readonly pendingTimeoutMs: number;
  private readonly maxEntries: number;
  private readonly cleanupTimer: NodeJS.Timeout;

  constructor(options?: { ttlMs?: number; pendingTimeoutMs?: number; maxEntries?: number }) {
    this.ttlMs = options?.ttlMs ?? LEDGER_TTL_MS;
    this.pendingTimeoutMs = options?.pendingTimeoutMs ?? PENDING_LEASE_TIMEOUT_MS;
    this.maxEntries = options?.maxEntries ?? MAX_LEDGER_ENTRIES;

    this.cleanupTimer = setInterval(() => {
      this.purgeExpiredAndRecoverPending();
    }, 60_000);
    this.cleanupTimer.unref?.();
  }

  size(): number {
    return this.records.size;
  }

  getRecord(idempotencyKey: string, nowMs = Date.now()): ExecutionLedgerRecord | undefined {
    this.purgeExpiredAndRecoverPending(nowMs);
    return this.records.get(idempotencyKey);
  }

  clearForTests(): void {
    this.records.clear();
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
        return { action: "proceed", idempotencyKey, record: existing };
      }
      // status === "failed" (confirmed pre-send failure): allow controlled transition back to pending
      existing.status = "pending";
      existing.executionAttempt += 1;
      existing.pendingLeaseExpiresAt = nowMs + this.pendingTimeoutMs;
      existing.updatedAt = nowMs;
      existing.lastError = undefined;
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
    return { action: "proceed", idempotencyKey, record };
  }

  markSucceeded(idempotencyKey: string, result: ExternalApiResult, nowMs = Date.now()): void {
    const rec = this.records.get(idempotencyKey);
    if (!rec) return;
    rec.status = "succeeded";
    rec.cachedResult = { ...result, idempotencyKey, ledgerStatus: "succeeded" };
    rec.pendingLeaseExpiresAt = undefined;
    rec.lastError = undefined;
    rec.updatedAt = nowMs;
    rec.expiresAt = nowMs + this.ttlMs;
  }

  markFailed(idempotencyKey: string, errorMessage: string, nowMs = Date.now()): void {
    const rec = this.records.get(idempotencyKey);
    if (!rec) return;
    rec.status = "failed";
    rec.pendingLeaseExpiresAt = undefined;
    rec.lastError = errorMessage;
    rec.updatedAt = nowMs;
    rec.expiresAt = nowMs + this.ttlMs;
  }

  markUncertain(idempotencyKey: string, errorMessage: string, nowMs = Date.now()): void {
    const rec = this.records.get(idempotencyKey);
    if (!rec) return;
    rec.status = "uncertain_side_effect";
    rec.pendingLeaseExpiresAt = undefined;
    rec.lastError = errorMessage;
    rec.updatedAt = nowMs;
    rec.expiresAt = nowMs + this.ttlMs;
  }
}

export const executionLedger = new ExecutionLedger();
