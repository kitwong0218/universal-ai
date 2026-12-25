import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { canonicalizeJson, generateIdempotencyKey } from "./executionLedger.ts";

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

export const WRITE_AUTH_TTL_MS = 5 * 60 * 1000;
const MAX_WRITE_AUTH_RECORDS = 500;
const VALID_ID_RE = /^wauth_[a-f0-9]{24}$/;
const VALID_STATUSES = new Set<WriteAuthStatus>(["pending", "approved", "consumed", "revoked"]);

const store = new Map<string, WriteAuthorizationRecord>();
let loadedForDataDir = "";

function getDataDir(): string {
  const configured = process.env.LOCAL_DATA_DIR?.trim();
  return configured ? path.resolve(configured) : path.resolve(process.cwd(), "data");
}

function getStorePath(): string {
  return path.join(getDataDir(), "write_authorizations.json");
}

function hashCanonicalBody(body: unknown): string {
  return crypto.createHash("sha256").update(canonicalizeJson(body ?? null), "utf-8").digest("hex");
}

function ensureLoaded(now = Date.now()): void {
  const dir = getDataDir();
  if (loadedForDataDir === dir) return;
  loadedForDataDir = dir;
  store.clear();

  const filePath = getStorePath();
  if (!fs.existsSync(filePath)) return;
  try {
    const st = fs.lstatSync(filePath);
    if (st.isSymbolicLink() || !st.isFile()) return;
    const raw = JSON.parse(fs.readFileSync(filePath, "utf-8"));
    const list = Array.isArray(raw)
      ? raw
      : raw && typeof raw === "object" && Array.isArray((raw as { records?: unknown[] }).records)
        ? (raw as { records: unknown[] }).records
        : [];
    for (const entry of list.slice(0, MAX_WRITE_AUTH_RECORDS)) {
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) continue;
      const r = entry as Record<string, unknown>;
      const id = typeof r.id === "string" ? r.id.trim() : "";
      if (!VALID_ID_RE.test(id)) continue;
      const status = String(r.status ?? "") as WriteAuthStatus;
      if (!VALID_STATUSES.has(status)) continue;
      const expiresAt = Number(r.expiresAt);
      if (!Number.isFinite(expiresAt) || expiresAt <= now) continue;
      if (
        typeof r.sessionId !== "string" ||
        typeof r.workflowId !== "string" ||
        typeof r.taskId !== "string" ||
        typeof r.toolName !== "string" ||
        typeof r.method !== "string" ||
        typeof r.url !== "string" ||
        typeof r.bodyHash !== "string" ||
        typeof r.idempotencyKey !== "string"
      ) {
        continue;
      }
      store.set(id, {
        id,
        sessionId: r.sessionId.slice(0, 128),
        workflowId: r.workflowId.slice(0, 64),
        taskId: r.taskId.slice(0, 64),
        toolName: r.toolName.slice(0, 80),
        method: r.method.toUpperCase().slice(0, 12),
        url: r.url.slice(0, 2048),
        bodyHash: r.bodyHash.slice(0, 128),
        idempotencyKey: r.idempotencyKey.slice(0, 128),
        status,
        createdAt: Number.isFinite(Number(r.createdAt)) ? Number(r.createdAt) : now,
        expiresAt,
        ...(Number.isFinite(Number(r.approvedAt)) ? { approvedAt: Number(r.approvedAt) } : {}),
        ...(Number.isFinite(Number(r.consumedAt)) ? { consumedAt: Number(r.consumedAt) } : {}),
      });
    }
  } catch {
    // Fail safely on corrupt persistence file
  }
}

function persist(): void {
  try {
    const filePath = getStorePath();
    fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
    const tmpPath = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
    fs.writeFileSync(
      tmpPath,
      JSON.stringify({ schemaVersion: 1, records: Array.from(store.values()) }, null, 2),
      { encoding: "utf-8", mode: 0o600 }
    );
    fs.renameSync(tmpPath, filePath);
  } catch {
    // In-memory record remains authoritative
  }
}

function prune(now = Date.now()): void {
  let changed = false;
  for (const [id, rec] of store.entries()) {
    if (rec.expiresAt <= now) {
      store.delete(id);
      changed = true;
    }
  }
  if (store.size >= MAX_WRITE_AUTH_RECORDS) {
    const removable = Array.from(store.values())
      .filter((r) => r.status === "consumed" || r.status === "revoked")
      .sort((a, b) => a.createdAt - b.createdAt);
    while (store.size >= MAX_WRITE_AUTH_RECORDS && removable.length > 0) {
      const oldest = removable.shift()!;
      store.delete(oldest.id);
      changed = true;
    }
    if (store.size >= MAX_WRITE_AUTH_RECORDS) {
      const anyOldest = store.keys().next();
      if (!anyOldest.done) {
        store.delete(anyOldest.value);
        changed = true;
      }
    }
  }
  if (changed) persist();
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
  const now = params.now ?? Date.now();
  ensureLoaded(now);
  prune(now);

  const method = params.method.toUpperCase();
  const bodyHash = hashCanonicalBody(params.body);
  const idempotencyKey = generateIdempotencyKey({
    sessionId: params.sessionId,
    workflowId: params.workflowId,
    taskId: params.taskId,
    toolName: params.toolName,
    method,
    url: params.url,
    args: { url: params.url, method, body: params.body ?? null },
  });

  const record: WriteAuthorizationRecord = {
    id: `wauth_${crypto.randomBytes(12).toString("hex")}`,
    sessionId: params.sessionId,
    workflowId: params.workflowId,
    taskId: params.taskId,
    toolName: params.toolName,
    method,
    url: params.url,
    bodyHash,
    idempotencyKey,
    status: "pending",
    createdAt: now,
    expiresAt: now + (params.ttlMs ?? WRITE_AUTH_TTL_MS),
  };

  store.set(record.id, record);
  persist();
  return { ...record };
}

export function decideWriteAuthorization(params: {
  authorizationId: string;
  sessionId: string;
  decision: "confirm" | "cancel";
  now?: number;
}): { ok: boolean; statusCode: number; code: string; error?: string; record?: WriteAuthorizationRecord } {
  const now = params.now ?? Date.now();
  ensureLoaded(now);
  prune(now);

  const id = String(params.authorizationId || "").trim();
  if (!VALID_ID_RE.test(id)) {
    return { ok: false, statusCode: 400, code: "INVALID_AUTHORIZATION_ID", error: "无效的授权编号。" };
  }
  const rec = store.get(id);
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

  rec.status = params.decision === "confirm" ? "approved" : "revoked";
  if (params.decision === "confirm") {
    rec.approvedAt = now;
  }
  persist();
  return { ok: true, statusCode: 200, code: "OK", record: { ...rec } };
}

/**
 * Atomically verifies ALL bindings and marks a one-time server authorization as `consumed`
 * synchronously BEFORE any async external HTTP I/O begins.
 */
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
}): { ok: boolean; statusCode: number; code: string; error?: string; idempotencyKey?: string; record?: WriteAuthorizationRecord } {
  const now = params.now ?? Date.now();
  ensureLoaded(now);
  prune(now);

  const id = String(params.authorizationId || "").trim();
  if (!VALID_ID_RE.test(id)) {
    return { ok: false, statusCode: 403, code: "WRITE_AUTHORIZATION_INVALID", error: "缺失或非法的服务端一次性写操作授权编号。" };
  }
  const rec = store.get(id);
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

  const method = params.method.toUpperCase();
  const bodyHash = hashCanonicalBody(params.body);
  const idempotencyKey = generateIdempotencyKey({
    sessionId: params.sessionId,
    workflowId: params.workflowId,
    taskId: params.taskId,
    toolName: params.toolName,
    method,
    url: params.url,
    args: { url: params.url, method, body: params.body ?? null },
  });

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

  // Consume atomically BEFORE async external network call
  rec.status = "consumed";
  rec.consumedAt = now;
  persist();
  return { ok: true, statusCode: 200, code: "OK", idempotencyKey, record: { ...rec } };
}

export function reloadWriteAuthorizationsFromDiskForTests(now = Date.now()): void {
  loadedForDataDir = "";
  ensureLoaded(now);
}

export function resetWriteAuthorizationsForTests(): void {
  store.clear();
  loadedForDataDir = getDataDir();
  try {
    const filePath = getStorePath();
    if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
  } catch {
    // Ignore cleanup error
  }
}
