import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export type RiskyActionType =
  | "workspace_overwrite"
  | "workspace_delete"
  | "external_api_write"
  | "desktop_gui_action";

const HIGH_RISK_COMMITMENT_RE =
  /(\/pay(?:ment|out)?\b|\/checkout\b|\/charge\b|\/purchase\b|\/billing\b|\/subscribe\b|\/transfer\b|\/deposit\b|\/withdraw\b|\/contract\b|\/sign(?:ature|ing)?\b|\/legal\b|付款|支付|扣款|转账|充值|押金|保证金|下单|购买|签约|合同|法律承诺|信用卡|银行卡|credit[_\s-]?card|card[_\s-]?number|bank[_\s-]?account|iban|swift)/i;

export function detectHighRiskCommitment(params: {
  url?: string;
  toolName?: string;
  description?: string;
  body?: unknown;
}): string | null {
  const haystack = [
    params.url ?? "",
    params.toolName ?? "",
    params.description ?? "",
    params.body !== undefined ? JSON.stringify(params.body).slice(0, 1500) : "",
  ].join(" ");
  const match = haystack.match(HIGH_RISK_COMMITMENT_RE);
  return match ? `检测到敏感操作特征「${match[0].slice(0, 32)}」` : null;
}

export interface PendingConfirmation {
  id: string;
  sessionId: string;
  actionType: RiskyActionType;
  summary: string;
  payload: Record<string, unknown>;
  status?: "pending" | "executing";
  createdAt: number;
  expiresAt: number;
}

const VALID_ACTION_TYPES = new Set<RiskyActionType>([
  "workspace_overwrite",
  "workspace_delete",
  "external_api_write",
  "desktop_gui_action",
]);

function stripDangerousKeys(obj: Record<string, unknown>): Record<string, unknown> {
  const clean: Record<string, unknown> = Object.create(null);
  for (const [k, v] of Object.entries(obj)) {
    if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
    clean[k] = v;
  }
  return { ...clean };
}

export type ConfirmationDecision = "confirm" | "cancel" | "none";

export interface ConfirmationExecutionResult {
  handled: boolean;
  decision: "confirm" | "cancel";
  action?: PendingConfirmation;
  message: string;
}

export const CONFIRMATION_TTL_MS = 5 * 60 * 1000;
const MAX_PENDING_PER_SESSION = 10;

// In-memory cache synced atomically with ./data/pending_confirmations.json
const pendingQueue = new Map<string, PendingConfirmation[]>();
let loadedForDataDir = "";

export type ConfirmationExecutor = (
  action: PendingConfirmation
) => Promise<string>;

let globalConfirmationExecutor: ConfirmationExecutor | null = null;

function getDataDir(): string {
  const configured = process.env.LOCAL_DATA_DIR?.trim();
  return configured ? path.resolve(configured) : path.resolve(process.cwd(), "data");
}

function getStorePath(): string {
  return path.join(getDataDir(), "pending_confirmations.json");
}

function ensureLoaded(now: number = Date.now()): void {
  const dataDir = getDataDir();
  if (loadedForDataDir === dataDir) return;
  loadedForDataDir = dataDir;
  pendingQueue.clear();

  const filePath = path.join(dataDir, "pending_confirmations.json");
  if (!fs.existsSync(filePath)) return;
  try {
    const st = fs.lstatSync(filePath);
    if (st.isSymbolicLink() || !st.isFile()) return;
    const raw = JSON.parse(fs.readFileSync(filePath, "utf8"));
    if (!Array.isArray(raw)) return;
    for (const item of raw) {
      if (
        item &&
        typeof item === "object" &&
        typeof item.id === "string" &&
        typeof item.sessionId === "string" &&
        typeof item.actionType === "string" &&
        VALID_ACTION_TYPES.has(item.actionType as RiskyActionType) &&
        typeof item.summary === "string" &&
        typeof item.expiresAt === "number" &&
        item.expiresAt > now
      ) {
        const list = pendingQueue.get(item.sessionId) ?? [];
        list.push({
          id: item.id,
          sessionId: item.sessionId,
          actionType: item.actionType as RiskyActionType,
          summary: item.summary.slice(0, 400),
          payload:
            item.payload && typeof item.payload === "object" && !Array.isArray(item.payload)
              ? stripDangerousKeys(item.payload as Record<string, unknown>)
              : {},
          status: "pending",
          createdAt: typeof item.createdAt === "number" ? item.createdAt : now,
          expiresAt: item.expiresAt,
        });
        pendingQueue.set(item.sessionId, list);
      }
    }
  } catch {
    // Corrupt file: start cleanly without crashing
  }
}

function persistQueue(): void {
  try {
    const filePath = getStorePath();
    fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
    const flat: PendingConfirmation[] = [];
    for (const list of pendingQueue.values()) {
      for (const item of list) flat.push(item);
    }
    const tmpPath = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(flat, null, 2), {
      encoding: "utf8",
      mode: 0o600,
    });
    fs.renameSync(tmpPath, filePath);
  } catch {
    // Best-effort persistence; in-memory lock stays active
  }
}

export function reloadConfirmationsFromDiskForTests(now: number = Date.now()): void {
  loadedForDataDir = "";
  ensureLoaded(now);
}

export function setConfirmationExecutor(executor: ConfirmationExecutor | null): void {
  globalConfirmationExecutor = executor;
}

function pruneExpired(now: number = Date.now()): number {
  let removed = 0;
  for (const [sessionId, list] of pendingQueue.entries()) {
    const alive = list.filter((item) => item.expiresAt > now);
    removed += list.length - alive.length;
    if (alive.length === 0) {
      pendingQueue.delete(sessionId);
    } else if (alive.length !== list.length) {
      pendingQueue.set(sessionId, alive);
    }
  }
  if (removed > 0) persistQueue();
  return removed;
}

export function clearExpiredConfirmations(now: number = Date.now()): number {
  ensureLoaded(now);
  return pruneExpired(now);
}

export function resetConfirmationQueueForTests(): void {
  pendingQueue.clear();
  loadedForDataDir = getDataDir();
  try {
    const filePath = getStorePath();
    if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
  } catch {
    // Ignore cleanup error
  }
}

export function isConfirmationReply(text: string): ConfirmationDecision {
  const normalized = text.trim().replace(/[。.!！]+$/g, "").trim();
  if (!normalized) return "none";

  const lower = normalized.toLowerCase();
  if (
    lower === "y" ||
    lower === "yes" ||
    normalized === "确认" ||
    normalized === "确认执行" ||
    normalized === "同意"
  ) {
    return "confirm";
  }

  if (
    lower === "n" ||
    lower === "no" ||
    normalized === "取消" ||
    normalized === "取消执行" ||
    normalized === "拒绝" ||
    normalized === "算了"
  ) {
    return "cancel";
  }

  return "none";
}

/**
 * Parses explicit `/confirm <id>` or `/cancel <id>` commands from WhatsApp/chat.
 */
export function parseExplicitConfirmationCommand(text: string): {
  decision: "confirm" | "cancel";
  confirmationId: string;
} | null {
  const match = text.trim().match(/^\/(confirm|cancel)\s+(cfm_[a-f0-9]+)$/i);
  if (!match) return null;
  return {
    decision: match[1].toLowerCase() === "cancel" ? "cancel" : "confirm",
    confirmationId: match[2].toLowerCase(),
  };
}

export function enqueuePendingConfirmation(params: {
  sessionId: string;
  actionType: RiskyActionType;
  summary: string;
  payload: Record<string, unknown>;
  ttlMs?: number;
  now?: number;
}): PendingConfirmation {
  const now = params.now ?? Date.now();
  ensureLoaded(now);
  pruneExpired(now);

  const ttlMs = params.ttlMs ?? CONFIRMATION_TTL_MS;
  const item: PendingConfirmation = {
    id: `cfm_${crypto.randomBytes(6).toString("hex")}`,
    sessionId: params.sessionId,
    actionType: params.actionType,
    summary: params.summary.slice(0, 400),
    payload: stripDangerousKeys(params.payload),
    status: "pending",
    createdAt: now,
    expiresAt: now + ttlMs,
  };

  const existing = pendingQueue.get(params.sessionId) ?? [];
  existing.push(item);
  while (existing.length > MAX_PENDING_PER_SESSION) {
    existing.shift();
  }
  pendingQueue.set(params.sessionId, existing);
  persistQueue();
  return item;
}

export function listPendingConfirmations(
  sessionId: string,
  now: number = Date.now()
): PendingConfirmation[] {
  ensureLoaded(now);
  pruneExpired(now);
  return [...(pendingQueue.get(sessionId) ?? [])];
}

export function listPendingConfirmationsForOwner(
  sessionIds: string[],
  now: number = Date.now()
): PendingConfirmation[] {
  ensureLoaded(now);
  pruneExpired(now);
  const results: PendingConfirmation[] = [];
  const seen = new Set<string>();
  for (const sid of sessionIds) {
    for (const item of pendingQueue.get(sid) ?? []) {
      if (!seen.has(item.id)) {
        seen.add(item.id);
        results.push(item);
      }
    }
  }
  return results.sort((a, b) => a.createdAt - b.createdAt);
}

export function popPendingConfirmation(
  sessionId: string,
  confirmationId?: string,
  now: number = Date.now()
): PendingConfirmation | null {
  ensureLoaded(now);
  pruneExpired(now);
  const list = pendingQueue.get(sessionId);
  if (!list || list.length === 0) return null;

  let index = list.length - 1;
  if (confirmationId) {
    index = list.findIndex((item) => item.id === confirmationId);
    if (index === -1) return null;
  }

  const [removed] = list.splice(index, 1);
  if (list.length === 0) {
    pendingQueue.delete(sessionId);
  } else {
    pendingQueue.set(sessionId, list);
  }
  persistQueue();
  return removed;
}

/**
 * Pops a pending confirmation by ID strictly constrained to an authorized set of session IDs
 * (e.g. owner's WhatsApp session + "scheduler" session).
 */
export function popPendingConfirmationAcrossSessions(
  allowedSessionIds: string[],
  confirmationId: string,
  now: number = Date.now()
): PendingConfirmation | null {
  ensureLoaded(now);
  pruneExpired(now);
  for (const sid of allowedSessionIds) {
    const found = popPendingConfirmation(sid, confirmationId, now);
    if (found) return found;
  }
  return null;
}

export function formatConfirmationPrompt(item: PendingConfirmation): string {
  const ttlMinutes = Math.max(1, Math.round((item.expiresAt - item.createdAt) / 60000));
  const sourceLabel = item.sessionId === "scheduler" ? "【定时巡检触发】" : "";
  return [
    `⚠️ ${sourceLabel}需要二次确认（编号 ${item.id}，${ttlMinutes} 分钟内有效）：`,
    item.summary,
    `请回复「确认」/「Y」或「/confirm ${item.id}」执行一次，回复「取消」/「N」或「/cancel ${item.id}」中止操作。`,
  ].join("\n");
}

export function formatPendingListSummary(items: PendingConfirmation[], now: number = Date.now()): string {
  if (items.length === 0) {
    return "✅ 当前没有待确认的高危操作。";
  }
  const lines = items.map((item) => {
    const remainSec = Math.max(0, Math.round((item.expiresAt - now) / 1000));
    const src = item.sessionId === "scheduler" ? "[定时任务]" : "[对话]";
    return `- ${item.id} ${src}（剩余 ${remainSec}s）：${item.summary}`;
  });
  return [
    `⚠️ 待确认高危操作（共 ${items.length} 项）：`,
    ...lines,
    "",
    "指令：/confirm <编号> 确认执行 · /cancel <编号> 取消中止",
  ].join("\n");
}

export async function resolvePendingConfirmation(params: {
  sessionId: string;
  decision: "confirm" | "cancel";
  confirmationId?: string;
  allowedSessionIds?: string[];
  executor?: ConfirmationExecutor;
  now?: number;
}): Promise<ConfirmationExecutionResult> {
  const now = params.now ?? Date.now();
  const action =
    params.confirmationId && params.allowedSessionIds && params.allowedSessionIds.length > 0
      ? popPendingConfirmationAcrossSessions(params.allowedSessionIds, params.confirmationId, now)
      : popPendingConfirmation(params.sessionId, params.confirmationId, now);

  if (!action) {
    return {
      handled: false,
      decision: params.decision,
      message: "当前没有待确认或未过期的高危操作。",
    };
  }

  if (params.decision === "cancel") {
    return {
      handled: true,
      decision: "cancel",
      action,
      message: `已取消操作（${action.id}）：${action.summary}`,
    };
  }

  const executor = params.executor ?? globalConfirmationExecutor;
  if (!executor) {
    return {
      handled: true,
      decision: "confirm",
      action,
      message: `未配置高危操作执行器，操作（${action.id}）未能执行。`,
    };
  }

  try {
    const resultText = await executor(action);
    return {
      handled: true,
      decision: "confirm",
      action,
      message: `✅ 已确认并执行（${action.id}）：\n${resultText}`,
    };
  } catch (err: any) {
    const errMsg = err instanceof Error ? err.message : String(err);
    return {
      handled: true,
      decision: "confirm",
      action,
      message: `❌ 操作执行失败（${action.id}）：${errMsg}`,
    };
  }
}
