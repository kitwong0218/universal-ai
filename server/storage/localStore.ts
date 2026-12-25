import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { sanitizeString } from "../security.ts";
import { resolveExternalToolPolicy, type ExternalToolConfig } from "../tools/definitions.ts";

export class LocalStorageSecurityError extends Error {
  statusCode: number;
  code: string;

  constructor(statusCode: number, code: string, message: string) {
    super(message);
    this.name = "LocalStorageSecurityError";
    this.statusCode = statusCode;
    this.code = code;
  }
}

export interface StoredChatMessage {
  id: string;
  role: "user" | "assistant";
  content: string;
  timestamp: string;
  agentId?: string;
  agentName?: string;
  model?: string;
  usedModel?: string;
  requestedModel?: string;
  fallbackUsed?: boolean;
  fallbackReason?: string;
  trace?: unknown[];
  citations?: Array<{ url: string; title: string }>;
  memoryProposals?: unknown[];
  durationMs?: number;
  error?: string;
}

export interface StoredChatSession {
  id: string;
  ownerSessionId?: string;
  title: string;
  agentId: "orchestrator" | "research" | "coding" | "data" | "executor";
  createdAt: string;
  updatedAt: string;
  messages: StoredChatMessage[];
}

export interface StoredMemoryItem {
  id: string;
  schemaVersion: number;
  title: string;
  category: "knowledge" | "project" | "progress";
  content: string;
  tags: string[];
  authorized: boolean;
  source: "manual" | "agent_proposed";
  verified: boolean;
  confidence: "verified" | "provisional" | "user_asserted";
  conflictWarning?: string;
  createdAt: string;
  updatedAt: string;
}

const VALID_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,95}$/;
const VALID_AGENTS = new Set(["orchestrator", "research", "coding", "data", "executor"]);
const VALID_CATEGORIES = new Set(["knowledge", "project", "progress"]);
const DANGEROUS_KEYS = new Set(["__proto__", "constructor", "prototype"]);

const MAX_SESSIONS = 200;
const MAX_MESSAGES_PER_SESSION = 400;
const MAX_SESSION_BYTES = 2 * 1024 * 1024; // 2MB per session file
const MAX_MEMORIES = 1000;
const MAX_MEMORIES_BYTES = 1 * 1024 * 1024; // 1MB total memories file

export function getLocalDataRoot(): string {
  const configured = process.env.LOCAL_DATA_DIR?.trim();
  if (configured) {
    return path.resolve(configured);
  }
  return path.resolve(process.cwd(), "data");
}

function getSubdir(name: "sessions" | "memories"): string {
  const root = getLocalDataRoot();
  const dir = path.resolve(root, name);
  if (!dir.startsWith(root + path.sep)) {
    throw new LocalStorageSecurityError(500, "STORAGE_CONFIG_ERROR", "本地存储目录配置非法。");
  }
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

/**
 * Strictly validates an identifier and resolves its JSON file path inside baseDir.
 * Rejects path traversal tokens, separators, null bytes, symlinks, and escapes.
 */
export function resolveSafeSessionFilePath(sessionId: string): string {
  if (typeof sessionId !== "string" || !VALID_ID_RE.test(sessionId)) {
    throw new LocalStorageSecurityError(
      400,
      "INVALID_SESSION_ID",
      "非法的会话 ID，仅允许字母、数字、下划线与连字符。"
    );
  }
  const sessionsDir = getSubdir("sessions");
  const resolved = path.resolve(sessionsDir, `${sessionId}.json`);
  if (!resolved.startsWith(sessionsDir + path.sep)) {
    throw new LocalStorageSecurityError(
      400,
      "PATH_TRAVERSAL_BLOCKED",
      "检测到非法路径访问，已拒绝请求。"
    );
  }
  if (fs.existsSync(resolved)) {
    const stat = fs.lstatSync(resolved);
    if (stat.isSymbolicLink() || !stat.isFile()) {
      throw new LocalStorageSecurityError(
        400,
        "UNSAFE_STORAGE_TARGET",
        "存储目标文件类型异常，已拒绝访问。"
      );
    }
  }
  return resolved;
}

function resolveMemoriesFilePath(fileName: "memories.json" | "verified_memories.json"): string {
  const memDir = getSubdir("memories");
  const resolved = path.resolve(memDir, fileName);
  if (!resolved.startsWith(memDir + path.sep)) {
    throw new LocalStorageSecurityError(
      400,
      "PATH_TRAVERSAL_BLOCKED",
      "检测到非法路径访问，已拒绝请求。"
    );
  }
  if (fs.existsSync(resolved)) {
    const stat = fs.lstatSync(resolved);
    if (stat.isSymbolicLink() || !stat.isFile()) {
      throw new LocalStorageSecurityError(
        400,
        "UNSAFE_STORAGE_TARGET",
        "记忆存储目标文件类型异常，已拒绝访问。"
      );
    }
  }
  return resolved;
}

function atomicWriteJson(filePath: string, payload: unknown, maxBytes: number): void {
  const serialized = JSON.stringify(payload, null, 2);
  const byteSize = Buffer.byteLength(serialized, "utf-8");
  if (byteSize > maxBytes) {
    throw new LocalStorageSecurityError(
      413,
      "PAYLOAD_TOO_LARGE",
      `写入数据体积超出本地存储限制（当前 ${Math.ceil(byteSize / 1024)}KB）。`
    );
  }
  const tmpPath = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  try {
    fs.writeFileSync(tmpPath, serialized, { encoding: "utf-8", mode: 0o600 });
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // Ignore temp cleanup failure
    }
    throw err;
  }
}

function readJsonFileSafe<T>(filePath: string): T | null {
  try {
    if (!fs.existsSync(filePath)) return null;
    const stat = fs.lstatSync(filePath);
    if (stat.isSymbolicLink() || !stat.isFile()) return null;
    const raw = fs.readFileSync(filePath, "utf-8");
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

function sanitizeSafeUrl(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  try {
    const parsed = new URL(raw);
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}

function sanitizeSessionPayload(raw: unknown): StoredChatSession {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new LocalStorageSecurityError(400, "INVALID_SESSION", "会话数据格式无效。");
  }
  const obj = raw as Record<string, unknown>;
  const id = typeof obj.id === "string" ? obj.id.trim() : "";
  if (!VALID_ID_RE.test(id)) {
    throw new LocalStorageSecurityError(
      400,
      "INVALID_SESSION_ID",
      "非法的会话 ID，仅允许字母、数字、下划线与连字符。"
    );
  }

  const now = new Date().toISOString();
  const agentRaw = typeof obj.agentId === "string" ? obj.agentId : "orchestrator";
  const agentId = (
    VALID_AGENTS.has(agentRaw) ? agentRaw : "orchestrator"
  ) as StoredChatSession["agentId"];

  const rawMessages = Array.isArray(obj.messages)
    ? obj.messages.slice(-MAX_MESSAGES_PER_SESSION)
    : [];

  const messages: StoredChatMessage[] = [];
  for (const item of rawMessages) {
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const m = item as Record<string, unknown>;
    const role = m.role === "assistant" ? "assistant" : m.role === "user" ? "user" : null;
    if (!role) continue;
    const content = typeof m.content === "string" ? m.content.slice(0, 32_000) : "";
    const msgId =
      typeof m.id === "string" && VALID_ID_RE.test(m.id.trim())
        ? m.id.trim()
        : `msg-${crypto.randomBytes(6).toString("hex")}`;

    const citations = Array.isArray(m.citations)
      ? m.citations
          .map((c) => {
            if (!c || typeof c !== "object") return null;
            const co = c as Record<string, unknown>;
            const safeUrl = sanitizeSafeUrl(co.url);
            if (!safeUrl) return null;
            return {
              url: safeUrl,
              title: sanitizeString(co.title || safeUrl, 200),
            };
          })
          .filter((x): x is { url: string; title: string } => x !== null)
          .slice(0, 30)
      : undefined;

    messages.push({
      id: msgId,
      role,
      content,
      timestamp: typeof m.timestamp === "string" ? m.timestamp : now,
      ...(typeof m.agentId === "string" && VALID_AGENTS.has(m.agentId)
        ? { agentId: m.agentId }
        : {}),
      ...(typeof m.agentName === "string" ? { agentName: sanitizeString(m.agentName, 60) } : {}),
      ...(typeof m.model === "string" ? { model: sanitizeString(m.model, 80) } : {}),
      ...(typeof m.usedModel === "string" ? { usedModel: sanitizeString(m.usedModel, 80) } : {}),
      ...(typeof m.requestedModel === "string"
        ? { requestedModel: sanitizeString(m.requestedModel, 80) }
        : {}),
      ...(typeof m.fallbackUsed === "boolean" ? { fallbackUsed: m.fallbackUsed } : {}),
      ...(typeof m.fallbackReason === "string"
        ? { fallbackReason: sanitizeString(m.fallbackReason, 240) }
        : {}),
      ...(Array.isArray(m.trace) ? { trace: m.trace.slice(0, 40) } : {}),
      ...(citations && citations.length > 0 ? { citations } : {}),
      ...(Array.isArray(m.memoryProposals)
        ? { memoryProposals: m.memoryProposals.slice(0, 20) }
        : {}),
      ...(typeof m.durationMs === "number" && Number.isFinite(m.durationMs)
        ? { durationMs: Math.max(0, Math.round(m.durationMs)) }
        : {}),
      ...(typeof m.error === "string" ? { error: sanitizeString(m.error, 500) } : {}),
    });
  }

  return {
    id,
    ...(typeof obj.ownerSessionId === "string" && VALID_ID_RE.test(obj.ownerSessionId.trim())
      ? { ownerSessionId: obj.ownerSessionId.trim() }
      : {}),
    title: sanitizeString(obj.title || "新对话", 120) || "新对话",
    agentId,
    createdAt: typeof obj.createdAt === "string" ? obj.createdAt : now,
    updatedAt: typeof obj.updatedAt === "string" ? obj.updatedAt : now,
    messages,
  };
}

function sanitizeMemoryItem(raw: unknown): StoredMemoryItem | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  const id = typeof obj.id === "string" ? obj.id.trim() : "";
  if (!VALID_ID_RE.test(id)) return null;
  const title = sanitizeString(obj.title, 100);
  const content = sanitizeString(obj.content, 4000);
  if (!title || !content) return null;

  const source: StoredMemoryItem["source"] =
    obj.source === "agent_proposed" ? "agent_proposed" : "manual";
  const category: StoredMemoryItem["category"] = VALID_CATEGORIES.has(String(obj.category))
    ? (obj.category as StoredMemoryItem["category"])
    : "knowledge";
  const tags = Array.isArray(obj.tags)
    ? obj.tags
        .filter((t): t is string => typeof t === "string")
        .map((t) => t.trim().slice(0, 24))
        .filter(Boolean)
        .slice(0, 6)
    : [];

  let verified = Boolean(obj.verified);
  let confidence: StoredMemoryItem["confidence"] =
    obj.confidence === "verified" ||
    obj.confidence === "provisional" ||
    obj.confidence === "user_asserted"
      ? obj.confidence
      : verified
        ? "verified"
        : "provisional";

  // Strict security invariant: agent_proposed memories can NEVER self-promote to verified,
  // regardless of caller-supplied schemaVersion!
  if (source === "agent_proposed") {
    verified = false;
    confidence = "provisional";
  }

  const now = new Date().toISOString();
  return {
    id,
    schemaVersion: 2,
    title,
    category,
    content,
    tags,
    authorized: Boolean(obj.authorized),
    source,
    verified,
    confidence,
    ...(typeof obj.conflictWarning === "string"
      ? { conflictWarning: sanitizeString(obj.conflictWarning, 240) }
      : {}),
    createdAt: typeof obj.createdAt === "string" ? obj.createdAt : now,
    updatedAt: typeof obj.updatedAt === "string" ? obj.updatedAt : now,
  };
}

export function listStoredSessions(): StoredChatSession[] {
  const sessionsDir = getSubdir("sessions");
  const entries = fs.readdirSync(sessionsDir);
  const sessions: StoredChatSession[] = [];

  for (const name of entries) {
    if (!name.endsWith(".json")) continue;
    const baseId = name.slice(0, -5);
    if (!VALID_ID_RE.test(baseId)) continue;
    const filePath = path.resolve(sessionsDir, name);
    if (!filePath.startsWith(sessionsDir + path.sep)) continue;
    const loaded = readJsonFileSafe<StoredChatSession>(filePath);
    if (loaded && typeof loaded.id === "string" && VALID_ID_RE.test(loaded.id)) {
      sessions.push(loaded);
    }
  }

  sessions.sort((a, b) => Date.parse(b.updatedAt || "") - Date.parse(a.updatedAt || ""));
  return sessions.slice(0, MAX_SESSIONS);
}

export function getStoredSession(sessionId: string): StoredChatSession | null {
  const filePath = resolveSafeSessionFilePath(sessionId);
  return readJsonFileSafe<StoredChatSession>(filePath);
}

export function saveStoredSession(rawSession: unknown): StoredChatSession {
  const clean = sanitizeSessionPayload(rawSession);
  const filePath = resolveSafeSessionFilePath(clean.id);

  // Enforce session cap cleanly if creating a brand new session file
  if (!fs.existsSync(filePath)) {
    const existing = listStoredSessions();
    if (existing.length >= MAX_SESSIONS) {
      const oldest = existing[existing.length - 1];
      if (oldest) {
        deleteStoredSession(oldest.id);
      }
    }
  }

  atomicWriteJson(filePath, clean, MAX_SESSION_BYTES);
  return clean;
}

export function renameStoredSession(sessionId: string, rawTitle: unknown): StoredChatSession | null {
  const filePath = resolveSafeSessionFilePath(sessionId);
  const existing = readJsonFileSafe<StoredChatSession>(filePath);
  if (!existing) return null;
  const title = sanitizeString(rawTitle, 120);
  if (!title) {
    throw new LocalStorageSecurityError(400, "INVALID_TITLE", "会话标题不能为空。");
  }
  const updated: StoredChatSession = {
    ...existing,
    title,
    updatedAt: new Date().toISOString(),
  };
  atomicWriteJson(filePath, updated, MAX_SESSION_BYTES);
  return updated;
}

export function deleteStoredSession(sessionId: string): boolean {
  const filePath = resolveSafeSessionFilePath(sessionId);
  if (!fs.existsSync(filePath)) return false;
  fs.unlinkSync(filePath);
  return true;
}

export function listStoredSessionsForOwner(ownerSessionId: string): StoredChatSession[] {
  if (!ownerSessionId || !VALID_ID_RE.test(ownerSessionId)) {
    throw new LocalStorageSecurityError(403, "SESSION_REQUIRED", "缺少合法的会话身份。");
  }
  return listStoredSessions().filter((s) => s.ownerSessionId === ownerSessionId);
}

export function getStoredSessionForOwner(
  sessionId: string,
  ownerSessionId: string
): StoredChatSession | null {
  if (!ownerSessionId || !VALID_ID_RE.test(ownerSessionId)) {
    throw new LocalStorageSecurityError(403, "SESSION_REQUIRED", "缺少合法的会话身份。");
  }
  const existing = getStoredSession(sessionId);
  if (!existing) return null;
  if (existing.ownerSessionId !== ownerSessionId) {
    throw new LocalStorageSecurityError(403, "FORBIDDEN", "无权访问其他会话的历史记录。");
  }
  return existing;
}

export function saveStoredSessionForOwner(
  rawSession: unknown,
  ownerSessionId: string
): StoredChatSession {
  if (!ownerSessionId || !VALID_ID_RE.test(ownerSessionId)) {
    throw new LocalStorageSecurityError(403, "SESSION_REQUIRED", "缺少合法的会话身份。");
  }
  const clean = sanitizeSessionPayload(rawSession);
  const existing = getStoredSession(clean.id);
  if (existing && existing.ownerSessionId !== ownerSessionId) {
    throw new LocalStorageSecurityError(403, "FORBIDDEN", "无权覆盖其他会话的历史记录。");
  }
  return saveStoredSession({ ...clean, ownerSessionId });
}

export function renameStoredSessionForOwner(
  sessionId: string,
  rawTitle: unknown,
  ownerSessionId: string
): StoredChatSession | null {
  const existing = getStoredSessionForOwner(sessionId, ownerSessionId);
  if (!existing) return null;
  return renameStoredSession(sessionId, rawTitle);
}

export function deleteStoredSessionForOwner(
  sessionId: string,
  ownerSessionId: string
): boolean {
  const existing = getStoredSessionForOwner(sessionId, ownerSessionId);
  if (!existing) return false;
  return deleteStoredSession(sessionId);
}

export function sanitizeUntrustedMemories(rawItems: unknown): StoredMemoryItem[] {
  if (!Array.isArray(rawItems)) return [];
  const seen = new Set<string>();
  const cleanItems: StoredMemoryItem[] = [];
  for (const entry of rawItems.slice(0, MAX_MEMORIES)) {
    const clean = sanitizeMemoryItem(entry);
    if (!clean || seen.has(clean.id)) continue;
    seen.add(clean.id);
    cleanItems.push(clean);
  }
  return cleanItems;
}

export function listStoredMemories(): {
  items: StoredMemoryItem[];
  verifiedItems: StoredMemoryItem[];
} {
  const allPath = resolveMemoriesFilePath("memories.json");
  const raw = readJsonFileSafe<{ schemaVersion?: number; items?: unknown[] } | unknown[]>(allPath);
  const list = Array.isArray(raw)
    ? raw
    : raw && typeof raw === "object" && Array.isArray(raw.items)
      ? raw.items
      : [];

  const seen = new Set<string>();
  const items: StoredMemoryItem[] = [];
  for (const entry of list) {
    const clean = sanitizeMemoryItem(entry);
    if (!clean || seen.has(clean.id)) continue;
    seen.add(clean.id);
    items.push(clean);
  }
  const verifiedItems = items.filter((item) => item.verified);
  return { items, verifiedItems };
}

export function saveStoredMemories(rawItems: unknown): {
  items: StoredMemoryItem[];
  verifiedCount: number;
} {
  if (!Array.isArray(rawItems)) {
    throw new LocalStorageSecurityError(400, "INVALID_MEMORIES", "记忆列表必须为数组。");
  }

  const seen = new Set<string>();
  const items: StoredMemoryItem[] = [];
  for (const entry of rawItems.slice(0, MAX_MEMORIES)) {
    const clean = sanitizeMemoryItem(entry);
    if (!clean || seen.has(clean.id)) continue;
    seen.add(clean.id);
    items.push(clean);
  }

  const verifiedItems = items.filter((item) => item.verified);
  const now = new Date().toISOString();

  const allPath = resolveMemoriesFilePath("memories.json");
  const verifiedPath = resolveMemoriesFilePath("verified_memories.json");

  atomicWriteJson(
    allPath,
    { schemaVersion: 2, updatedAt: now, items },
    MAX_MEMORIES_BYTES
  );
  atomicWriteJson(
    verifiedPath,
    { schemaVersion: 2, updatedAt: now, items: verifiedItems },
    MAX_MEMORIES_BYTES
  );

  return { items, verifiedCount: verifiedItems.length };
}

const MAX_EXTERNAL_TOOLS = 20;
const MAX_EXTERNAL_TOOLS_BYTES = 256 * 1024;

function resolveRootJsonPath(fileName: "external_tools.json" | "whatsapp_state.json"): string {
  const root = getLocalDataRoot();
  fs.mkdirSync(root, { recursive: true, mode: 0o700 });
  const resolved = path.resolve(root, fileName);
  if (!resolved.startsWith(root + path.sep)) {
    throw new LocalStorageSecurityError(400, "PATH_TRAVERSAL_BLOCKED", "检测到非法路径访问。");
  }
  if (fs.existsSync(resolved)) {
    const st = fs.lstatSync(resolved);
    if (st.isSymbolicLink() || !st.isFile()) {
      throw new LocalStorageSecurityError(400, "UNSAFE_STORAGE_TARGET", "存储目标文件类型异常。");
    }
  }
  return resolved;
}

function sanitizeExternalToolConfig(raw: unknown): ExternalToolConfig | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  const id = typeof obj.id === "string" ? obj.id.trim() : "";
  if (!VALID_ID_RE.test(id)) return null;
  const name = sanitizeString(obj.name, 80);
  const url = sanitizeSafeUrl(obj.url);
  if (!name || !url) return null;

  const policy = resolveExternalToolPolicy({
    method: typeof obj.method === "string" ? obj.method : "GET",
    sideEffect: obj.sideEffect === "write" ? "write" : obj.sideEffect === "read" ? "read" : undefined,
    allowAutoRetry: typeof obj.allowAutoRetry === "boolean" ? obj.allowAutoRetry : undefined,
  });

  let headers: Record<string, string> | undefined;
  if (obj.headers && typeof obj.headers === "object" && !Array.isArray(obj.headers)) {
    const next: Record<string, string> = Object.create(null);
    for (const [k, v] of Object.entries(obj.headers as Record<string, unknown>).slice(0, 12)) {
      const cleanKey = k.trim();
      if (
        typeof v === "string" &&
        cleanKey &&
        !DANGEROUS_KEYS.has(cleanKey.toLowerCase()) &&
        cleanKey.length <= 64 &&
        v.length <= 512 &&
        !/[\r\n]/.test(k + v)
      ) {
        next[cleanKey] = v.trim();
      }
    }
    if (Object.keys(next).length > 0) headers = { ...next };
  }

  return {
    id,
    name,
    description: sanitizeString(obj.description || "", 300),
    url,
    method: policy.method,
    enabled: Boolean(obj.enabled),
    ...(headers ? { headers } : {}),
    sideEffect: policy.sideEffect,
    allowAutoRetry: policy.allowAutoRetry,
  };
}

export function listStoredExternalTools(): ExternalToolConfig[] {
  const filePath = resolveRootJsonPath("external_tools.json");
  const raw = readJsonFileSafe<{ tools?: unknown[] } | unknown[]>(filePath);
  const list = Array.isArray(raw)
    ? raw
    : raw && typeof raw === "object" && Array.isArray(raw.tools)
      ? raw.tools
      : [];
  const seen = new Set<string>();
  const tools: ExternalToolConfig[] = [];
  for (const item of list.slice(0, MAX_EXTERNAL_TOOLS)) {
    const clean = sanitizeExternalToolConfig(item);
    if (!clean || seen.has(clean.id)) continue;
    seen.add(clean.id);
    tools.push(clean);
  }
  return tools;
}

export function saveStoredExternalTools(rawTools: unknown): ExternalToolConfig[] {
  if (!Array.isArray(rawTools)) {
    throw new LocalStorageSecurityError(400, "INVALID_EXTERNAL_TOOLS", "外部工具配置必须为数组。");
  }
  const seen = new Set<string>();
  const tools: ExternalToolConfig[] = [];
  for (const item of rawTools.slice(0, MAX_EXTERNAL_TOOLS)) {
    const clean = sanitizeExternalToolConfig(item);
    if (!clean || seen.has(clean.id)) continue;
    seen.add(clean.id);
    tools.push(clean);
  }
  const filePath = resolveRootJsonPath("external_tools.json");
  atomicWriteJson(
    filePath,
    { schemaVersion: 1, updatedAt: new Date().toISOString(), tools },
    MAX_EXTERNAL_TOOLS_BYTES
  );
  return tools;
}

export interface PersistedWhatsAppState {
  currentModelId?: string;
  lastOwnerJid?: string | null;
  lastBootGreetingAt?: number | null;
  histories: Record<string, Array<{ role: "user" | "assistant"; content: string }>>;
}

export function loadWhatsAppState(): PersistedWhatsAppState {
  const filePath = resolveRootJsonPath("whatsapp_state.json");
  const raw = readJsonFileSafe<Partial<PersistedWhatsAppState>>(filePath);
  if (!raw || typeof raw !== "object") {
    return { histories: {} };
  }
  const histories: PersistedWhatsAppState["histories"] = Object.create(null);
  if (raw.histories && typeof raw.histories === "object" && !Array.isArray(raw.histories)) {
    for (const [chatKey, turns] of Object.entries(raw.histories).slice(0, 20)) {
      if (!chatKey || DANGEROUS_KEYS.has(chatKey.toLowerCase())) continue;
      if (!Array.isArray(turns)) continue;
      histories[chatKey] = turns
        .filter(
          (t): t is { role: "user" | "assistant"; content: string } =>
            Boolean(t) &&
            typeof t === "object" &&
            (t.role === "user" || t.role === "assistant") &&
            typeof t.content === "string"
        )
        .slice(-16)
        .map((t) => ({ role: t.role, content: t.content.slice(0, 4000) }));
    }
  }
  return {
    currentModelId: typeof raw.currentModelId === "string" ? raw.currentModelId : undefined,
    lastOwnerJid: typeof raw.lastOwnerJid === "string" ? raw.lastOwnerJid : null,
    lastBootGreetingAt:
      typeof raw.lastBootGreetingAt === "number" && Number.isFinite(raw.lastBootGreetingAt)
        ? raw.lastBootGreetingAt
        : null,
    histories,
  };
}

export function saveWhatsAppState(state: PersistedWhatsAppState): void {
  const filePath = resolveRootJsonPath("whatsapp_state.json");
  atomicWriteJson(
    filePath,
    {
      currentModelId: state.currentModelId,
      lastOwnerJid: state.lastOwnerJid ?? null,
      lastBootGreetingAt:
        typeof state.lastBootGreetingAt === "number" && Number.isFinite(state.lastBootGreetingAt)
          ? state.lastBootGreetingAt
          : null,
      histories: state.histories,
      updatedAt: new Date().toISOString(),
    },
    512 * 1024
  );
}

