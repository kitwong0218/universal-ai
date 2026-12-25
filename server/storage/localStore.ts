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
  ownerSessionId?: string;
  schemaVersion: number;
  title: string;
  category: "knowledge" | "project" | "progress";
  content: string;
  tags: string[];
  authorized: boolean;
  source: "manual" | "agent_proposed";
  verified: boolean;
  verifiedByServer?: boolean;
  verifiedEvidenceRef?: string;
  verifiedAt?: string;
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

function sanitizeMemoryItem(
  raw: unknown,
  options?: {
    existing?: StoredMemoryItem;
    ownerSessionId?: string;
    trustMode?: "untrusted_client" | "persisted_disk";
  }
): StoredMemoryItem | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  const id = typeof obj.id === "string" ? obj.id.trim() : "";
  if (!VALID_ID_RE.test(id)) return null;
  const title = sanitizeString(obj.title, 100);
  const content = sanitizeString(obj.content, 4000);
  if (!title || !content) return null;

  const existing = options?.existing;
  const trustMode = options?.trustMode ?? "untrusted_client";

  // Immutable provenance: once a memory is marked agent_proposed, a caller can NEVER spoof it to manual.
  const source: StoredMemoryItem["source"] =
    existing?.source === "agent_proposed" || obj.source === "agent_proposed"
      ? "agent_proposed"
      : "manual";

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

  let verified = false;
  let verifiedByServer = false;
  let verifiedEvidenceRef: string | undefined;
  let verifiedAt: string | undefined;
  let authorized = false;
  let confidence: StoredMemoryItem["confidence"] = "provisional";

  if (trustMode === "persisted_disk") {
    // Reject cross-owner record if ownerSessionId was tampered inside an owner-scoped file
    if (
      typeof obj.ownerSessionId === "string" &&
      obj.ownerSessionId.trim() &&
      options?.ownerSessionId &&
      obj.ownerSessionId.trim() !== options.ownerSessionId
    ) {
      return null;
    }
    // Reading our own server-owned JSON file: trust verified flag ONLY when verifiedByServer === true
    if (source !== "agent_proposed" && obj.verified === true && obj.verifiedByServer === true) {
      verified = true;
      verifiedByServer = true;
      verifiedEvidenceRef =
        typeof obj.verifiedEvidenceRef === "string"
          ? sanitizeSafeUrl(obj.verifiedEvidenceRef) ?? undefined
          : undefined;
      verifiedAt = typeof obj.verifiedAt === "string" ? obj.verifiedAt : undefined;
      confidence = "verified";
    }
    authorized = Boolean(obj.authorized);
  } else {
    // untrusted_client: NEVER accept client-supplied verified=true or authorized=true on new/imported items.
    // Preserve server-verified / user-authorized state ONLY if the record already exists on server with unchanged content.
    if (existing) {
      const contentUnchanged = existing.title === title && existing.content === content;
      if (contentUnchanged && existing.source !== "agent_proposed" && existing.verified && existing.verifiedByServer) {
        verified = true;
        verifiedByServer = true;
        verifiedEvidenceRef = existing.verifiedEvidenceRef;
        verifiedAt = existing.verifiedAt;
        confidence = "verified";
      }
      if (contentUnchanged && existing.authorized) {
        authorized = true;
      }
    }
  }

  // Absolute invariant: agent_proposed memories can NEVER be verified or promoted to confidence="verified"
  if (source === "agent_proposed") {
    verified = false;
    verifiedByServer = false;
    verifiedEvidenceRef = undefined;
    verifiedAt = undefined;
    confidence = "provisional";
  }

  const now = new Date().toISOString();
  return {
    id,
    ...(options?.ownerSessionId ? { ownerSessionId: options.ownerSessionId } : {}),
    schemaVersion: 2,
    title,
    category,
    content,
    tags,
    authorized,
    source,
    verified,
    ...(verifiedByServer ? { verifiedByServer: true } : {}),
    ...(verifiedEvidenceRef ? { verifiedEvidenceRef } : {}),
    ...(verifiedAt ? { verifiedAt } : {}),
    confidence,
    ...(typeof obj.conflictWarning === "string"
      ? { conflictWarning: sanitizeString(obj.conflictWarning, 240) }
      : {}),
    createdAt: existing?.createdAt ?? (typeof obj.createdAt === "string" ? obj.createdAt : now),
    updatedAt: now,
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

  const filePath = resolveSafeSessionFilePath(clean.id);
  // Enforce MAX_SESSIONS strictly within this owner's own quota (prevents cross-user eviction DoS)
  if (!fs.existsSync(filePath)) {
    const ownerSessions = listStoredSessionsForOwner(ownerSessionId);
    if (ownerSessions.length >= MAX_SESSIONS) {
      const oldest = ownerSessions[ownerSessions.length - 1];
      if (oldest) {
        deleteStoredSession(oldest.id);
      }
    }
  }
  const bound: StoredChatSession = { ...clean, ownerSessionId };
  atomicWriteJson(filePath, bound, MAX_SESSION_BYTES);
  return bound;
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

function getOwnerScopeDir(ownerSessionId: string): string {
  if (!ownerSessionId || typeof ownerSessionId !== "string" || !VALID_ID_RE.test(ownerSessionId)) {
    throw new LocalStorageSecurityError(403, "SESSION_REQUIRED", "缺少合法的会话身份。");
  }
  const root = getLocalDataRoot();
  const usersDir = path.resolve(root, "users");
  if (!usersDir.startsWith(root + path.sep)) {
    throw new LocalStorageSecurityError(500, "STORAGE_CONFIG_ERROR", "本地用户目录配置非法。");
  }
  const ownerHash = crypto.createHash("sha256").update(ownerSessionId, "utf-8").digest("hex").slice(0, 32);
  const ownerDir = path.resolve(usersDir, ownerHash);
  if (!ownerDir.startsWith(usersDir + path.sep)) {
    throw new LocalStorageSecurityError(400, "PATH_TRAVERSAL_BLOCKED", "检测到非法路径访问。");
  }
  fs.mkdirSync(ownerDir, { recursive: true, mode: 0o700 });
  return ownerDir;
}

function resolveOwnerJsonPath(
  ownerSessionId: string,
  fileName: "memories.json" | "verified_memories.json" | "external_tools.json" | "opportunities.json"
): string {
  const dir = getOwnerScopeDir(ownerSessionId);
  const resolved = path.resolve(dir, fileName);
  if (!resolved.startsWith(dir + path.sep)) {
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

export function sanitizeUntrustedMemories(
  rawItems: unknown,
  ownerSessionId?: string
): StoredMemoryItem[] {
  if (!Array.isArray(rawItems)) return [];
  const existingMap = new Map<string, StoredMemoryItem>();
  if (ownerSessionId && VALID_ID_RE.test(ownerSessionId)) {
    for (const item of listStoredMemoriesForOwner(ownerSessionId).items) {
      existingMap.set(item.id, item);
    }
  }
  const seen = new Set<string>();
  const cleanItems: StoredMemoryItem[] = [];
  for (const entry of rawItems.slice(0, MAX_MEMORIES)) {
    const rawId =
      entry && typeof entry === "object" && typeof (entry as Record<string, unknown>).id === "string"
        ? String((entry as Record<string, unknown>).id).trim()
        : "";
    const clean = sanitizeMemoryItem(entry, {
      existing: rawId ? existingMap.get(rawId) : undefined,
      ownerSessionId,
      trustMode: "untrusted_client",
    });
    if (!clean || seen.has(clean.id)) continue;
    seen.add(clean.id);
    cleanItems.push(clean);
  }
  return cleanItems;
}

export function listStoredMemoriesForOwner(ownerSessionId: string): {
  items: StoredMemoryItem[];
  verifiedItems: StoredMemoryItem[];
} {
  const allPath = resolveOwnerJsonPath(ownerSessionId, "memories.json");
  const raw = readJsonFileSafe<{ schemaVersion?: number; items?: unknown[] } | unknown[]>(allPath);
  const list = Array.isArray(raw)
    ? raw
    : raw && typeof raw === "object" && Array.isArray(raw.items)
      ? raw.items
      : [];

  const seen = new Set<string>();
  const items: StoredMemoryItem[] = [];
  for (const entry of list.slice(0, MAX_MEMORIES)) {
    const clean = sanitizeMemoryItem(entry, { ownerSessionId, trustMode: "persisted_disk" });
    if (!clean || seen.has(clean.id)) continue;
    seen.add(clean.id);
    items.push(clean);
  }
  const verifiedItems = items.filter((item) => item.verified && item.verifiedByServer === true);
  return { items, verifiedItems };
}

function writeOwnerMemories(ownerSessionId: string, items: StoredMemoryItem[]): {
  items: StoredMemoryItem[];
  verifiedCount: number;
} {
  const verifiedItems = items.filter((item) => item.verified && item.verifiedByServer === true);
  const now = new Date().toISOString();
  const allPath = resolveOwnerJsonPath(ownerSessionId, "memories.json");
  const verifiedPath = resolveOwnerJsonPath(ownerSessionId, "verified_memories.json");
  atomicWriteJson(allPath, { schemaVersion: 2, updatedAt: now, ownerSessionId, items }, MAX_MEMORIES_BYTES);
  atomicWriteJson(
    verifiedPath,
    { schemaVersion: 2, updatedAt: now, ownerSessionId, items: verifiedItems },
    MAX_MEMORIES_BYTES
  );
  return { items, verifiedCount: verifiedItems.length };
}

export function saveStoredMemoriesForOwner(
  rawItems: unknown,
  ownerSessionId: string
): {
  items: StoredMemoryItem[];
  verifiedCount: number;
} {
  if (!Array.isArray(rawItems)) {
    throw new LocalStorageSecurityError(400, "INVALID_MEMORIES", "记忆列表必须为数组。");
  }
  const existingMap = new Map<string, StoredMemoryItem>();
  for (const existing of listStoredMemoriesForOwner(ownerSessionId).items) {
    existingMap.set(existing.id, existing);
  }

  const seen = new Set<string>();
  const items: StoredMemoryItem[] = [];
  for (const entry of rawItems.slice(0, MAX_MEMORIES)) {
    const rawObj = entry && typeof entry === "object" && !Array.isArray(entry)
      ? (entry as Record<string, unknown>)
      : null;
    const rawId = rawObj && typeof rawObj.id === "string" ? rawObj.id.trim() : "";
    const existing = rawId ? existingMap.get(rawId) : undefined;
    const clean = sanitizeMemoryItem(entry, {
      existing,
      ownerSessionId,
      trustMode: "untrusted_client",
    });
    if (!clean || seen.has(clean.id)) continue;
    seen.add(clean.id);
    items.push(clean);
  }

  return writeOwnerMemories(ownerSessionId, items);
}

export function authorizeStoredMemoryForOwner(
  memoryId: string,
  authorized: boolean,
  ownerSessionId: string
): StoredMemoryItem | null {
  if (!VALID_ID_RE.test(String(memoryId || "").trim())) {
    throw new LocalStorageSecurityError(400, "INVALID_MEMORY_ID", "非法的记忆条目 ID。");
  }
  const { items } = listStoredMemoriesForOwner(ownerSessionId);
  const idx = items.findIndex((item) => item.id === memoryId.trim());
  if (idx === -1) return null;
  const updated: StoredMemoryItem = {
    ...items[idx],
    authorized: Boolean(authorized),
    ownerSessionId,
    updatedAt: new Date().toISOString(),
  };
  items[idx] = updated;
  writeOwnerMemories(ownerSessionId, items);
  return updated;
}

export function verifyStoredMemoryByServer(
  memoryId: string,
  ownerSessionId: string,
  evidenceRef: string
): StoredMemoryItem | null {
  if (!VALID_ID_RE.test(String(memoryId || "").trim())) {
    throw new LocalStorageSecurityError(400, "INVALID_MEMORY_ID", "非法的记忆条目 ID。");
  }
  const safeEvidenceUrl = sanitizeSafeUrl(evidenceRef);
  if (!safeEvidenceUrl) {
    throw new LocalStorageSecurityError(400, "INVALID_VERIFICATION_EVIDENCE", "服务端核验必须提供合法的 http/https 证据来源。");
  }
  const { items } = listStoredMemoriesForOwner(ownerSessionId);
  const idx = items.findIndex((item) => item.id === memoryId.trim());
  if (idx === -1) return null;
  const prev = items[idx];
  if (prev.source === "agent_proposed") {
    throw new LocalStorageSecurityError(
      403,
      "AGENT_PROPOSED_CANNOT_VERIFY",
      "agent_proposed 提议不得直接提升为已核验记忆，请先由用户核实录入。"
    );
  }
  const now = new Date().toISOString();
  const updated: StoredMemoryItem = {
    ...prev,
    verified: true,
    verifiedByServer: true,
    verifiedEvidenceRef: safeEvidenceUrl,
    verifiedAt: now,
    confidence: "verified",
    ownerSessionId,
    updatedAt: now,
  };
  items[idx] = updated;
  writeOwnerMemories(ownerSessionId, items);
  return updated;
}

export function deleteStoredMemoryForOwner(
  memoryId: string,
  ownerSessionId: string
): boolean {
  if (!VALID_ID_RE.test(String(memoryId || "").trim())) {
    throw new LocalStorageSecurityError(400, "INVALID_MEMORY_ID", "非法的记忆条目 ID。");
  }
  const { items } = listStoredMemoriesForOwner(ownerSessionId);
  const next = items.filter((item) => item.id !== memoryId.trim());
  if (next.length === items.length) return false;
  writeOwnerMemories(ownerSessionId, next);
  return true;
}

export function listStoredMemories(ownerSessionId: string): {
  items: StoredMemoryItem[];
  verifiedItems: StoredMemoryItem[];
} {
  return listStoredMemoriesForOwner(ownerSessionId);
}

export function saveStoredMemories(
  rawItems: unknown,
  ownerSessionId: string
): {
  items: StoredMemoryItem[];
  verifiedCount: number;
} {
  return saveStoredMemoriesForOwner(rawItems, ownerSessionId);
}

const MAX_EXTERNAL_TOOLS = 20;
const MAX_EXTERNAL_TOOLS_BYTES = 256 * 1024;

function resolveRootJsonPath(fileName: "whatsapp_state.json"): string {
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

export function sanitizeExternalToolConfig(raw: unknown): ExternalToolConfig | null {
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

export function listStoredExternalToolsForOwner(ownerSessionId: string): ExternalToolConfig[] {
  const filePath = resolveOwnerJsonPath(ownerSessionId, "external_tools.json");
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

export function saveStoredExternalToolsForOwner(
  rawTools: unknown,
  ownerSessionId: string
): ExternalToolConfig[] {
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
  const filePath = resolveOwnerJsonPath(ownerSessionId, "external_tools.json");
  atomicWriteJson(
    filePath,
    { schemaVersion: 1, updatedAt: new Date().toISOString(), ownerSessionId, tools },
    MAX_EXTERNAL_TOOLS_BYTES
  );
  return tools;
}

export function deleteStoredExternalToolForOwner(
  toolId: string,
  ownerSessionId: string
): boolean {
  if (!VALID_ID_RE.test(String(toolId || "").trim())) {
    throw new LocalStorageSecurityError(400, "INVALID_TOOL_ID", "非法的工具 ID。");
  }
  const tools = listStoredExternalToolsForOwner(ownerSessionId);
  const next = tools.filter((t) => t.id !== toolId.trim());
  if (next.length === tools.length) return false;
  saveStoredExternalToolsForOwner(next, ownerSessionId);
  return true;
}

export function listStoredExternalTools(ownerSessionId: string): ExternalToolConfig[] {
  return listStoredExternalToolsForOwner(ownerSessionId);
}

export function saveStoredExternalTools(
  rawTools: unknown,
  ownerSessionId: string
): ExternalToolConfig[] {
  return saveStoredExternalToolsForOwner(rawTools, ownerSessionId);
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

const MAX_OPPORTUNITIES_PER_OWNER = 200;
const MAX_OPPORTUNITIES_BYTES = 1024 * 1024;

export function listStoredOpportunitiesForOwner<T = Record<string, unknown>>(ownerSessionId: string): T[] {
  const filePath = resolveOwnerJsonPath(ownerSessionId, "opportunities.json");
  const raw = readJsonFileSafe<{ items?: unknown[] } | unknown[]>(filePath);
  const list = Array.isArray(raw)
    ? raw
    : raw && typeof raw === "object" && Array.isArray(raw.items)
      ? raw.items
      : [];
  return list
    .filter((item) => item && typeof item === "object" && !Array.isArray(item))
    .slice(0, MAX_OPPORTUNITIES_PER_OWNER) as T[];
}

export function saveStoredOpportunitiesForOwner<T extends Record<string, unknown>>(
  ownerSessionId: string,
  items: T[]
): T[] {
  const bounded = items.slice(0, MAX_OPPORTUNITIES_PER_OWNER);
  const filePath = resolveOwnerJsonPath(ownerSessionId, "opportunities.json");
  atomicWriteJson(
    filePath,
    {
      schemaVersion: 1,
      updatedAt: new Date().toISOString(),
      ownerSessionId,
      items: bounded,
    },
    MAX_OPPORTUNITIES_BYTES
  );
  return bounded;
}

/**
 * Safely migrates verified server-owned anonymous browser data (from the caller's HMAC-verified
 * uai_sid cookie only—NEVER from client-supplied IDs) into an authenticated user account owner scope.
 */
export function migrateAnonymousOwnerDataToUser(
  anonSessionId: string,
  userOwnerId: string
): { migratedSessions: number; migratedMemories: number; migratedTools: number } {
  if (
    !anonSessionId ||
    !VALID_ID_RE.test(anonSessionId) ||
    !userOwnerId ||
    !VALID_ID_RE.test(userOwnerId) ||
    anonSessionId === userOwnerId
  ) {
    return { migratedSessions: 0, migratedMemories: 0, migratedTools: 0 };
  }

  let migratedSessions = 0;
  let migratedMemories = 0;
  let migratedTools = 0;

  // 1. Migrate sessions strictly belonging to anonSessionId
  const anonSessions = listStoredSessionsForOwner(anonSessionId);
  for (const s of anonSessions) {
    const filePath = resolveSafeSessionFilePath(s.id);
    const reassigned: StoredChatSession = {
      ...s,
      ownerSessionId: userOwnerId,
      updatedAt: new Date().toISOString(),
    };
    atomicWriteJson(filePath, reassigned, MAX_SESSION_BYTES);
    migratedSessions += 1;
  }

  // 2. Merge memories into userOwnerId scope (never elevating untrusted items)
  const anonMemories = listStoredMemoriesForOwner(anonSessionId).items;
  if (anonMemories.length > 0) {
    const existingUserMemories = listStoredMemoriesForOwner(userOwnerId).items;
    const seenIds = new Set(existingUserMemories.map((m) => m.id));
    const merged = [...existingUserMemories];
    for (const m of anonMemories) {
      if (seenIds.has(m.id)) continue;
      seenIds.add(m.id);
      merged.push({ ...m, ownerSessionId: userOwnerId });
      migratedMemories += 1;
    }
    if (migratedMemories > 0) {
      writeOwnerMemories(userOwnerId, merged.slice(0, MAX_MEMORIES));
    }
  }

  // 3. Merge external tools into userOwnerId scope
  const anonTools = listStoredExternalToolsForOwner(anonSessionId);
  if (anonTools.length > 0) {
    const existingUserTools = listStoredExternalToolsForOwner(userOwnerId);
    const seenToolIds = new Set(existingUserTools.map((t) => t.id));
    const mergedTools = [...existingUserTools];
    for (const t of anonTools) {
      if (seenToolIds.has(t.id)) continue;
      seenToolIds.add(t.id);
      mergedTools.push(t);
      migratedTools += 1;
    }
    if (migratedTools > 0) {
      saveStoredExternalToolsForOwner(mergedTools.slice(0, MAX_EXTERNAL_TOOLS), userOwnerId);
    }
  }

  return { migratedSessions, migratedMemories, migratedTools };
}


