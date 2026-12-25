import type { MemoryCategory, MemoryItem } from "../types/universal";

const STORAGE_KEY = "universal_ai_memories_v1";

export interface MemoryConflictCheckResult {
  hasDuplicate: boolean;
  duplicateItem?: MemoryItem;
  hasConflict: boolean;
  conflictItem?: MemoryItem;
  warning?: string;
}

export function checkMemoryConflict(
  candidate: { title: string; content: string; category?: MemoryCategory },
  existingItems: MemoryItem[],
  excludeId?: string
): MemoryConflictCheckResult {
  const normTitle = candidate.title.trim().toLowerCase();
  const normContent = candidate.content.trim().toLowerCase();

  for (const item of existingItems) {
    if (excludeId && item.id === excludeId) continue;
    const itemTitle = item.title.trim().toLowerCase();
    const itemContent = item.content.trim().toLowerCase();

    // Exact duplicate title or content
    if (normTitle === itemTitle || normContent === itemContent) {
      return {
        hasDuplicate: true,
        duplicateItem: item,
        hasConflict: false,
        warning: `已存在同名或相同内容的记忆条目：[${item.title}]，建议直接查看或更新已有记录。`,
      };
    }

    // High overlap title check for same category
    if (
      item.category === candidate.category &&
      (normTitle.includes(itemTitle) || itemTitle.includes(normTitle)) &&
      normTitle.length > 4
    ) {
      const hasContradictionWords =
        normContent.includes("不是") ||
        normContent.includes("相反") ||
        normContent.includes("已废弃") ||
        normContent.includes("错误") ||
        normContent.includes("更正") ||
        normContent.includes("取代");
      return {
        hasDuplicate: false,
        hasConflict: hasContradictionWords,
        conflictItem: item,
        warning: hasContradictionWords
          ? `检测到与现有条目 [${item.title}] 存在可能的事实更正或冲突，请核验是否需要覆盖更新。`
          : `条目标题与现有记忆 [${item.title}] 高度相似，请确认是否为补充内容。`,
      };
    }
  }

  return { hasDuplicate: false, hasConflict: false };
}

export interface MemoryRepository {
  list(): MemoryItem[];
  saveAll(items: MemoryItem[]): void;
  add(input: {
    title: string;
    category: MemoryCategory;
    content: string;
    tags: string[];
    authorized: boolean;
    source: MemoryItem["source"];
    verified?: boolean;
    confidence?: "verified" | "provisional" | "user_asserted";
    conflictWarning?: string;
  }): MemoryItem;
  update(id: string, patch: Partial<Omit<MemoryItem, "id" | "createdAt">>): MemoryItem | null;
  remove(id: string): void;
  checkConflict(
    candidate: { title: string; content: string; category?: MemoryCategory },
    excludeId?: string
  ): MemoryConflictCheckResult;
  exportJson(): string;
  importJson(raw: string): { added: number; skipped: number };
}

function generateId(): string {
  return `mem-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 7)}`;
}

export const MEMORY_SCHEMA_VERSION = 2;
export const MAX_MEMORY_IMPORT_BYTES = 512 * 1024;
const VALID_CATEGORIES = new Set<MemoryCategory>(["knowledge", "project", "progress"]);

export interface MemoryStorageEnvelope {
  schemaVersion: number;
  items: MemoryItem[];
}

export interface MemoryMigrationResult {
  items: MemoryItem[];
  migratedCount: number;
  droppedCount: number;
}

/**
 * Idempotent v1 -> v2 memory item migration:
 * - Legacy agent_proposed items with verified=true are downgraded to verified=false & confidence="provisional".
 * - Missing `verified` defaults to false.
 * - Valid existing entries are preserved without mutation on repeated runs.
 */
export function migrateMemoryItem(raw: unknown): MemoryItem | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const item = raw as Record<string, unknown>;
  if (typeof item.id !== "string" || typeof item.title !== "string" || typeof item.content !== "string") {
    return null;
  }

  const title = item.title.trim().slice(0, 100);
  const content = item.content.trim().slice(0, 4000);
  if (!title || !content) return null;

  const currentVersion = typeof item.schemaVersion === "number" ? item.schemaVersion : 1;
  const source: MemoryItem["source"] =
    item.source === "agent_proposed" ? "agent_proposed" : "manual";
  const category: MemoryCategory = VALID_CATEGORIES.has(item.category as MemoryCategory)
    ? (item.category as MemoryCategory)
    : "knowledge";
  const tags = Array.isArray(item.tags)
    ? item.tags
        .filter((t): t is string => typeof t === "string")
        .map((t) => t.trim().slice(0, 24))
        .filter(Boolean)
        .slice(0, 6)
    : [];

  let verified = typeof item.verified === "boolean" ? item.verified : false;
  let confidence: MemoryItem["confidence"] =
    item.confidence === "verified" ||
    item.confidence === "provisional" ||
    item.confidence === "user_asserted"
      ? item.confidence
      : verified
        ? "verified"
        : "provisional";

  // Security migration fix: legacy v1 agent_proposed items must never remain implicitly verified
  if (currentVersion < MEMORY_SCHEMA_VERSION && source === "agent_proposed") {
    verified = false;
    confidence = "provisional";
  }

  const now = new Date().toISOString();
  return {
    id: item.id,
    schemaVersion: MEMORY_SCHEMA_VERSION,
    title,
    category,
    content,
    tags,
    authorized: Boolean(item.authorized),
    source,
    verified,
    confidence,
    conflictWarning: typeof item.conflictWarning === "string" ? item.conflictWarning : undefined,
    createdAt: typeof item.createdAt === "string" ? item.createdAt : now,
    updatedAt: typeof item.updatedAt === "string" ? item.updatedAt : now,
  };
}

export function migrateMemoryCollection(rawData: unknown): MemoryMigrationResult {
  const rawList: unknown[] = Array.isArray(rawData)
    ? rawData
    : rawData &&
        typeof rawData === "object" &&
        !Array.isArray(rawData) &&
        Array.isArray((rawData as { items?: unknown }).items)
      ? (rawData as { items: unknown[] }).items
      : [];

  const seenIds = new Set<string>();
  const items: MemoryItem[] = [];
  let migratedCount = 0;
  let droppedCount = 0;

  for (const candidate of rawList) {
    const migrated = migrateMemoryItem(candidate);
    if (!migrated || seenIds.has(migrated.id)) {
      droppedCount += 1;
      continue;
    }
    seenIds.add(migrated.id);
    const orig = candidate as Record<string, unknown>;
    if (
      orig.schemaVersion !== MEMORY_SCHEMA_VERSION ||
      orig.verified !== migrated.verified ||
      orig.confidence !== migrated.confidence
    ) {
      migratedCount += 1;
    }
    items.push(migrated);
  }

  return { items, migratedCount, droppedCount };
}

/**
 * Parses and sanitizes untrusted JSON memory backup input:
 * - Enforces <= 512KB byte size cap.
 * - Enforces strict field type validation.
 * - Strips/ignores imported `verified`, `confidence`, `authorized`, and `source` trust flags.
 * - Skips duplicate IDs safely without throwing or overwriting.
 */
export function parseAndSanitizeMemoryImport(
  raw: string,
  existingItems: MemoryItem[]
): { additions: MemoryItem[]; added: number; skipped: number } {
  if (typeof raw !== "string") {
    throw new Error("导入内容必须为 JSON 字符串。");
  }
  const byteSize = new TextEncoder().encode(raw).byteLength;
  if (byteSize > MAX_MEMORY_IMPORT_BYTES) {
    throw new Error(`导入文件体积超出限制（最大允许 512KB，当前 ${Math.ceil(byteSize / 1024)}KB）。`);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("JSON 解析失败，请检查文件格式。");
  }

  let incoming: unknown[];
  if (Array.isArray(parsed)) {
    incoming = parsed;
  } else if (
    parsed &&
    typeof parsed === "object" &&
    !Array.isArray(parsed) &&
    Array.isArray((parsed as { items?: unknown }).items)
  ) {
    incoming = (parsed as { items: unknown[] }).items;
  } else {
    throw new Error("JSON 结构无效：缺少记忆条目数组。");
  }

  const knownIds = new Set(existingItems.map((e) => e.id));
  const additions: MemoryItem[] = [];
  let skipped = 0;

  for (const candidate of incoming) {
    if (!candidate || typeof candidate !== "object" || Array.isArray(candidate)) {
      skipped += 1;
      continue;
    }
    const c = candidate as Record<string, unknown>;
    if (typeof c.title !== "string" || typeof c.content !== "string") {
      skipped += 1;
      continue;
    }

    const cleanTitle = c.title.trim().slice(0, 100);
    const cleanContent = c.content.trim().slice(0, 4000);
    if (!cleanTitle || !cleanContent) {
      skipped += 1;
      continue;
    }

    if (typeof c.id === "string") {
      const candidateId = c.id.trim();
      if (candidateId && knownIds.has(candidateId)) {
        // Safely skip duplicate IDs without exception or overwriting existing records
        skipped += 1;
        continue;
      }
    }

    const finalId =
      typeof c.id === "string" && c.id.trim().length > 0 && c.id.trim().length <= 128
        ? c.id.trim()
        : generateId();

    const cleanTags = Array.isArray(c.tags)
      ? c.tags
          .filter((t): t is string => typeof t === "string")
          .map((t) => t.trim().slice(0, 24))
          .filter(Boolean)
          .slice(0, 6)
      : [];

    const now = new Date().toISOString();
    // Security: Always ignore incoming verified / confidence / authorized / spoofed source fields.
    // Neither manual nor agent_proposed imports grant any trust (always verified=false, authorized=false, provisional).
    additions.push({
      id: finalId,
      schemaVersion: MEMORY_SCHEMA_VERSION,
      title: cleanTitle,
      category: VALID_CATEGORIES.has(c.category as MemoryCategory)
        ? (c.category as MemoryCategory)
        : "knowledge",
      content: cleanContent,
      tags: cleanTags,
      authorized: false,
      source: "manual",
      verified: false,
      confidence: "provisional",
      conflictWarning: undefined,
      createdAt: typeof c.createdAt === "string" ? c.createdAt : now,
      updatedAt: now,
    });
    knownIds.add(finalId);
  }

  return { additions, added: additions.length, skipped };
}

function readStorage(): MemoryItem[] {
  if (typeof localStorage === "undefined") return [];
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    const { items, migratedCount, droppedCount } = migrateMemoryCollection(parsed);
    const isEnvelope =
      Boolean(parsed) &&
      typeof parsed === "object" &&
      !Array.isArray(parsed) &&
      (parsed as { schemaVersion?: unknown }).schemaVersion === MEMORY_SCHEMA_VERSION;
    if (!isEnvelope || migratedCount > 0 || droppedCount > 0) {
      writeStorage(items);
    }
    return items;
  } catch {
    return [];
  }
}

function writeStorage(items: MemoryItem[]): void {
  if (typeof localStorage === "undefined") return;
  const envelope: MemoryStorageEnvelope = {
    schemaVersion: MEMORY_SCHEMA_VERSION,
    items: items.map((item) => ({ ...item, schemaVersion: MEMORY_SCHEMA_VERSION })),
  };
  localStorage.setItem(STORAGE_KEY, JSON.stringify(envelope));
}

export const localMemoryRepository: MemoryRepository = {
  list() {
    return readStorage();
  },
  saveAll(items) {
    writeStorage(items);
  },
  checkConflict(candidate, excludeId) {
    const items = readStorage();
    return checkMemoryConflict(candidate, items, excludeId);
  },
  add(input) {
    const items = readStorage();
    const conflictCheck = checkMemoryConflict(input, items);
    const now = new Date().toISOString();
    const resolvedVerified = false;
    const resolvedConfidence: MemoryItem["confidence"] = "provisional";
    const item: MemoryItem = {
      id: generateId(),
      schemaVersion: MEMORY_SCHEMA_VERSION,
      title: input.title.trim().slice(0, 100),
      category: VALID_CATEGORIES.has(input.category) ? input.category : "knowledge",
      content: input.content.trim().slice(0, 4000),
      tags: input.tags
        .map((t) => t.trim().slice(0, 24))
        .filter(Boolean)
        .slice(0, 6),
      authorized: input.authorized,
      source: input.source,
      verified: resolvedVerified,
      confidence: resolvedConfidence,
      conflictWarning: conflictCheck.warning,
      createdAt: now,
      updatedAt: now,
    };
    const next = [item, ...items];
    writeStorage(next);
    return item;
  },
  update(id, patch) {
    const items = readStorage();
    const idx = items.findIndex((item) => item.id === id);
    if (idx === -1) return null;
    const prev = items[idx];
    // Security invariant: once a memory is marked agent_proposed, source CANNOT be spoofed to manual.
    const nextSource: MemoryItem["source"] =
      prev.source === "agent_proposed" || patch.source === "agent_proposed"
        ? "agent_proposed"
        : "manual";
    // Client-side update may never self-promote verified=true (must come from server verification).
    // If title/content changes, reset verified back to false/provisional.
    const contentChanged =
      (typeof patch.title === "string" && patch.title !== prev.title) ||
      (typeof patch.content === "string" && patch.content !== prev.content);
    const nextVerified =
      nextSource === "agent_proposed" || contentChanged ? false : prev.verified;
    const nextConfidence: MemoryItem["confidence"] =
      nextSource === "agent_proposed" || !nextVerified
        ? "provisional"
        : prev.confidence;
    const updated: MemoryItem = {
      ...prev,
      ...patch,
      id: prev.id,
      createdAt: prev.createdAt,
      source: nextSource,
      verified: nextVerified,
      confidence: nextConfidence,
      schemaVersion: MEMORY_SCHEMA_VERSION,
      updatedAt: new Date().toISOString(),
    };
    const next = [...items];
    next[idx] = updated;
    writeStorage(next);
    return updated;
  },
  remove(id) {
    const items = readStorage().filter((item) => item.id !== id);
    writeStorage(items);
  },
  exportJson() {
    return JSON.stringify(
      {
        schema: "universal-ai-memory-v2",
        schemaVersion: MEMORY_SCHEMA_VERSION,
        exportedAt: new Date().toISOString(),
        items: readStorage(),
      },
      null,
      2
    );
  },
  importJson(raw) {
    const existing = readStorage();
    const { additions, added, skipped } = parseAndSanitizeMemoryImport(raw, existing);
    if (additions.length > 0) {
      writeStorage([...additions, ...existing]);
    }
    return { added, skipped };
  },
};
