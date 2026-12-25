import fs from "fs";
import path from "path";

export interface DailyUsageSnapshot {
  date: string; // YYYY-MM-DD (local timezone)
  totalCalls: number;
  ownerCalls: number;
  scheduledCalls: number;
  fallbackCalls: number;
  byProvider: Record<string, number>;
  byModel: Record<string, number>;
  threshold: number;
  pausedLowPriority: boolean;
  updatedAt: string;
}

const DEFAULT_DAILY_QUOTA_THRESHOLD = 200;

function getDataDir(): string {
  const configured = process.env.LOCAL_DATA_DIR?.trim();
  const base = configured ? path.resolve(configured) : path.resolve(process.cwd(), "data");
  return base;
}

function getUsageFilePath(): string {
  return path.join(getDataDir(), "usage.json");
}

export function getDailyQuotaThreshold(): number {
  const raw = process.env.DAILY_QUOTA_THRESHOLD?.trim();
  if (!raw) return DEFAULT_DAILY_QUOTA_THRESHOLD;
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    return DEFAULT_DAILY_QUOTA_THRESHOLD;
  }
  return parsed;
}

function getTodayKey(now: Date = new Date()): string {
  const y = now.getFullYear();
  const m = String(now.getMonth() + 1).padStart(2, "0");
  const d = String(now.getDate()).padStart(2, "0");
  return `${y}-${m}-${d}`;
}

function createEmptySnapshot(date: string): DailyUsageSnapshot {
  const threshold = getDailyQuotaThreshold();
  return {
    date,
    totalCalls: 0,
    ownerCalls: 0,
    scheduledCalls: 0,
    fallbackCalls: 0,
    byProvider: {},
    byModel: {},
    threshold,
    pausedLowPriority: false,
    updatedAt: new Date().toISOString(),
  };
}

function atomicWriteJson(filePath: string, data: unknown): void {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmpPath = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2), {
    encoding: "utf8",
    mode: 0o600,
  });
  fs.renameSync(tmpPath, filePath);
}

function loadRawUsage(now: Date = new Date()): DailyUsageSnapshot {
  const today = getTodayKey(now);
  const filePath = getUsageFilePath();
  if (!fs.existsSync(filePath)) {
    return createEmptySnapshot(today);
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, "utf8")) as Partial<DailyUsageSnapshot>;
    if (parsed.date !== today) {
      return createEmptySnapshot(today);
    }
    const threshold = getDailyQuotaThreshold();
    const totalCalls = typeof parsed.totalCalls === "number" && parsed.totalCalls >= 0 ? parsed.totalCalls : 0;
    return {
      date: today,
      totalCalls,
      ownerCalls: typeof parsed.ownerCalls === "number" && parsed.ownerCalls >= 0 ? parsed.ownerCalls : 0,
      scheduledCalls:
        typeof parsed.scheduledCalls === "number" && parsed.scheduledCalls >= 0 ? parsed.scheduledCalls : 0,
      fallbackCalls:
        typeof parsed.fallbackCalls === "number" && parsed.fallbackCalls >= 0 ? parsed.fallbackCalls : 0,
      byProvider: parsed.byProvider && typeof parsed.byProvider === "object" ? { ...parsed.byProvider } : {},
      byModel: parsed.byModel && typeof parsed.byModel === "object" ? { ...parsed.byModel } : {},
      threshold,
      pausedLowPriority: totalCalls >= threshold,
      updatedAt: typeof parsed.updatedAt === "string" ? parsed.updatedAt : now.toISOString(),
    };
  } catch {
    return createEmptySnapshot(today);
  }
}

export function getUsageSnapshot(now: Date = new Date()): DailyUsageSnapshot {
  return loadRawUsage(now);
}

export function recordModelUsage(params: {
  provider: string;
  model: string;
  isScheduled?: boolean;
  isFallback?: boolean;
  now?: Date;
}): DailyUsageSnapshot {
  const now = params.now ?? new Date();
  const snapshot = loadRawUsage(now);
  snapshot.totalCalls += 1;
  if (params.isScheduled) {
    snapshot.scheduledCalls += 1;
  } else {
    snapshot.ownerCalls += 1;
  }
  if (params.isFallback) {
    snapshot.fallbackCalls += 1;
  }
  const safeProvider = String(params.provider || "unknown").slice(0, 64);
  const safeModel = String(params.model || "unknown").slice(0, 128);
  snapshot.byProvider[safeProvider] = (snapshot.byProvider[safeProvider] ?? 0) + 1;
  snapshot.byModel[safeModel] = (snapshot.byModel[safeModel] ?? 0) + 1;
  snapshot.threshold = getDailyQuotaThreshold();
  snapshot.pausedLowPriority = snapshot.totalCalls >= snapshot.threshold;
  snapshot.updatedAt = now.toISOString();

  atomicWriteJson(getUsageFilePath(), snapshot);
  return snapshot;
}

export function canRunScheduledTask(now: Date = new Date()): {
  allowed: boolean;
  snapshot: DailyUsageSnapshot;
  reason?: string;
} {
  const snapshot = loadRawUsage(now);
  if (snapshot.totalCalls >= snapshot.threshold) {
    return {
      allowed: false,
      snapshot,
      reason: `已达今日配额保护阈值（${snapshot.totalCalls}/${snapshot.threshold}），已自动暂停低优先级定时巡检，管理员主动指令不受影响。`,
    };
  }
  return { allowed: true, snapshot };
}

export function formatQuotaSummary(now: Date = new Date()): string {
  const s = loadRawUsage(now);
  const providerLines = Object.entries(s.byProvider)
    .sort((a, b) => b[1] - a[1])
    .map(([k, v]) => `  - ${k}: ${v}`)
    .join("\n");

  const statusText = s.pausedLowPriority
    ? "⚠️ 已触发高水位保护（暂停低优先级定时任务，保留本人手动指令）"
    : "✅ 正常运行中";

  return [
    `📊 今日模型调用配额（${s.date}）`,
    `状态：${statusText}`,
    `总调用：${s.totalCalls} / ${s.threshold}（主动指令 ${s.ownerCalls} · 定时巡检 ${s.scheduledCalls} · 自动降级 ${s.fallbackCalls}）`,
    providerLines ? `通道分布：\n${providerLines}` : "通道分布：暂无调用记录",
  ].join("\n");
}
