import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export type LogLevel = "INFO" | "WARN" | "ERROR";

const DEFAULT_LOG_RETENTION_DAYS = 14;
const LOG_FILENAME_RE = /^universal-ai-(\d{4}-\d{2}-\d{2})\.log$/;

function getDataDir(): string {
  const configured = process.env.LOCAL_DATA_DIR?.trim();
  return configured ? path.resolve(configured) : path.resolve(process.cwd(), "data");
}

export function getLogsDir(): string {
  const dir = path.join(getDataDir(), "logs");
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

export function formatLocalDateKey(now: Date = new Date()): string {
  const y = now.getFullYear();
  const m = String(now.getMonth() + 1).padStart(2, "0");
  const d = String(now.getDate()).padStart(2, "0");
  return `${y}-${m}-${d}`;
}

export function getLogRetentionDays(): number {
  const raw = process.env.LOG_RETENTION_DAYS?.trim();
  const parsed = raw ? Number.parseInt(raw, 10) : DEFAULT_LOG_RETENTION_DAYS;
  if (!Number.isFinite(parsed) || parsed < 1) return DEFAULT_LOG_RETENTION_DAYS;
  return Math.min(365, parsed);
}

/**
 * Appends a structured log line into ./data/logs/universal-ai-YYYY-MM-DD.log.
 * Never throws so logging cannot crash unattended execution.
 */
export function writeAppLog(
  level: LogLevel,
  scope: string,
  message: string,
  now: Date = new Date()
): void {
  const safeScope = String(scope || "app").replace(/[\r\n]/g, " ").slice(0, 40);
  const safeMsg = String(message || "").replace(/\r\n|\r/g, "\n").slice(0, 4000);
  const line = `[${now.toISOString()}] [${level}] [${safeScope}] ${safeMsg}\n`;
  try {
    const dir = getLogsDir();
    const filePath = path.join(dir, `universal-ai-${formatLocalDateKey(now)}.log`);
    fs.appendFileSync(filePath, line, { encoding: "utf8", mode: 0o600 });
  } catch {
    // Non-fatal: never crash app due to disk log errors
  }
}

export function cleanupOldLogs(
  retentionDays: number = getLogRetentionDays(),
  nowMs: number = Date.now()
): number {
  let removed = 0;
  try {
    const dir = getLogsDir();
    const maxAgeMs = Math.max(1, retentionDays) * 24 * 60 * 60 * 1000;
    for (const entry of fs.readdirSync(dir)) {
      if (!LOG_FILENAME_RE.test(entry)) continue;
      const full = path.join(dir, entry);
      try {
        const st = fs.lstatSync(full);
        if (st.isSymbolicLink() || !st.isFile()) continue;
        if (nowMs - st.mtimeMs > maxAgeMs) {
          fs.unlinkSync(full);
          removed += 1;
        }
      } catch {
        // Ignore single file error
      }
    }
  } catch {
    // Ignore dir errors
  }
  return removed;
}

export interface HostHealthMetrics {
  platform: string;
  nodeVersion: string;
  uptimeSeconds: number;
  processRssMb: number;
  processHeapMb: number;
  hostFreeMemMb: number;
  hostTotalMemMb: number;
  hostMemFreePct: number;
  diskFreeGb: number | null;
  diskTotalGb: number | null;
  diskFreePct: number | null;
}

export function getHostHealthMetrics(targetPath?: string): HostHealthMetrics {
  const procMem = process.memoryUsage();
  const totalMem = os.totalmem();
  const freeMem = os.freemem();
  const hostMemFreePct = totalMem > 0 ? Math.round((freeMem / totalMem) * 100) : 0;

  let diskFreeGb: number | null = null;
  let diskTotalGb: number | null = null;
  let diskFreePct: number | null = null;

  try {
    const checkDir = targetPath || getDataDir();
    fs.mkdirSync(checkDir, { recursive: true, mode: 0o700 });
    const statfs = (fs as unknown as {
      statfsSync?: (p: string) => { bsize: number; bavail: number; blocks: number };
    }).statfsSync;
    if (typeof statfs === "function") {
      const s = statfs(checkDir);
      const totalBytes = s.blocks * s.bsize;
      const freeBytes = s.bavail * s.bsize;
      if (totalBytes > 0) {
        diskTotalGb = Number((totalBytes / (1024 ** 3)).toFixed(1));
        diskFreeGb = Number((freeBytes / (1024 ** 3)).toFixed(1));
        diskFreePct = Math.round((freeBytes / totalBytes) * 100);
      }
    }
  } catch {
    // Ignore platforms where statfsSync is unavailable
  }

  return {
    platform: process.platform,
    nodeVersion: process.version,
    uptimeSeconds: Math.round(process.uptime()),
    processRssMb: Number((procMem.rss / (1024 ** 2)).toFixed(1)),
    processHeapMb: Number((procMem.heapUsed / (1024 ** 2)).toFixed(1)),
    hostFreeMemMb: Math.round(freeMem / (1024 ** 2)),
    hostTotalMemMb: Math.round(totalMem / (1024 ** 2)),
    hostMemFreePct,
    diskFreeGb,
    diskTotalGb,
    diskFreePct,
  };
}
