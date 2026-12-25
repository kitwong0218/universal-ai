import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { writeAppLog } from "./logger.ts";

const DEFAULT_BACKUP_RETENTION_DAYS = 7;
const MAX_SINGLE_FILE_BYTES = 5 * 1024 * 1024;
const MAX_TOTAL_FILES = 500;
const BACKUP_FILENAME_RE = /^lingxi-backup-(\d{4}-\d{2}-\d{2})-(\d{6})\.json\.gz$/;

const DATA_CONFIG_FILES = [
  "accounts.json",
  "evolution_lessons.json",
  "external_tools.json",
  "schedules.json",
  "allowed_apps.json",
  "whatsapp_state.json",
  "pending_confirmations.json",
  "usage.json",
];

let backupTimer: NodeJS.Timeout | null = null;
let lastDailyBackupDate = "";

function getDataDir(): string {
  const configured = process.env.LOCAL_DATA_DIR?.trim();
  return configured ? path.resolve(configured) : path.resolve(process.cwd(), "data");
}

function getWorkspaceDir(): string {
  const configured = process.env.WORKSPACE_DIR?.trim();
  return configured ? path.resolve(configured) : path.resolve(process.cwd(), "workspace");
}

export function getBackupsDir(): string {
  const configured = process.env.BACKUP_DIR?.trim();
  const dir = configured ? path.resolve(configured) : path.resolve(process.cwd(), "backups");
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

export function getBackupRetentionDays(): number {
  const raw = process.env.BACKUP_RETENTION_DAYS?.trim();
  const parsed = raw ? Number.parseInt(raw, 10) : DEFAULT_BACKUP_RETENTION_DAYS;
  if (!Number.isFinite(parsed) || parsed < 1) return DEFAULT_BACKUP_RETENTION_DAYS;
  return Math.min(90, parsed);
}

function formatBackupTimestamp(now: Date): { dateKey: string; timeKey: string } {
  const y = now.getFullYear();
  const m = String(now.getMonth() + 1).padStart(2, "0");
  const d = String(now.getDate()).padStart(2, "0");
  const hh = String(now.getHours()).padStart(2, "0");
  const mm = String(now.getMinutes()).padStart(2, "0");
  const ss = String(now.getSeconds()).padStart(2, "0");
  return { dateKey: `${y}-${m}-${d}`, timeKey: `${hh}${mm}${ss}` };
}

export interface BackupArchiveEntry {
  archivePath: string;
  sha256: string;
  sizeBytes: number;
  contentBase64: string;
}

export interface BackupResult {
  ok: boolean;
  fileName: string;
  filePath: string;
  fileCount: number;
  rawBytes: number;
  compressedBytes: number;
  removedOldCount: number;
  createdAt: string;
}

function collectRegularFile(
  absPath: string,
  archivePath: string,
  entries: BackupArchiveEntry[],
  counters: { rawBytes: number }
): void {
  if (entries.length >= MAX_TOTAL_FILES) return;
  try {
    if (!fs.existsSync(absPath)) return;
    const st = fs.lstatSync(absPath);
    if (st.isSymbolicLink() || !st.isFile()) return;
    if (st.size > MAX_SINGLE_FILE_BYTES) return;
    const buf = fs.readFileSync(absPath);
    entries.push({
      archivePath,
      sha256: crypto.createHash("sha256").update(buf).digest("hex"),
      sizeBytes: buf.byteLength,
      contentBase64: buf.toString("base64"),
    });
    counters.rawBytes += buf.byteLength;
  } catch {
    // Skip unreadable single files without aborting backup
  }
}

function collectDirectoryRecursive(
  absDir: string,
  archivePrefix: string,
  entries: BackupArchiveEntry[],
  counters: { rawBytes: number },
  depth = 0
): void {
  if (depth > 4 || entries.length >= MAX_TOTAL_FILES) return;
  if (!fs.existsSync(absDir)) return;
  try {
    const dirStat = fs.lstatSync(absDir);
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) return;
    for (const name of fs.readdirSync(absDir)) {
      if (entries.length >= MAX_TOTAL_FILES) break;
      const full = path.join(absDir, name);
      const rel = `${archivePrefix}/${name}`;
      try {
        const st = fs.lstatSync(full);
        if (st.isSymbolicLink()) continue;
        if (st.isDirectory()) {
          collectDirectoryRecursive(full, rel, entries, counters, depth + 1);
        } else if (st.isFile()) {
          collectRegularFile(full, rel, entries, counters);
        }
      } catch {
        // Ignore single entry error
      }
    }
  } catch {
    // Ignore dir errors
  }
}

/**
 * Deletes only expired `lingxi-backup-YYYY-MM-DD-HHmmss.json.gz` files strictly inside backups dir.
 * Never deletes symlinks or non-matching files.
 */
export function cleanupOldBackups(
  retentionDays: number = getBackupRetentionDays(),
  nowMs: number = Date.now()
): number {
  let removed = 0;
  try {
    const dir = getBackupsDir();
    const maxAgeMs = Math.max(1, retentionDays) * 24 * 60 * 60 * 1000;
    for (const entry of fs.readdirSync(dir)) {
      if (!BACKUP_FILENAME_RE.test(entry)) continue;
      const full = path.join(dir, entry);
      try {
        const st = fs.lstatSync(full);
        if (st.isSymbolicLink() || !st.isFile()) continue;
        if (nowMs - st.mtimeMs > maxAgeMs) {
          fs.unlinkSync(full);
          removed += 1;
        }
      } catch {
        // Ignore single delete error
      }
    }
  } catch {
    // Ignore dir error
  }
  return removed;
}

export function listBackups(): Array<{
  fileName: string;
  sizeBytes: number;
  mtimeIso: string;
}> {
  try {
    const dir = getBackupsDir();
    const list: Array<{ fileName: string; sizeBytes: number; mtimeIso: string }> = [];
    for (const entry of fs.readdirSync(dir)) {
      if (!BACKUP_FILENAME_RE.test(entry)) continue;
      const full = path.join(dir, entry);
      try {
        const st = fs.lstatSync(full);
        if (st.isSymbolicLink() || !st.isFile()) continue;
        list.push({
          fileName: entry,
          sizeBytes: st.size,
          mtimeIso: new Date(st.mtimeMs).toISOString(),
        });
      } catch {
        // Ignore unreadable file
      }
    }
    return list.sort((a, b) => b.fileName.localeCompare(a.fileName));
  } catch {
    return [];
  }
}

/**
 * Packages memory store, config files, evolution lessons, and workspace skills
 * into a cross-platform gzipped JSON cold backup archive (excluding whatsapp-auth credentials).
 */
export function createColdBackup(options?: {
  now?: Date;
  retentionDays?: number;
}): BackupResult {
  const now = options?.now ?? new Date();
  const retentionDays = options?.retentionDays ?? getBackupRetentionDays();
  const dataDir = getDataDir();
  const workspaceDir = getWorkspaceDir();
  const backupsDir = getBackupsDir();

  const entries: BackupArchiveEntry[] = [];
  const counters = { rawBytes: 0 };

  // 1. Memories store (legacy ./data/memories/ + per-user ./data/users/)
  collectDirectoryRecursive(path.join(dataDir, "memories"), "data/memories", entries, counters);
  collectDirectoryRecursive(path.join(dataDir, "users"), "data/users", entries, counters);

  // 2. Config, evolution lessons, schedules, shared tools, WhatsApp state
  for (const relName of DATA_CONFIG_FILES) {
    collectRegularFile(path.join(dataDir, relName), `data/${relName}`, entries, counters);
  }

  // 3. Skill playbooks (./workspace/skills/)
  collectDirectoryRecursive(path.join(workspaceDir, "skills"), "workspace/skills", entries, counters);

  const { dateKey, timeKey } = formatBackupTimestamp(now);
  const fileName = `lingxi-backup-${dateKey}-${timeKey}.json.gz`;
  const filePath = path.join(backupsDir, fileName);

  const payload = {
    schemaVersion: 1,
    app: "Universal AI (灵犀)",
    createdAt: now.toISOString(),
    fileCount: entries.length,
    rawBytes: counters.rawBytes,
    entries,
  };

  const compressed = zlib.gzipSync(Buffer.from(JSON.stringify(payload), "utf8"), { level: 6 });
  const tmpPath = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  fs.writeFileSync(tmpPath, compressed, { mode: 0o600 });
  fs.renameSync(tmpPath, filePath);

  const removedOldCount = cleanupOldBackups(retentionDays, now.getTime());
  lastDailyBackupDate = dateKey;

  writeAppLog(
    "INFO",
    "backup",
    `冷备份完成：${fileName}（${entries.length} 个文件，${(compressed.byteLength / 1024).toFixed(1)} KB，清理过期 ${removedOldCount} 份）`,
    now
  );

  return {
    ok: true,
    fileName,
    filePath,
    fileCount: entries.length,
    rawBytes: counters.rawBytes,
    compressedBytes: compressed.byteLength,
    removedOldCount,
    createdAt: now.toISOString(),
  };
}

export function formatBackupStatusReply(result: BackupResult): string {
  const kb = (result.compressedBytes / 1024).toFixed(1);
  const rawKb = (result.rawBytes / 1024).toFixed(1);
  const totalKept = listBackups().length;
  return [
    "💾 灵犀冷备份已完成",
    `- 备份文件：${result.fileName}`,
    `- 打包内容：${result.fileCount} 个文件（记忆库 / 配置 / 进化经验 / 技能手册）`,
    `- 体积压缩：${rawKb} KB → ${kb} KB（已安全排除登录凭证）`,
    `- 轮换清理：本次清理过期 ${result.removedOldCount} 份（保留最近 ${getBackupRetentionDays()} 天，当前共 ${totalKept} 份）`,
  ].join("\n");
}

export function hasBackupForDate(dateKey: string): boolean {
  const prefix = `lingxi-backup-${dateKey}-`;
  return listBackups().some((item) => item.fileName.startsWith(prefix));
}

export function shouldRunDailyBackupNow(now: Date = new Date()): boolean {
  const { dateKey } = formatBackupTimestamp(now);
  if (lastDailyBackupDate === dateKey) return false;
  if (hasBackupForDate(dateKey)) {
    lastDailyBackupDate = dateKey;
    return false;
  }
  return true;
}

export function runDailyBackupIfNeeded(now: Date = new Date()): BackupResult | null {
  if (!shouldRunDailyBackupNow(now)) return null;
  try {
    return createColdBackup({ now });
  } catch (err) {
    writeAppLog("ERROR", "backup", `自动冷备份失败: ${err instanceof Error ? err.message : String(err)}`);
    return null;
  }
}

export function startDailyBackupScheduler(): void {
  if (backupTimer) return;
  if (process.env.ENABLE_AUTO_BACKUP === "false") return;
  // Check once on startup (if today has no backup yet) and every 30 minutes thereafter
  runDailyBackupIfNeeded();
  backupTimer = setInterval(() => {
    const now = new Date();
    // Midnight window or missed day catch-up
    if (now.getHours() < 5 || !hasBackupForDate(formatBackupTimestamp(now).dateKey)) {
      runDailyBackupIfNeeded(now);
    }
  }, 30 * 60 * 1000);
  backupTimer.unref?.();
}

export function stopDailyBackupScheduler(): void {
  if (backupTimer) {
    clearInterval(backupTimer);
    backupTimer = null;
  }
}
