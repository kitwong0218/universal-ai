import fs from "fs";
import path from "path";
import crypto from "crypto";
import { canRunScheduledTask } from "./usageQuota.ts";
import { writeAppLog } from "../logger.ts";
import { formatConfirmationPrompt, type PendingConfirmation } from "./confirmationLock.ts";

export interface ScheduledTask {
  id: string;
  ownerSessionId: string;
  name: string;
  prompt: string;
  intervalMinutes?: number;
  dailyTime?: string; // HH:MM (24h local time)
  enabled: boolean;
  lastRunAt?: string;
  nextRunAt: string;
  lastStatus?: "success" | "failed" | "skipped_quota" | "skipped_unowned" | "pending_confirmation";
  consecutiveFailures?: number;
  lastResultPreview?: string;
  createdAt: string;
}

export const LEGACY_UNOWNED_SESSION_ID = "legacy-unowned";
const VALID_OWNER_SESSION_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,95}$/;

export function isValidSchedulerOwnerId(raw: unknown): raw is string {
  return (
    typeof raw === "string" &&
    VALID_OWNER_SESSION_ID_RE.test(raw.trim()) &&
    raw.trim() !== LEGACY_UNOWNED_SESSION_ID
  );
}

function assertValidSchedulerOwnerId(raw: unknown): string {
  const trimmed = typeof raw === "string" ? raw.trim() : "";
  if (!isValidSchedulerOwnerId(trimmed)) {
    throw new Error("定时任务必须绑定合法的 ownerSessionId，禁止创建或访问无归属任务。");
  }
  return trimmed;
}

export type SchedulerTaskRunnerOutput =
  | string
  | {
      reply: string;
      pendingConfirmations?: PendingConfirmation[];
    };

export type SchedulerTaskRunner = (task: ScheduledTask) => Promise<SchedulerTaskRunnerOutput>;
export type SchedulerPushHandler = (text: string) => Promise<boolean>;

const MIN_INTERVAL_MINUTES = 1;
const MAX_INTERVAL_MINUTES = 1440;
const MAX_TASKS = 50;
const TICK_INTERVAL_MS = 30 * 1000;
const DAILY_TIME_REGEX = /^([01]\d|2[0-3]):([0-5]\d)$/;

let timer: NodeJS.Timeout | null = null;
let runningTick = false;
let taskRunner: SchedulerTaskRunner | null = null;
let pushHandler: SchedulerPushHandler | null = null;

function getDataDir(): string {
  const configured = process.env.LOCAL_DATA_DIR?.trim();
  return configured ? path.resolve(configured) : path.resolve(process.cwd(), "data");
}

function getSchedulesFilePath(): string {
  return path.join(getDataDir(), "schedules.json");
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

export function setSchedulerTaskRunner(runner: SchedulerTaskRunner | null): void {
  taskRunner = runner;
}

export function setSchedulerPushHandler(handler: SchedulerPushHandler | null): void {
  pushHandler = handler;
}

function computeNextRunAt(params: {
  intervalMinutes?: number;
  dailyTime?: string;
  from?: Date;
}): string {
  const from = params.from ?? new Date();
  if (params.dailyTime && DAILY_TIME_REGEX.test(params.dailyTime)) {
    const [hh, mm] = params.dailyTime.split(":").map((n) => Number.parseInt(n, 10));
    const candidate = new Date(from);
    candidate.setHours(hh, mm, 0, 0);
    if (candidate.getTime() <= from.getTime()) {
      candidate.setDate(candidate.getDate() + 1);
    }
    return candidate.toISOString();
  }

  const mins = Math.min(
    MAX_INTERVAL_MINUTES,
    Math.max(MIN_INTERVAL_MINUTES, Math.round(params.intervalMinutes ?? 60))
  );
  return new Date(from.getTime() + mins * 60 * 1000).toISOString();
}

function loadTasks(): ScheduledTask[] {
  const filePath = getSchedulesFilePath();
  if (!fs.existsSync(filePath)) return [];
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, "utf8"));
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter(
        (item): item is Record<string, unknown> =>
          Boolean(item) &&
          typeof item === "object" &&
          typeof item.id === "string" &&
          typeof item.name === "string" &&
          typeof item.prompt === "string" &&
          typeof item.nextRunAt === "string"
      )
      .map((item) => {
        const rawOwner = typeof item.ownerSessionId === "string" ? item.ownerSessionId.trim() : "";
        const ownerSessionId = isValidSchedulerOwnerId(rawOwner)
          ? rawOwner
          : LEGACY_UNOWNED_SESSION_ID;
        return {
          ...(item as unknown as ScheduledTask),
          ownerSessionId,
        };
      });
  } catch {
    return [];
  }
}

function saveTasks(tasks: ScheduledTask[]): void {
  atomicWriteJson(getSchedulesFilePath(), tasks);
}

export function listScheduledTasksForOwner(ownerSessionId: string): ScheduledTask[] {
  const owner = assertValidSchedulerOwnerId(ownerSessionId);
  return loadTasks()
    .filter((t) => t.ownerSessionId === owner)
    .sort((a, b) => a.nextRunAt.localeCompare(b.nextRunAt));
}

export function getSchedulerCountForOwner(ownerSessionId: string): number {
  const owner = assertValidSchedulerOwnerId(ownerSessionId);
  return loadTasks().filter((t) => t.ownerSessionId === owner && t.enabled !== false).length;
}

export function listScheduledTasks(): ScheduledTask[] {
  return loadTasks().sort((a, b) => a.nextRunAt.localeCompare(b.nextRunAt));
}

export function getSchedulerCount(): number {
  return loadTasks().filter((t) => t.enabled !== false && isValidSchedulerOwnerId(t.ownerSessionId)).length;
}

export function createScheduledTaskForOwner(params: {
  ownerSessionId: string;
  name: string;
  prompt: string;
  intervalMinutes?: number;
  dailyTime?: string;
  now?: Date;
}): ScheduledTask {
  const ownerSessionId = assertValidSchedulerOwnerId(params.ownerSessionId);
  const name = String(params.name || "").trim().slice(0, 100);
  const prompt = String(params.prompt || "").trim().slice(0, 2000);
  if (!name || !prompt) {
    throw new Error("定时任务名称与执行指令不能为空");
  }

  let intervalMinutes: number | undefined;
  let dailyTime: string | undefined;

  if (params.dailyTime && params.dailyTime.trim()) {
    const trimmed = params.dailyTime.trim();
    if (!DAILY_TIME_REGEX.test(trimmed)) {
      throw new Error("dailyTime 格式必须为 24 小时制 HH:MM，例如 09:00");
    }
    dailyTime = trimmed;
  } else {
    const parsed = Number(params.intervalMinutes ?? 60);
    if (!Number.isFinite(parsed) || parsed < MIN_INTERVAL_MINUTES || parsed > MAX_INTERVAL_MINUTES) {
      throw new Error(`intervalMinutes 必须在 ${MIN_INTERVAL_MINUTES} 到 ${MAX_INTERVAL_MINUTES} 分钟之间`);
    }
    intervalMinutes = Math.round(parsed);
  }

  const tasks = loadTasks();
  if (tasks.length >= MAX_TASKS) {
    throw new Error(`定时任务数量已达上限（${MAX_TASKS}），请先删除旧任务`);
  }

  const now = params.now ?? new Date();
  const task: ScheduledTask = {
    id: `sch_${crypto.randomBytes(5).toString("hex")}`,
    ownerSessionId,
    name,
    prompt,
    intervalMinutes,
    dailyTime,
    enabled: true,
    nextRunAt: computeNextRunAt({ intervalMinutes, dailyTime, from: now }),
    createdAt: now.toISOString(),
  };

  tasks.push(task);
  saveTasks(tasks);
  return task;
}

export function createScheduledTask(params: {
  ownerSessionId: string;
  name: string;
  prompt: string;
  intervalMinutes?: number;
  dailyTime?: string;
  now?: Date;
}): ScheduledTask {
  return createScheduledTaskForOwner(params);
}

export function deleteScheduledTaskForOwner(taskId: string, ownerSessionId: string): boolean {
  const owner = assertValidSchedulerOwnerId(ownerSessionId);
  const trimmed = String(taskId || "").trim();
  if (!trimmed) return false;
  const tasks = loadTasks();
  const next = tasks.filter((t) => !(t.id === trimmed && t.ownerSessionId === owner));
  if (next.length === tasks.length) return false;
  saveTasks(next);
  return true;
}

export function deleteScheduledTask(taskId: string, ownerSessionId: string): boolean {
  return deleteScheduledTaskForOwner(taskId, ownerSessionId);
}

export async function runDueScheduledTasksNow(now: Date = new Date()): Promise<{
  executed: string[];
  skippedQuota: string[];
  skippedUnowned: string[];
  failed: string[];
}> {
  const executed: string[] = [];
  const skippedQuota: string[] = [];
  const skippedUnowned: string[] = [];
  const failed: string[] = [];

  if (runningTick || !taskRunner) {
    return { executed, skippedQuota, skippedUnowned, failed };
  }

  runningTick = true;
  try {
    const tasks = loadTasks();
    let changed = false;

    for (const task of tasks) {
      if (task.enabled === false) continue;
      const dueMs = Date.parse(task.nextRunAt);
      if (Number.isNaN(dueMs) || dueMs > now.getTime()) continue;

      if (!isValidSchedulerOwnerId(task.ownerSessionId)) {
        task.lastRunAt = now.toISOString();
        task.lastStatus = "skipped_unowned";
        task.lastResultPreview = "已拒绝执行：任务缺少合法所有者身份（legacy-unowned）。";
        task.nextRunAt = computeNextRunAt({
          intervalMinutes: task.intervalMinutes,
          dailyTime: task.dailyTime,
          from: now,
        });
        skippedUnowned.push(task.id);
        changed = true;
        writeAppLog(
          "WARN",
          "scheduler",
          `定时任务「${task.name}」(${task.id}) 因缺少合法 ownerSessionId 被拒绝执行。`
        );
        continue;
      }

      const quotaCheck = canRunScheduledTask(now);
      if (!quotaCheck.allowed) {
        task.lastRunAt = now.toISOString();
        task.lastStatus = "skipped_quota";
        task.lastResultPreview = quotaCheck.reason;
        task.nextRunAt = computeNextRunAt({
          intervalMinutes: task.intervalMinutes,
          dailyTime: task.dailyTime,
          from: now,
        });
        skippedQuota.push(task.id);
        changed = true;
        writeAppLog("WARN", "scheduler", `定时任务「${task.name}」因配额保护跳过：${quotaCheck.reason}`);
        if (pushHandler) {
          const alertText = [
            `⏸️ 定时巡检已暂停（配额保护）：${task.name}`,
            quotaCheck.reason || "今日模型调用已达到保护阈值。",
            `下次计划检查：${task.nextRunAt}`,
          ].join("\n\n");
          await pushHandler(alertText).catch((err) => {
            writeAppLog("WARN", "scheduler", `配额跳过告警推送失败: ${err instanceof Error ? err.message : err}`);
          });
        }
        continue;
      }

      try {
        const rawOutput = await taskRunner(task);
        const resultText = typeof rawOutput === "string" ? rawOutput : rawOutput.reply;
        const pendingConfirmations =
          typeof rawOutput === "string" ? [] : (rawOutput.pendingConfirmations ?? []);

        task.lastRunAt = now.toISOString();
        task.consecutiveFailures = 0;
        task.lastStatus = pendingConfirmations.length > 0 ? "pending_confirmation" : "success";
        task.lastResultPreview = String(resultText || "").slice(0, 300);
        task.nextRunAt = computeNextRunAt({
          intervalMinutes: task.intervalMinutes,
          dailyTime: task.dailyTime,
          from: now,
        });
        executed.push(task.id);
        changed = true;
        writeAppLog(
          "INFO",
          "scheduler",
          `定时任务「${task.name}」执行完毕（状态=${task.lastStatus}, 待确认=${pendingConfirmations.length}）`
        );

        if (pushHandler) {
          if (pendingConfirmations.length > 0) {
            const cfmLines = pendingConfirmations.map((c) => formatConfirmationPrompt(c)).join("\n\n");
            const pushText = [
              `⚠️ 定时巡检「${task.name}」触发高危操作，已安全挂起等待审批`,
              cfmLines,
              resultText ? `任务说明：\n${String(resultText).slice(0, 1200)}` : "",
            ]
              .filter(Boolean)
              .join("\n\n");
            await pushHandler(pushText).catch((err) => {
              writeAppLog("WARN", "scheduler", `确认锁告警推送失败: ${err instanceof Error ? err.message : err}`);
            });
          } else {
            const pushText = [
              `⏰ 定时巡检完成：${task.name}`,
              String(resultText || "（无输出内容）").slice(0, 3500),
            ].join("\n\n");
            await pushHandler(pushText).catch((err) => {
              writeAppLog("WARN", "scheduler", `WhatsApp 推送失败: ${err instanceof Error ? err.message : err}`);
            });
          }
        }
      } catch (err: any) {
        const errMsg = err instanceof Error ? err.message : String(err);
        const failCount = (task.consecutiveFailures ?? 0) + 1;
        task.lastRunAt = now.toISOString();
        task.lastStatus = "failed";
        task.consecutiveFailures = failCount;
        task.lastResultPreview = errMsg.slice(0, 300);
        task.nextRunAt = computeNextRunAt({
          intervalMinutes: task.intervalMinutes,
          dailyTime: task.dailyTime,
          from: now,
        });
        failed.push(task.id);
        changed = true;
        writeAppLog("ERROR", "scheduler", `定时任务「${task.name}」执行失败（连续 ${failCount} 次）：${errMsg}`);

        if (pushHandler) {
          const alertText = [
            `🚨 定时巡检执行失败告警：${task.name}`,
            `连续失败次数：${failCount} 次`,
            `错误摘要：${errMsg.slice(0, 500)}`,
            `下次重试时间：${task.nextRunAt}`,
          ].join("\n");
          await pushHandler(alertText).catch((pushErr) => {
            writeAppLog(
              "WARN",
              "scheduler",
              `失败告警推送失败: ${pushErr instanceof Error ? pushErr.message : pushErr}`
            );
          });
        }
      }
    }

    if (changed) {
      saveTasks(tasks);
    }
  } finally {
    runningTick = false;
  }

  return { executed, skippedQuota, skippedUnowned, failed };
}

export function startScheduler(): void {
  if (timer) return;
  if (process.env.ENABLE_SCHEDULER === "false") {
    console.log("[Scheduler] 已通过 ENABLE_SCHEDULER=false 禁用定时调度器。");
    return;
  }
  const activeCount = getSchedulerCount();
  console.log(`[Scheduler] 定时巡检调度器已启动（当前已恢复 ${activeCount} 个任务）。`);
  timer = setInterval(() => {
    void runDueScheduledTasksNow();
  }, TICK_INTERVAL_MS);
  if (typeof timer.unref === "function") {
    timer.unref();
  }
}

export function stopScheduler(): void {
  if (timer) {
    clearInterval(timer);
    timer = null;
  }
}
