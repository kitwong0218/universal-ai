import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  cleanupOldLogs,
  formatLocalDateKey,
  getHostHealthMetrics,
  getLogsDir,
  writeAppLog,
} from "../server/logger.ts";
import { cleanupOldInboxFiles, saveBinaryToWorkspace } from "../server/tools/workspaceFiles.ts";
import {
  enqueuePendingConfirmation,
  formatPendingListSummary,
  listPendingConfirmations,
  listPendingConfirmationsForOwner,
  parseExplicitConfirmationCommand,
  popPendingConfirmationAcrossSessions,
  reloadConfirmationsFromDiskForTests,
  resetConfirmationQueueForTests,
  resolvePendingConfirmation,
} from "../server/tools/confirmationLock.ts";
import {
  listStoredExternalTools,
  loadWhatsAppState,
  saveStoredExternalTools,
  saveWhatsAppState,
} from "../server/storage/localStore.ts";
import {
  createScheduledTask,
  deleteScheduledTask,
  listScheduledTasks,
  runDueScheduledTasksNow,
  setSchedulerPushHandler,
  setSchedulerTaskRunner,
} from "../server/tools/scheduler.ts";
import {
  WHATSAPP_BOT_MARKER,
  extractQuotedContext,
  getReconnectBackoffMs,
  handleSchedulesCommand,
  parseModelCommand,
} from "../server/whatsappBot.ts";
import {
  buildWindowsSendKeysCombo,
  validateDesktopGuiInput,
} from "../server/tools/desktopControl.ts";
import { recordModelUsage } from "../server/tools/usageQuota.ts";

let passed = 0;

async function test(name: string, fn: () => void | Promise<void>) {
  await fn();
  passed += 1;
  console.log(`  PASS  ${name}`);
}

async function main() {
  const prevDataDir = process.env.LOCAL_DATA_DIR;
  const prevWorkspaceDir = process.env.WORKSPACE_DIR;
  const prevMaxDaily = process.env.DAILY_QUOTA_THRESHOLD;

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "uai-phase7-"));
  const tmpData = path.join(tmpRoot, "data");
  const tmpWorkspace = path.join(tmpRoot, "workspace");
  fs.mkdirSync(tmpData, { recursive: true });
  fs.mkdirSync(tmpWorkspace, { recursive: true });

  process.env.LOCAL_DATA_DIR = tmpData;
  process.env.WORKSPACE_DIR = tmpWorkspace;
  process.env.DAILY_QUOTA_THRESHOLD = "100";

  try {
    console.log("\n=== Phase 7: Unattended Windows & Cross-Device Hardening Tests ===");

    await test("1. Daily rolling logger writes structured log file and cleans expired logs", () => {
      const now = new Date("2026-12-20T12:00:00Z");
      writeAppLog("INFO", "test", "hello unattended log", now);
      const logFile = path.join(getLogsDir(), `universal-ai-${formatLocalDateKey(now)}.log`);
      assert.ok(fs.existsSync(logFile), "today log file must exist");
      const content = fs.readFileSync(logFile, "utf8");
      assert.match(content, /\[INFO\] \[test\] hello unattended log/);

      // Create an expired 20-day-old log and ensure retention cleanup removes it while keeping today's log
      const oldLog = path.join(getLogsDir(), "universal-ai-2026-11-30.log");
      fs.writeFileSync(oldLog, "old\n", "utf8");
      const oldTime = new Date(now.getTime() - 20 * 24 * 60 * 60 * 1000);
      fs.utimesSync(oldLog, oldTime, oldTime);

      const nonLog = path.join(getLogsDir(), "keep-me.txt");
      fs.writeFileSync(nonLog, "keep", "utf8");
      fs.utimesSync(nonLog, oldTime, oldTime);

      const removed = cleanupOldLogs(14, now.getTime());
      assert.equal(removed, 1);
      assert.equal(fs.existsSync(oldLog), false);
      assert.equal(fs.existsSync(logFile), true);
      assert.equal(fs.existsSync(nonLog), true);
    });

    await test("2. Host health metrics report valid RAM, uptime, and platform fields", () => {
      const host = getHostHealthMetrics(tmpData);
      assert.equal(typeof host.platform, "string");
      assert.ok(host.hostTotalMemMb > 0);
      assert.ok(host.hostFreeMemMb >= 0);
      assert.ok(host.hostMemFreePct >= 0 && host.hostMemFreePct <= 100);
      assert.ok(host.processRssMb > 0);
    });

    await test("3. Inbox cleanup deletes only expired files inside ./workspace/inbox/", () => {
      saveBinaryToWorkspace("inbox/old.bin", Buffer.from("old"));
      saveBinaryToWorkspace("inbox/new.bin", Buffer.from("new"));
      saveBinaryToWorkspace("notes/keep.txt", Buffer.from("outside inbox"));

      const nowMs = Date.now();
      const oldFile = path.join(tmpWorkspace, "inbox", "old.bin");
      const oldDate = new Date(nowMs - 35 * 24 * 60 * 60 * 1000);
      fs.utimesSync(oldFile, oldDate, oldDate);

      const outsideFile = path.join(tmpWorkspace, "notes", "keep.txt");
      fs.utimesSync(outsideFile, oldDate, oldDate);

      const result = cleanupOldInboxFiles(30, nowMs);
      assert.equal(result.removed, 1);
      assert.equal(fs.existsSync(oldFile), false);
      assert.equal(fs.existsSync(path.join(tmpWorkspace, "inbox", "new.bin")), true);
      assert.equal(fs.existsSync(outsideFile), true);
    });

    await test("4. ConfirmationLock persists across simulated restart and supports /confirm & /cancel IDs", async () => {
      resetConfirmationQueueForTests();
      const item = enqueuePendingConfirmation({
        sessionId: "scheduler",
        actionType: "workspace_overwrite",
        summary: "覆盖报告 report.md",
        payload: { path: "report.md", content: "v2" },
      });

      // Simulate restart reload from disk
      reloadConfirmationsFromDiskForTests();
      const afterReload = listPendingConfirmations("scheduler");
      assert.equal(afterReload.length, 1);
      assert.equal(afterReload[0].id, item.id);

      const parsedConfirm = parseExplicitConfirmationCommand(`/confirm ${item.id}`);
      assert.deepEqual(parsedConfirm, { decision: "confirm", confirmationId: item.id });
      assert.equal(parseExplicitConfirmationCommand("/confirm not-valid"), null);

      const ownerList = listPendingConfirmationsForOwner(["whatsapp-owner", "scheduler"]);
      assert.equal(ownerList.length, 1);
      assert.match(formatPendingListSummary(ownerList), new RegExp(item.id));

      // Session isolation: unauthorized session cannot pop scheduler item
      assert.equal(popPendingConfirmationAcrossSessions(["whatsapp-stranger"], item.id), null);

      const resolved = await resolvePendingConfirmation({
        sessionId: "whatsapp-owner",
        decision: "cancel",
        confirmationId: item.id,
        allowedSessionIds: ["whatsapp-owner", "scheduler"],
      });
      assert.equal(resolved.handled, true);
      assert.equal(resolved.decision, "cancel");
      assert.equal(listPendingConfirmations("scheduler").length, 0);
    });

    await test("5. LocalStore persists shared external tools (sanitized) and WhatsApp state", () => {
      const savedTools = saveStoredExternalTools([
        {
          id: "tool_weather",
          name: "天气查询",
          description: "查询公开天气",
          method: "GET",
          url: "https://api.open-meteo.com/v1/forecast",
          headers: { Accept: "application/json" },
          enabled: true,
        },
        {
          id: "bad_tool",
          name: "非法内网工具",
          description: "should be dropped",
          method: "GET",
          url: "file:///etc/passwd",
          headers: {},
          enabled: true,
        },
      ], "whatsapp-owner");
      assert.equal(savedTools.length, 1);
      assert.equal(savedTools[0].id, "tool_weather");
      assert.equal(listStoredExternalTools("whatsapp-owner").length, 1);

      saveWhatsAppState({
        currentModelId: "ollama:qwen2.5:7b",
        lastOwnerJid: "8613800000000@s.whatsapp.net",
        histories: {
          "8613800000000@s.whatsapp.net": [
            { role: "user", content: "你好" },
            { role: "assistant", content: "你好，主人" },
          ],
        },
      });
      const loadedWa = loadWhatsAppState();
      assert.equal(loadedWa.currentModelId, "ollama:qwen2.5:7b");
      assert.equal(loadedWa.lastOwnerJid, "8613800000000@s.whatsapp.net");
      assert.equal(loadedWa.histories["8613800000000@s.whatsapp.net"]?.length, 2);
    });

    await test("6. Scheduler pushes proactive WhatsApp alerts on confirmation hold, consecutive failures, and quota skip", async () => {
      resetConfirmationQueueForTests();
      const pushed: string[] = [];
      setSchedulerPushHandler(async (text) => {
        pushed.push(text);
        return true;
      });

      const past = new Date(Date.now() - 60_000);
      const dueTime = new Date(Date.now() + 15 * 60_000);
      const tCfm = createScheduledTask({
        ownerSessionId: "whatsapp-owner",
        name: "覆盖周报任务",
        prompt: "overwrite report",
        intervalMinutes: 10,
        now: new Date(past.getTime() - 120_000),
      });

      setSchedulerTaskRunner(async () => {
        const pending = enqueuePendingConfirmation({
          sessionId: "scheduler",
          actionType: "workspace_overwrite",
          summary: "覆盖 weekly.md",
          payload: { path: "weekly.md", content: "x" },
        });
        return { reply: "等待审批", pendingConfirmations: [pending] };
      });

      const res1 = await runDueScheduledTasksNow(dueTime);
      assert.ok(res1.executed.includes(tCfm.id));
      assert.ok(pushed.some((m) => m.includes("已安全挂起等待审批") && m.includes("/confirm cfm_")));
      deleteScheduledTask(tCfm.id, "whatsapp-owner");

      // Consecutive failure alert
      const tFail = createScheduledTask({
        ownerSessionId: "whatsapp-owner",
        name: "故障巡检任务",
        prompt: "fail me",
        intervalMinutes: 10,
        now: new Date(past.getTime() - 120_000),
      });
      setSchedulerTaskRunner(async () => {
        throw new Error("simulated upstream outage");
      });
      const res2 = await runDueScheduledTasksNow(dueTime);
      assert.ok(res2.failed.includes(tFail.id));
      const updatedFail = listScheduledTasks().find((t) => t.id === tFail.id);
      assert.equal(updatedFail?.lastStatus, "failed");
      assert.equal(updatedFail?.consecutiveFailures, 1);
      assert.ok(pushed.some((m) => m.includes("执行失败告警") && m.includes("连续失败次数：1")));
      deleteScheduledTask(tFail.id, "whatsapp-owner");

      // Quota skip alert
      process.env.DAILY_QUOTA_THRESHOLD = "1";
      recordModelUsage({ provider: "gemini", model: "gemini-helium", isScheduled: true, now: dueTime });
      const tQuota = createScheduledTask({
        ownerSessionId: "whatsapp-owner",
        name: "配额测试任务",
        prompt: "quota skip",
        intervalMinutes: 10,
        now: new Date(past.getTime() - 120_000),
      });
      const res3 = await runDueScheduledTasksNow(dueTime);
      assert.ok(res3.skippedQuota.includes(tQuota.id));
      assert.ok(pushed.some((m) => m.includes("定时巡检已暂停（配额保护）")));
      deleteScheduledTask(tQuota.id, "whatsapp-owner");

      setSchedulerTaskRunner(null);
      setSchedulerPushHandler(null);
      process.env.DAILY_QUOTA_THRESHOLD = "100";
    });

    await test("7. WhatsApp helpers: exponential backoff, quoted context, /model & /schedules commands", () => {
      assert.equal(getReconnectBackoffMs(0), 2000);
      assert.equal(getReconnectBackoffMs(1), 4000);
      assert.equal(getReconnectBackoffMs(2), 8000);
      assert.equal(getReconnectBackoffMs(5), 60000);
      assert.equal(getReconnectBackoffMs(99), 60000);

      const quoted = extractQuotedContext({
        key: { remoteJid: "123@s.whatsapp.net" },
        message: {
          extendedTextMessage: {
            text: "帮我总结这段",
            contextInfo: {
              quotedMessage: {
                conversation: `${WHATSAPP_BOT_MARKER}上一条报错日志：Disk almost full`,
              },
            },
          },
        },
      } as any);
      assert.equal(quoted, "上一条报错日志：Disk almost full");

      assert.deepEqual(parseModelCommand("/model"), { isCommand: true, requestedModel: null });
      assert.deepEqual(parseModelCommand("/model ollama:qwen2.5:7b"), {
        isCommand: true,
        requestedModel: "ollama:qwen2.5:7b",
      });
      assert.deepEqual(parseModelCommand("hello"), { isCommand: false, requestedModel: null });

      const task = createScheduledTask({
        ownerSessionId: "whatsapp-owner",
        name: "早报",
        prompt: "news",
        dailyTime: "08:30",
      });
      const listRes = handleSchedulesCommand("/schedules");
      assert.equal(listRes.handled, true);
      assert.ok(listRes.reply.includes(task.id));
      const delRes = handleSchedulesCommand(`/schedules del ${task.id}`);
      assert.equal(delRes.handled, true);
      assert.ok(delRes.reply.includes("已删除"));
      assert.equal(listScheduledTasks().some((t) => t.id === task.id), false);
    });

    await test("8. Windows GUI SendKeys mapper and input validator block injection", () => {
      assert.equal(buildWindowsSendKeysCombo("Ctrl+L"), "^l");
      assert.equal(buildWindowsSendKeysCombo("Alt+Tab"), "%{TAB}");
      assert.equal(buildWindowsSendKeysCombo("Ctrl+Shift+S"), "^+s");
      assert.equal(buildWindowsSendKeysCombo("F5"), "{F5}");
      assert.equal(buildWindowsSendKeysCombo("Return"), "{ENTER}");
      assert.equal(buildWindowsSendKeysCombo("Ctrl+C; calc.exe"), null);
      assert.equal(buildWindowsSendKeysCombo("$(whoami)"), null);

      assert.equal(validateDesktopGuiInput({ action: "click", x: 120, y: 340 }).ok, true);
      assert.equal(validateDesktopGuiInput({ action: "click", x: -5, y: 10 }).ok, false);
      assert.equal(validateDesktopGuiInput({ action: "scroll", scrollDelta: -3 }).ok, true);
      assert.equal(validateDesktopGuiInput({ action: "scroll", scrollDelta: 0 }).ok, false);
      assert.equal(validateDesktopGuiInput({ action: "hotkey", keyCombo: "Ctrl+L" }).ok, true);
      assert.equal(validateDesktopGuiInput({ action: "hotkey", keyCombo: "Ctrl+L && dir" }).ok, false);
      assert.equal(validateDesktopGuiInput({ action: "type_text", text: "你好 Universal AI" }).ok, true);
      assert.equal(validateDesktopGuiInput({ action: "type_text", text: "   " }).ok, false);
    });

    console.log(`\nALL ${passed} PHASE 7 HARDENING TESTS PASSED!\n`);
  } finally {
    if (prevDataDir === undefined) delete process.env.LOCAL_DATA_DIR;
    else process.env.LOCAL_DATA_DIR = prevDataDir;
    if (prevWorkspaceDir === undefined) delete process.env.WORKSPACE_DIR;
    else process.env.WORKSPACE_DIR = prevWorkspaceDir;
    if (prevMaxDaily === undefined) delete process.env.DAILY_QUOTA_THRESHOLD;
    else process.env.DAILY_QUOTA_THRESHOLD = prevMaxDaily;
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error("Phase 7 test failed:", err);
  process.exit(1);
});
