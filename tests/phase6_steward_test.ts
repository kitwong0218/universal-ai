import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  listWorkspaceFiles,
  readWorkspaceFile,
  writeWorkspaceFile,
  deleteWorkspaceFile,
  workspaceFileExists,
  WorkspaceSecurityError,
} from "../server/tools/workspaceFiles.ts";
import { extractCleanArticleText, readWebpageArticle } from "../server/tools/webReader.ts";
import {
  openBrowserUrl,
  launchWhitelistedApp,
  executeDesktopGuiAction,
} from "../server/tools/desktopControl.ts";
import {
  CONFIRMATION_TTL_MS,
  enqueuePendingConfirmation,
  isConfirmationReply,
  listPendingConfirmations,
  resetConfirmationQueueForTests,
  resolvePendingConfirmation,
} from "../server/tools/confirmationLock.ts";
import {
  canRunScheduledTask,
  formatQuotaSummary,
  getUsageSnapshot,
  recordModelUsage,
} from "../server/tools/usageQuota.ts";
import {
  formatSkillsSummary,
  listLessons,
  listSkillPlaybooks,
  recordLesson,
  retrieveRelevantEvolutionContext,
  saveSkillPlaybook,
} from "../server/evolution.ts";
import {
  createScheduledTask,
  deleteScheduledTask,
  listScheduledTasks,
  runDueScheduledTasksNow,
  setSchedulerPushHandler,
  setSchedulerTaskRunner,
} from "../server/tools/scheduler.ts";
import { runOrchestrator, resolveAuthorizedAgentTools } from "../server/agents/orchestrator.ts";
import { convertInputToChatMessages } from "../server/llmProvider.ts";

let passed = 0;
let failed = 0;

async function test(name: string, fn: () => void | Promise<void>) {
  try {
    await fn();
    passed += 1;
    console.log(`  PASS  ${name}`);
  } catch (err) {
    failed += 1;
    console.error(`  FAIL  ${name}`);
    console.error("   ->", err instanceof Error ? err.message : err);
  }
}

async function main() {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "uai-phase6-"));
  const tmpWorkspace = path.join(tmpRoot, "workspace");
  const tmpData = path.join(tmpRoot, "data");
  const tmpOutside = path.join(tmpRoot, "outside");
  const tmpAllowedApps = path.join(tmpData, "allowed_apps.json");

  fs.mkdirSync(tmpWorkspace, { recursive: true });
  fs.mkdirSync(tmpData, { recursive: true });
  fs.mkdirSync(tmpOutside, { recursive: true });
  fs.writeFileSync(path.join(tmpOutside, "secret.txt"), "TOP_SECRET", "utf-8");

  const prevEnv = {
    WORKSPACE_DIR: process.env.WORKSPACE_DIR,
    LOCAL_DATA_DIR: process.env.LOCAL_DATA_DIR,
    ALLOWED_APPS_PATH: process.env.ALLOWED_APPS_PATH,
    ENABLE_DESKTOP_GUI: process.env.ENABLE_DESKTOP_GUI,
    DAILY_QUOTA_THRESHOLD: process.env.DAILY_QUOTA_THRESHOLD,
  };

  process.env.WORKSPACE_DIR = tmpWorkspace;
  process.env.LOCAL_DATA_DIR = tmpData;
  process.env.ALLOWED_APPS_PATH = tmpAllowedApps;
  delete process.env.ENABLE_DESKTOP_GUI;
  process.env.DAILY_QUOTA_THRESHOLD = "3";

  try {
    console.log("Phase 6 Steward Security & Reliability Tests");

    // 1. Workspace file sandbox tests
    await test("workspace writes, reads, lists, and deletes safely inside ./workspace", () => {
      const w = writeWorkspaceFile("notes/daily.md", "# 巡检日志\n一切正常");
      assert.equal(w.ok, true);
      assert.equal(w.overwritten, false);
      assert.equal(workspaceFileExists("notes/daily.md"), true);

      const r = readWorkspaceFile("notes/daily.md");
      assert.equal(r.ok, true);
      assert.ok(r.content.includes("巡检日志"));

      const list = listWorkspaceFiles("notes");
      assert.equal(list.entries.length, 1);
      assert.equal(list.entries[0].name, "daily.md");

      const d = deleteWorkspaceFile("notes/daily.md");
      assert.equal(d.deleted, true);
      assert.equal(workspaceFileExists("notes/daily.md"), false);
    });

    await test("workspace blocks .. traversal, absolute paths, and symlink escapes", () => {
      assert.throws(() => readWorkspaceFile("../outside/secret.txt"), WorkspaceSecurityError);
      assert.throws(() => writeWorkspaceFile("/etc/passwd", "x"), WorkspaceSecurityError);
      assert.throws(() => readWorkspaceFile("notes/\0evil.txt"), WorkspaceSecurityError);

      const linkPath = path.join(tmpWorkspace, "escape-link.txt");
      fs.symlinkSync(path.join(tmpOutside, "secret.txt"), linkPath);
      try {
        assert.throws(() => readWorkspaceFile("escape-link.txt"), WorkspaceSecurityError);
        const list = listWorkspaceFiles(".");
        assert.equal(list.entries.some((e) => e.name === "escape-link.txt"), false);
      } finally {
        fs.unlinkSync(linkPath);
      }
    });

    // 2. Web reader SSRF & HTML extraction tests
    await test("webReader blocks loopback and link-local metadata URLs via SSRF guard", async () => {
      const r1 = await readWebpageArticle("http://127.0.0.1:3000/api/health");
      assert.equal(r1.ok, false);
      const r2 = await readWebpageArticle("http://[::1]:3000/");
      assert.equal(r2.ok, false);
      const r3 = await readWebpageArticle("http://169.254.169.254/latest/meta-data/");
      assert.equal(r3.ok, false);
    });

    await test("webReader strips scripts/nav/ads and cleanly truncates long articles", () => {
      const html = `
        <html><head><title>深度技术文章 &amp; 指南</title></head>
        <body>
          <nav>首页 关于 联系</nav>
          <script>alert('xss')</script>
          <div class="ad-banner">买一送一广告</div>
          <article>
            <h1>核心观点</h1>
            <p>${"这是一段非常有价值的深度技术正文内容。".repeat(40)}</p>
          </article>
          <footer>版权所有</footer>
        </body></html>
      `;
      const extracted = extractCleanArticleText(html, 600);
      assert.equal(extracted.title, "深度技术文章 & 指南");
      assert.ok(extracted.content.includes("核心观点"));
      assert.ok(!extracted.content.includes("alert("));
      assert.ok(!extracted.content.includes("买一送一广告"));
      assert.ok(!extracted.content.includes("版权所有"));
      assert.equal(extracted.truncated, true);
    });

    // 3. Desktop control safety tests
    await test("desktopControl.openBrowserUrl blocks private/file URLs and allows safe HTTPS", async () => {
      let openedUrl = "";
      const bad1 = await openBrowserUrl("file:///etc/passwd", {
        openerOverride: async (u) => { openedUrl = u; },
      });
      assert.equal(bad1.ok, false);
      assert.equal(openedUrl, "");

      const bad2 = await openBrowserUrl("http://127.0.0.1:8080/admin", {
        openerOverride: async (u) => { openedUrl = u; },
      });
      assert.equal(bad2.ok, false);
      assert.equal(openedUrl, "");

      const good = await openBrowserUrl("https://example.com/docs", {
        openerOverride: async (u) => { openedUrl = u; },
      });
      assert.equal(good.ok, true);
      assert.equal(openedUrl, "https://example.com/docs");
    });

    await test("desktopControl.launchWhitelistedApp enforces ./data/allowed_apps.json", async () => {
      fs.writeFileSync(
        tmpAllowedApps,
        JSON.stringify([{ id: "notes", name: "备忘录", executable: "/usr/bin/true", args: [] }]),
        "utf-8"
      );
      let launchedId = "";
      const denied = await launchWhitelistedApp("bash", {
        spawnOverride: async (e) => { launchedId = e.id; return 1234; },
      });
      assert.equal(denied.ok, false);
      assert.equal(launchedId, "");

      const allowed = await launchWhitelistedApp("notes", {
        spawnOverride: async (e) => { launchedId = e.id; return 5678; },
      });
      assert.equal(allowed.ok, true);
      assert.equal(launchedId, "notes");
      assert.equal(allowed.pid, 5678);
    });

    await test("desktopControl.executeDesktopGuiAction is disabled by default", async () => {
      delete process.env.ENABLE_DESKTOP_GUI;
      const res = await executeDesktopGuiAction({ action: "click", x: 10, y: 10 });
      assert.equal(res.ok, false);
      assert.ok(res.error?.includes("ENABLE_DESKTOP_GUI"));
    });

    // 4. Secondary confirmation lock tests
    await test("confirmationLock executes once on 确认/Y, cancels on 取消/N, isolates sessions & expires after 5m", async () => {
      resetConfirmationQueueForTests();
      assert.equal(isConfirmationReply("确认"), "confirm");
      assert.equal(isConfirmationReply("Y"), "confirm");
      assert.equal(isConfirmationReply("取消"), "cancel");
      assert.equal(isConfirmationReply("n"), "cancel");
      assert.equal(isConfirmationReply("帮我查天气"), "none");

      let execCount = 0;
      const item1 = enqueuePendingConfirmation({
        sessionId: "sess-a",
        actionType: "workspace_delete",
        summary: "删除 a.txt",
        payload: { relativePath: "a.txt" },
        now: 1000,
      });

      // Cross-session isolation
      assert.equal(listPendingConfirmations("sess-b", 2000).length, 0);

      // Confirm once
      const res1 = await resolvePendingConfirmation({
        sessionId: "sess-a",
        decision: "confirm",
        confirmationId: item1.id,
        now: 2000,
        executor: async () => {
          execCount += 1;
          return "done";
        },
      });
      assert.equal(res1.handled, true);
      assert.equal(execCount, 1);

      // Replaying confirm does NOT execute twice
      const replay = await resolvePendingConfirmation({
        sessionId: "sess-a",
        decision: "confirm",
        confirmationId: item1.id,
        now: 3000,
        executor: async () => {
          execCount += 1;
          return "done";
        },
      });
      assert.equal(replay.handled, false);
      assert.equal(execCount, 1);

      // Cancel works
      enqueuePendingConfirmation({
        sessionId: "sess-a",
        actionType: "workspace_overwrite",
        summary: "覆盖 b.txt",
        payload: { relativePath: "b.txt", content: "new" },
        now: 1000,
      });
      const cancelled = await resolvePendingConfirmation({
        sessionId: "sess-a",
        decision: "cancel",
        now: 2000,
      });
      assert.equal(cancelled.handled, true);
      assert.equal(cancelled.decision, "cancel");

      // Expiration after 5 minutes
      enqueuePendingConfirmation({
        sessionId: "sess-a",
        actionType: "workspace_delete",
        summary: "过期测试",
        payload: { relativePath: "old.txt" },
        now: 1000,
      });
      assert.equal(listPendingConfirmations("sess-a", 1000 + CONFIRMATION_TTL_MS + 1).length, 0);
    });

    // 5. Daily quota shield tests
    await test("usageQuota persists daily counts and pauses scheduled tasks above threshold", () => {
      recordModelUsage({ provider: "gemini", model: "gemini-3.5-flash-lite" });
      recordModelUsage({ provider: "ollama", model: "llama3.2", isFallback: true });
      assert.equal(canRunScheduledTask().allowed, true);

      recordModelUsage({ provider: "gemini", model: "gemini-helium", isScheduled: true });
      const snap = getUsageSnapshot();
      assert.equal(snap.totalCalls, 3);
      assert.equal(snap.fallbackCalls, 1);
      assert.equal(snap.scheduledCalls, 1);
      assert.equal(snap.pausedLowPriority, true);
      assert.equal(canRunScheduledTask().allowed, false);
      assert.ok(formatQuotaSummary().includes("高水位保护"));
    });

    // 6. Safe self-evolution tests
    await test("evolution saves playbooks/lessons safely, retrieves context, and blocks traversal slugs", () => {
      assert.throws(
        () => saveSkillPlaybook({ slug: "../hack", title: "x", instructions: "y" }),
        Error
      );
      const saved = saveSkillPlaybook({
        slug: "nginx-log-check",
        title: "Nginx 日志巡检手册",
        description: "检查 5xx 错误并总结来源 IP",
        instructions: "先统计 500/502 频率，再列出 Top 5 异常路径。",
      });
      assert.equal(saved.relativePath, "skills/nginx-log-check/SKILL.md");
      assert.equal(listSkillPlaybooks().length, 1);

      const lesson = recordLesson({
        title: "Nginx 压缩日志先解压",
        lesson: "遇到 .gz 文件需要先按流式方式读取。",
        tags: ["nginx", "log"],
      });
      assert.ok(lesson.id.startsWith("lsn_"));
      assert.equal(listLessons().length, 1);

      const ctx = retrieveRelevantEvolutionContext("帮我做一次 nginx 日志巡检");
      assert.ok(ctx.includes("Nginx 日志巡检手册"));
      assert.ok(ctx.includes("Nginx 压缩日志先解压"));
      assert.ok(formatSkillsSummary().includes("nginx-log-check"));
    });

    // 7. Scheduler persistence, execution, push, and quota pause tests
    await test("scheduler persists tasks, runs due tasks with push, and skips when quota exceeded", async () => {
      // Lower threshold reached in test 5 -> should skip
      const duePast = new Date(Date.now() - 10 * 60 * 1000);
      const t1 = createScheduledTask({
        ownerSessionId: "whatsapp-owner",
        name: "巡检任务A",
        prompt: "检查状态",
        intervalMinutes: 5,
        now: duePast,
      });
      assert.equal(listScheduledTasks().length, 1);

      let pushedText = "";
      let runnerCalls = 0;
      setSchedulerTaskRunner(async () => {
        runnerCalls += 1;
        return "一切正常运行中";
      });
      setSchedulerPushHandler(async (txt) => {
        pushedText = txt;
        return true;
      });

      const skipRes = await runDueScheduledTasksNow(new Date());
      assert.equal(skipRes.skippedQuota.includes(t1.id), true);
      assert.equal(runnerCalls, 0);

      // Now raise threshold and run a fresh due task
      process.env.DAILY_QUOTA_THRESHOLD = "200";
      const t2 = createScheduledTask({
        ownerSessionId: "whatsapp-owner",
        name: "巡检任务B",
        prompt: "汇报系统状态",
        intervalMinutes: 5,
        now: duePast,
      });
      const runRes = await runDueScheduledTasksNow(new Date());
      assert.equal(runRes.executed.includes(t2.id), true);
      assert.equal(runnerCalls, 1);
      assert.ok(pushedText.includes("巡检任务B"));
      assert.ok(pushedText.includes("一切正常运行中"));

      assert.equal(deleteScheduledTask(t1.id, "whatsapp-owner"), true);
      assert.equal(deleteScheduledTask(t2.id, "whatsapp-owner"), true);
      assert.equal(listScheduledTasks().length, 0);
    });

    // 8. Privilege matrix & orchestrator confirmation lock integration
    await test("agent privilege matrix restricts research agent from workspace/desktop/scheduler tools", () => {
      const research = resolveAuthorizedAgentTools("research", {
        workspace: true,
        desktop: true,
        scheduler: true,
        codeExecution: true,
        externalApis: true,
      });
      assert.equal(research.enableWorkspace, false);
      assert.equal(research.enableDesktop, false);
      assert.equal(research.enableScheduler, false);
      assert.equal(research.enableCodeExecution, false);
      assert.equal(research.enableExternalApis, false);
      assert.equal(research.enableWebReader, true);
    });

    await test("orchestrator intercepts workspace overwrite into pending confirmation queue", async () => {
      resetConfirmationQueueForTests();
      writeWorkspaceFile("demo.txt", "original");

      let callRound = 0;
      const result = await runOrchestrator({
        prompt: "覆盖 demo.txt",
        agentId: "orchestrator",
        executionContext: { sessionId: "wa-test-session" },
        geminiClientOverride: {
          interactions: {
            create: async () => {
              callRound += 1;
              if (callRound === 1) {
                return {
                  steps: [
                    {
                      type: "function_call",
                      id: "fc-1",
                      name: "write_workspace_file",
                      arguments: { relativePath: "demo.txt", content: "overwritten" },
                    },
                  ],
                };
              }
              return { output_text: "已等待您二次确认后再覆盖 demo.txt。", steps: [] };
            },
          },
        },
      });

      assert.equal(readWorkspaceFile("demo.txt").content, "original");
      assert.equal(result.pendingConfirmations?.length, 1);
      assert.equal(result.pendingConfirmations?.[0].actionType, "workspace_overwrite");
    });

    await test("llmProvider converts multimodal image/audio blocks safely for text fallback providers", () => {
      const msgs = convertInputToChatMessages([
        { type: "image", mime_type: "image/png", data: "AAAA" },
        { type: "audio", mime_type: "audio/ogg", data: "BBBB" },
        { type: "text", text: "帮我看看" },
      ]);
      assert.equal(msgs.length, 1);
      assert.ok(msgs[0].content.includes("图片"));
      assert.ok(msgs[0].content.includes("语音"));
      assert.ok(msgs[0].content.includes("帮我看看"));
    });

    console.log(`\nPhase 6 Summary: ${passed} passed, ${failed} failed`);
    if (failed > 0) {
      process.exitCode = 1;
    }
  } finally {
    setSchedulerTaskRunner(null);
    setSchedulerPushHandler(null);
    resetConfirmationQueueForTests();
    for (const [k, v] of Object.entries(prevEnv)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
}

void main();
