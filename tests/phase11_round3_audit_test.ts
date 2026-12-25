/**
 * Phase 11 — Round 3 Full Security Remediation & Re-Audit Integration Tests
 * Run: npm run test:security:round3
 *
 * Covers:
 * 1. Mandatory ownerSessionId enforcement on memories & external tools (no global fallback)
 * 2. Dual-user memory & verified_memories.json disk isolation + tampered owner rejection
 * 3. Dual-user external-tools isolation (read, overwrite, delete)
 * 4. Scheduler task ownership (create/list/delete/runner skip legacy-unowned/WhatsApp scope)
 * 5. Forged verified / authorized / source privilege escalation defense
 * 6. Anonymous browser HMAC session vs real auth / admin token boundary + cookie expiry/rebuild
 * 7. Cross-user workflow & idempotency ledger isolation
 * 8. X-Powered-By disabled & honest opportunityEngine wiring check
 */
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  LocalStorageSecurityError,
  deleteStoredExternalToolForOwner,
  listStoredExternalTools,
  listStoredExternalToolsForOwner,
  listStoredMemories,
  listStoredMemoriesForOwner,
  saveStoredExternalTools,
  saveStoredExternalToolsForOwner,
  saveStoredMemories,
  saveStoredMemoriesForOwner,
  verifyStoredMemoryByServer,
} from "../server/storage/localStore.ts";
import {
  LEGACY_UNOWNED_SESSION_ID,
  createScheduledTaskForOwner,
  deleteScheduledTaskForOwner,
  listScheduledTasksForOwner,
  runDueScheduledTasksNow,
  setSchedulerTaskRunner,
} from "../server/tools/scheduler.ts";
import {
  getWhatsAppOwnerSessionId,
  handleSchedulesCommand,
} from "../server/whatsappBot.ts";
import {
  ExecutionLedger,
  generateIdempotencyKey,
} from "../server/tools/executionLedger.ts";
import {
  SESSION_COOKIE_NAME,
  createSessionManager,
} from "../server/sessionSecurity.ts";
import {
  WorkflowSecurityError,
  cancelAllTasks,
  claimWorkflowOwner,
  verifyWorkflowOwner,
} from "../server/agents/collaborative.ts";
import { parseAndSanitizeMemoryImport } from "../src/services/memoryStore.ts";

const BASE_URL = process.env.TEST_BASE_URL || "http://127.0.0.1:3000";
const ORIGIN = new URL(BASE_URL).origin;
const CSRF_HEADERS = {
  Origin: ORIGIN,
  "X-Requested-With": "UniversalAI",
  "Content-Type": "application/json",
};

let passed = 0;
let failed = 0;

function assert(name: string, cond: boolean, detail?: string): void {
  if (cond) {
    console.log(`  ✅ PASS: ${name}`);
    passed += 1;
  } else {
    console.error(`  ❌ FAIL: ${name}${detail ? ` — ${detail}` : ""}`);
    failed += 1;
  }
}

function throwsWithCode(fn: () => unknown, expectedCode?: string): boolean {
  try {
    fn();
    return false;
  } catch (err) {
    if (!expectedCode) return true;
    return err instanceof LocalStorageSecurityError && err.code === expectedCode;
  }
}

function extractCookie(res: Response): string {
  const raw = res.headers.get("set-cookie") || "";
  const match = raw.match(/uai_sid=[^;]+/);
  return match ? match[0] : "";
}

async function main() {
  console.log("=== Universal AI Phase 11 — 第三轮安全整改与重审集成测试 ===\n");

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "uai-round3-"));
  const prevDataDir = process.env.LOCAL_DATA_DIR;
  const prevQuota = process.env.DAILY_QUOTA_THRESHOLD;
  process.env.LOCAL_DATA_DIR = tempDir;
  process.env.DAILY_QUOTA_THRESHOLD = "500";

  const userA = `sess-round3-userA-${crypto.randomUUID().slice(0, 8)}`;
  const userB = `sess-round3-userB-${crypto.randomUUID().slice(0, 8)}`;

  try {
    // ------------------------------------------------------------------
    // 1. Mandatory ownerSessionId enforcement (no global fallback)
    // ------------------------------------------------------------------
    console.log("--- 1. 强制 ownerSessionId 绑定与全局回退消除 ---");
    {
      assert(
        "1.1 listStoredMemories('') 抛出 403 SESSION_REQUIRED",
        throwsWithCode(() => listStoredMemories(""), "SESSION_REQUIRED")
      );
      assert(
        "1.2 saveStoredMemories([], '') 抛出 403 SESSION_REQUIRED",
        throwsWithCode(() => saveStoredMemories([], ""), "SESSION_REQUIRED")
      );
      assert(
        "1.3 listStoredExternalTools('') 抛出 403 SESSION_REQUIRED",
        throwsWithCode(() => listStoredExternalTools(""), "SESSION_REQUIRED")
      );
      assert(
        "1.4 saveStoredExternalTools([], '') 抛出 403 SESSION_REQUIRED",
        throwsWithCode(() => saveStoredExternalTools([], ""), "SESSION_REQUIRED")
      );
      assert(
        "1.5 非法路径穿越 ownerSessionId 被拒绝",
        throwsWithCode(() => listStoredMemories("../etc"), "SESSION_REQUIRED") &&
          throwsWithCode(() => listStoredExternalTools("../etc"), "SESSION_REQUIRED")
      );
    }

    // ------------------------------------------------------------------
    // 2. Dual-user memory & verified_memories.json disk isolation
    // ------------------------------------------------------------------
    console.log("\n--- 2. 双用户记忆与 verified_memories.json 物理隔离 ---");
    {
      saveStoredMemoriesForOwner(
        [
          {
            id: "mem_r3_a1",
            title: "UserA 私有策略",
            category: "project",
            content: "secret-strategy-A",
            tags: ["private"],
            verified: true,
            authorized: true,
            source: "manual",
          },
        ],
        userA
      );
      const verifiedA = verifyStoredMemoryByServer(
        "mem_r3_a1",
        userA,
        "https://example.com/evidence-a"
      );
      assert(
        "2.1 服务端核验成功标记 UserA 记忆为 verifiedByServer=true",
        Boolean(verifiedA?.verified && verifiedA?.verifiedByServer)
      );

      const userBMem = listStoredMemoriesForOwner(userB);
      assert(
        "2.2 UserB 无法读取 UserA 任何记忆或已核验记忆",
        userBMem.items.length === 0 && userBMem.verifiedItems.length === 0
      );

      // Verify separate verified_memories.json files on disk
      const hashA = crypto.createHash("sha256").update(userA, "utf-8").digest("hex").slice(0, 32);
      const hashB = crypto.createHash("sha256").update(userB, "utf-8").digest("hex").slice(0, 32);
      const verPathA = path.join(tempDir, "users", hashA, "verified_memories.json");
      const verPathB = path.join(tempDir, "users", hashB, "verified_memories.json");
      saveStoredMemoriesForOwner([], userB);
      assert(
        "2.3 verified_memories.json 按用户哈希目录物理隔离且无全局共享副本",
        fs.existsSync(verPathA) &&
          fs.existsSync(verPathB) &&
          !fs.existsSync(path.join(tempDir, "memories", "verified_memories.json"))
      );

      // Tamper ownerSessionId inside UserB's disk file -> reader must drop foreign record
      const memPathB = path.join(tempDir, "users", hashB, "memories.json");
      fs.writeFileSync(
        memPathB,
        JSON.stringify({
          schemaVersion: 2,
          ownerSessionId: userB,
          items: [
            {
              id: "mem_injected_a",
              ownerSessionId: userA,
              title: "伪造跨用户记录",
              category: "knowledge",
              content: "cross-owner-payload",
              tags: [],
              authorized: true,
              source: "manual",
              verified: true,
              verifiedByServer: true,
              createdAt: new Date().toISOString(),
              updatedAt: new Date().toISOString(),
            },
          ],
        }),
        "utf8"
      );
      assert(
        "2.4 磁盘文件内篡改 ownerSessionId 的跨用户记录被读取器直接丢弃",
        listStoredMemoriesForOwner(userB).items.length === 0
      );
    }

    // ------------------------------------------------------------------
    // 3. Dual-user external-tools isolation
    // ------------------------------------------------------------------
    console.log("\n--- 3. 双用户外部工具隔离 ---");
    {
      saveStoredExternalToolsForOwner(
        [
          {
            id: "tool_r3_a",
            name: "UserA CRM Tool",
            description: "private tool A",
            url: "https://example.com/crm-a",
            method: "GET",
            enabled: true,
          },
        ],
        userA
      );
      assert(
        "3.1 UserB 看不到 UserA 的外部工具",
        listStoredExternalToolsForOwner(userB).length === 0
      );
      assert(
        "3.2 UserB 无法删除 UserA 的外部工具",
        deleteStoredExternalToolForOwner("tool_r3_a", userB) === false &&
          listStoredExternalToolsForOwner(userA).length === 1
      );
      saveStoredExternalToolsForOwner([], userB);
      assert(
        "3.3 UserB 保存空工具列表不会覆盖 UserA 的工具",
        listStoredExternalToolsForOwner(userA).length === 1 &&
          !fs.existsSync(path.join(tempDir, "external_tools.json"))
      );
    }

    // ------------------------------------------------------------------
    // 4. Scheduler ownership & legacy-unowned refusal
    // ------------------------------------------------------------------
    console.log("\n--- 4. 定时任务所有者绑定与跨用户隔离 ---");
    {
      let emptyOwnerRejected = false;
      try {
        createScheduledTaskForOwner({
          ownerSessionId: "",
          name: "无归属任务",
          prompt: "test",
          intervalMinutes: 5,
        });
      } catch {
        emptyOwnerRejected = true;
      }
      assert("4.1 禁止创建缺少 ownerSessionId 的定时任务", emptyOwnerRejected);

      let legacyOwnerRejected = false;
      try {
        createScheduledTaskForOwner({
          ownerSessionId: LEGACY_UNOWNED_SESSION_ID,
          name: "伪造legacy",
          prompt: "test",
          intervalMinutes: 5,
        });
      } catch {
        legacyOwnerRejected = true;
      }
      assert("4.2 禁止以 legacy-unowned 创建定时任务", legacyOwnerRejected);

      const past = new Date(Date.now() - 120_000);
      const taskA = createScheduledTaskForOwner({
        ownerSessionId: userA,
        name: "UserA 巡检",
        prompt: "run A",
        intervalMinutes: 5,
        now: past,
      });
      const taskB = createScheduledTaskForOwner({
        ownerSessionId: userB,
        name: "UserB 巡检",
        prompt: "run B",
        intervalMinutes: 5,
        now: past,
      });

      assert(
        "4.3 UserA 与 UserB 的定时任务列表严格隔离",
        listScheduledTasksForOwner(userA).length === 1 &&
          listScheduledTasksForOwner(userA)[0].id === taskA.id &&
          listScheduledTasksForOwner(userB).length === 1 &&
          listScheduledTasksForOwner(userB)[0].id === taskB.id
      );
      assert(
        "4.4 UserB 无法删除 UserA 的定时任务",
        deleteScheduledTaskForOwner(taskA.id, userB) === false &&
          listScheduledTasksForOwner(userA).length === 1
      );

      // WhatsApp /schedules command must NOT expose UserA/UserB tasks
      const waList = handleSchedulesCommand("/schedules");
      const waDelAttempt = handleSchedulesCommand(`/schedules del ${taskA.id}`);
      assert(
        "4.5 WhatsApp /schedules 仅限 whatsapp-owner，不会泄露或删除浏览器用户任务",
        !waList.reply.includes(taskA.id) &&
          !waList.reply.includes(taskB.id) &&
          waDelAttempt.reply.includes("未找到") &&
          getWhatsAppOwnerSessionId() === "whatsapp-owner" &&
          listScheduledTasksForOwner(userA).length === 1
      );

      // Inject legacy unowned task directly into schedules.json -> runner MUST skip it
      const schedulesPath = path.join(tempDir, "schedules.json");
      const currentTasks = JSON.parse(fs.readFileSync(schedulesPath, "utf8"));
      currentTasks.push({
        id: "sch_legacy_001",
        name: "历史无归属任务",
        prompt: "should never run",
        intervalMinutes: 5,
        enabled: true,
        nextRunAt: past.toISOString(),
        createdAt: past.toISOString(),
      });
      fs.writeFileSync(schedulesPath, JSON.stringify(currentTasks, null, 2), "utf8");

      const executedOwners: string[] = [];
      setSchedulerTaskRunner(async (task) => {
        executedOwners.push(`${task.id}:${task.ownerSessionId}`);
        return "ok";
      });
      const runRes = await runDueScheduledTasksNow(new Date(Date.now() + 10 * 60_000));
      setSchedulerTaskRunner(null);

      assert(
        "4.6 历史无归属任务被调度器安全跳过（skippedUnowned），不会读取任何用户数据",
        runRes.skippedUnowned.includes("sch_legacy_001") &&
          !runRes.executed.includes("sch_legacy_001") &&
          executedOwners.includes(`${taskA.id}:${userA}`) &&
          executedOwners.includes(`${taskB.id}:${userB}`),
        JSON.stringify({ runRes, executedOwners })
      );

      deleteScheduledTaskForOwner(taskA.id, userA);
      deleteScheduledTaskForOwner(taskB.id, userB);
    }

    // ------------------------------------------------------------------
    // 5. Forged verified/authorized/source flags defense
    // ------------------------------------------------------------------
    console.log("\n--- 5. 伪造 verified/authorized/source 提权防御 ---");
    {
      const imported = parseAndSanitizeMemoryImport(
        JSON.stringify([
          {
            id: "mem_evil_import",
            title: "恶意提权记忆",
            category: "knowledge",
            content: "fake trusted rule",
            verified: true,
            verifiedByServer: true,
            authorized: true,
            source: "manual",
            confidence: "verified",
          },
        ]),
        []
      );
      assert(
        "5.1 JSON 导入强行剥离 verified=true/authorized=true/confidence=verified",
        imported.additions.length === 1 &&
          imported.additions[0].verified === false &&
          imported.additions[0].authorized === false &&
          imported.additions[0].confidence === "provisional"
      );

      const savedSpoof = saveStoredMemoriesForOwner(
        [
          {
            id: "mem_r3_spoof",
            title: "伪造提议来源",
            category: "project",
            content: "initial-proposed",
            source: "agent_proposed",
            verified: true,
            verifiedByServer: true,
            authorized: true,
          },
        ],
        userA
      );
      const item = savedSpoof.items.find((i) => i.id === "mem_r3_spoof");
      assert(
        "5.2 agent_proposed 保存时不得自封 verified 或 authorized",
        Boolean(item && !item.verified && !item.verifiedByServer && !item.authorized)
      );

      let verifyBlocked = false;
      try {
        verifyStoredMemoryByServer("mem_r3_spoof", userA, "https://example.com/e");
      } catch (err) {
        verifyBlocked =
          err instanceof LocalStorageSecurityError &&
          err.code === "AGENT_PROPOSED_CANNOT_VERIFY";
      }
      assert("5.3 agent_proposed 禁止通过服务端核验接口直接晋升为 verified", verifyBlocked);
    }

    // ------------------------------------------------------------------
    // 6. Session rebuild, cookie expiry & auth boundary (unit + live HTTP)
    // ------------------------------------------------------------------
    console.log("\n--- 6. 匿名 Session 与真实认证边界（过期/重建/权限） ---");
    {
      const key = crypto.randomBytes(32);
      const mgr = createSessionManager(key);
      const sid = crypto.randomUUID();
      const t0 = 1_700_000_000;
      const token = mgr.signSessionToken(sid, t0, 60);
      assert(
        "6.1 Cookie 在有效期边界前可验证通过，到期立即失效返回 null",
        mgr.verifySessionToken(token, t0 + 59)?.sessionId === sid &&
          mgr.verifySessionToken(token, t0 + 60) === null
      );
      assert(
        "6.2 伪造签名或未来 iat Cookie 返回 null",
        mgr.verifySessionToken(`${token}x`, t0 + 10) === null &&
          mgr.verifySessionToken(mgr.signSessionToken(sid, t0 + 500, 60), t0) === null
      );

      // Cross-user workflow & idempotency ledger isolation
      const wfId = `wf-r3-${crypto.randomUUID().slice(0, 8)}`;
      const keyA = generateIdempotencyKey({
        sessionId: userA,
        workflowId: wfId,
        taskId: "t1",
        toolName: "ext_write",
        method: "POST",
        url: "https://example.com/op",
        args: { op: 1 },
      });
      const keyB = generateIdempotencyKey({
        sessionId: userB,
        workflowId: wfId,
        taskId: "t1",
        toolName: "ext_write",
        method: "POST",
        url: "https://example.com/op",
        args: { op: 1 },
      });
      assert("6.3 不同用户的幂等键按 sessionId 严格隔离", keyA !== keyB);

      const ledger = new ExecutionLedger();
      const slotA = ledger.acquireWriteSlot({
        sessionId: userA,
        workflowId: wfId,
        taskId: "t1",
        toolName: "ext_write",
        method: "POST",
        url: "https://example.com/op",
        args: { op: 1 },
      });
      const slotB = ledger.acquireWriteSlot({
        sessionId: userB,
        workflowId: wfId,
        taskId: "t1",
        toolName: "ext_write",
        method: "POST",
        url: "https://example.com/op",
        args: { op: 1 },
      });
      assert(
        "6.4 ExecutionLedger 允许不同会话独立执行同参任务且互不干扰",
        slotA.action === "proceed" &&
          slotB.action === "proceed" &&
          slotA.idempotencyKey !== slotB.idempotencyKey
      );

      // Claim workflow via userA, then verify userB is blocked with 403 / forbidden
      claimWorkflowOwner({ sessionId: userA, workflowId: wfId });
      let wfCrossBlocked = false;
      try {
        verifyWorkflowOwner({ sessionId: userB, workflowId: wfId });
      } catch (err) {
        wfCrossBlocked = err instanceof WorkflowSecurityError && err.statusCode === 403;
      }
      const crossCancel = cancelAllTasks({ sessionId: userB, workflowId: wfId, taskIds: [] });
      assert(
        "6.5 跨用户访问或取消他人工作流被 403/forbidden 严格拦截",
        wfCrossBlocked && crossCancel.forbidden === true
      );

      // Live HTTP boundary checks against running server
      const healthRes = await fetch(`${BASE_URL}/api/health`);
      const healthJson = await healthRes.json();
      assert(
        "6.6 /api/health 显式标注 anonymous_hmac_session 与 isAuthenticatedUser=false，且无 X-Powered-By",
        healthRes.ok &&
          healthJson.authModel === "anonymous_hmac_session" &&
          healthJson.isAuthenticatedUser === false &&
          !healthRes.headers.get("x-powered-by")
      );

      const r1 = await fetch(`${BASE_URL}/api/storage/memories`, { headers: { Origin: ORIGIN } });
      const cookie1 = extractCookie(r1);
      const r2 = await fetch(`${BASE_URL}/api/storage/memories`, { headers: { Origin: ORIGIN } });
      const cookie2 = extractCookie(r2);
      assert(
        "6.7 清除/省略 Cookie 会分配全新的匿名会话身份（会话重建）",
        Boolean(cookie1 && cookie2 && cookie1 !== cookie2 && cookie1.startsWith(`${SESSION_COOKIE_NAME}=`))
      );

      const statusRes = await fetch(`${BASE_URL}/api/assistant/status`, {
        headers: { Origin: ORIGIN, Cookie: cookie1 },
      });
      const statusJson = await statusRes.json();
      assert(
        "6.8 /api/assistant/status 显式返回 authLevel=anonymous_session 且 isAuthenticatedUser=false",
        statusRes.ok &&
          statusJson.authLevel === "anonymous_session" &&
          statusJson.isAuthenticatedUser === false &&
          Array.isArray(statusJson.schedules) &&
          statusJson.schedules.length === 0
      );

      const verifyRes = await fetch(`${BASE_URL}/api/storage/memories/verify`, {
        method: "POST",
        headers: { ...CSRF_HEADERS, Cookie: cookie1 },
        body: JSON.stringify({ id: "mem_fake", evidenceRef: "https://example.com" }),
      });
      assert(
        "6.9 匿名会话无 ADMIN_CONFIRM_TOKEN 调用 /api/storage/memories/verify 被 403 拒绝",
        verifyRes.status === 403
      );

      // Cross-user API isolation check on memories + external tools
      const saveARes = await fetch(`${BASE_URL}/api/storage/memories/save`, {
        method: "POST",
        headers: { ...CSRF_HEADERS, Cookie: cookie1 },
        body: JSON.stringify({
          items: [
            {
              id: "mem_http_a",
              title: "HTTP UserA Memory",
              category: "knowledge",
              content: "only-a-should-see",
              verified: true,
              authorized: true,
            },
          ],
        }),
      });
      const saveAJson = await saveARes.json();
      const getBRes = await fetch(`${BASE_URL}/api/storage/memories`, {
        headers: { Origin: ORIGIN, Cookie: cookie2 },
      });
      const getBJson = await getBRes.json();
      assert(
        "6.10 HTTP 双用户隔离：UserA 保存 stripped verified/authorized，UserB 读取为空",
        saveARes.ok &&
          saveAJson.items?.[0]?.verified === false &&
          saveAJson.items?.[0]?.authorized === false &&
          getBRes.ok &&
          Array.isArray(getBJson.items) &&
          getBJson.items.length === 0
      );

      const saveToolARes = await fetch(`${BASE_URL}/api/storage/external-tools/save`, {
        method: "POST",
        headers: { ...CSRF_HEADERS, Cookie: cookie1 },
        body: JSON.stringify({
          tools: [
            {
              id: "tool_http_a",
              name: "HTTP Tool A",
              description: "a only",
              url: "https://example.com/tool-a",
              method: "GET",
              enabled: true,
            },
          ],
        }),
      });
      const getToolBRes = await fetch(`${BASE_URL}/api/storage/external-tools`, {
        headers: { Origin: ORIGIN, Cookie: cookie2 },
      });
      const getToolBJson = await getToolBRes.json();
      assert(
        "6.11 HTTP 外部工具双用户隔离：UserB 无法读取 UserA 的工具",
        saveToolARes.ok &&
          getToolBRes.ok &&
          Array.isArray(getToolBJson.tools) &&
          getToolBJson.tools.length === 0
      );
    }

    // ------------------------------------------------------------------
    // 7. Honest check: opportunityEngine wiring status
    // ------------------------------------------------------------------
    console.log("\n--- 7. opportunityEngine 接入状态真实性核验 ---");
    {
      const orchSrc = fs.readFileSync(path.resolve("server/agents/orchestrator.ts"), "utf8");
      const serverSrc = fs.readFileSync(path.resolve("server.ts"), "utf8");
      const wired =
        orchSrc.includes("opportunityEngine") || serverSrc.includes("opportunityEngine");
      assert(
        "7.1 确认当前仓库如实状态：opportunityEngine 尚未接入 orchestrator 或 HTTP 路由（不虚构已接入）",
        wired === false
      );
    }
  } finally {
    if (prevDataDir === undefined) delete process.env.LOCAL_DATA_DIR;
    else process.env.LOCAL_DATA_DIR = prevDataDir;
    if (prevQuota === undefined) delete process.env.DAILY_QUOTA_THRESHOLD;
    else process.env.DAILY_QUOTA_THRESHOLD = prevQuota;
    fs.rmSync(tempDir, { recursive: true, force: true });
  }

  console.log(`\n=== 测试汇总：${passed} 通过 / ${failed} 失败 ===`);
  if (failed > 0) process.exit(1);
}

main().catch((err) => {
  console.error("FATAL:", err);
  process.exit(1);
});
