import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { MockAgent } from "undici";
import { createSessionManager, resolveSessionSigningKey } from "../server/sessionSecurity.ts";
import { isGeminiTestMockEnabled } from "../server/testGeminiMock.ts";
import { assertSafeExternalUrl, isBlockedIpAddress } from "../server/security.ts";
import { callExternalApi, createSafeUndiciAgent } from "../server/tools/externalApi.ts";
import {
  buildSandboxNodeArgs,
  executeInSandbox,
  validateSandboxCode,
} from "../server/tools/sandbox.ts";
import {
  ExecutionLedger,
  generateIdempotencyKey,
} from "../server/tools/executionLedger.ts";
import {
  enqueuePendingConfirmation,
  listPendingConfirmations,
  reloadConfirmationsFromDiskForTests,
  resetConfirmationQueueForTests,
  resolvePendingConfirmation,
} from "../server/tools/confirmationLock.ts";
import {
  LocalStorageSecurityError,
  deleteStoredSessionForOwner,
  getStoredSessionForOwner,
  listStoredSessionsForOwner,
  loadWhatsAppState,
  renameStoredSessionForOwner,
  sanitizeUntrustedMemories,
  saveStoredExternalTools,
  saveStoredSession,
  saveStoredSessionForOwner,
} from "../server/storage/localStore.ts";
import {
  evaluateOpportunity,
  type OpportunityInput,
} from "../server/tools/opportunityEngine.ts";
import {
  detectHighRiskCommitment,
  runOrchestrator,
} from "../server/agents/orchestrator.ts";
import {
  WorkflowSecurityError,
  cancelActiveTask,
  checkDagCycles,
  claimWorkflowOwner,
  executeSubAgentTask,
  extractVerification,
  verifyCrossAgentConsistency,
  verifyWorkflowOwner,
  workflowSessionOwnership,
} from "../server/agents/collaborative.ts";
import {
  localMemoryRepository,
  parseAndSanitizeMemoryImport,
} from "../src/services/memoryStore.ts";

let passed = 0;
let failed = 0;

function assert(name: string, condition: boolean, detail?: string): void {
  if (condition) {
    console.log(`✅ [PASS] ${name}${detail ? ` (${detail})` : ""}`);
    passed++;
  } else {
    console.error(`❌ [FAIL] ${name}${detail ? ` — ${detail}` : ""}`);
    failed++;
  }
}

async function assertRejects(
  name: string,
  fn: () => Promise<unknown>,
  matcher?: RegExp
): Promise<void> {
  try {
    await fn();
    console.error(`❌ [FAIL] ${name} — 预期拒绝或抛出异常，但实际成功返回`);
    failed++;
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    if (matcher && !matcher.test(msg)) {
      console.error(`❌ [FAIL] ${name} — 异常信息不匹配 ${matcher}: ${msg}`);
      failed++;
    } else {
      console.log(`✅ [PASS] ${name} (${msg.slice(0, 72)})`);
      passed++;
    }
  }
}

function walkFiles(dir: string, exts: Set<string>): string[] {
  const results: string[] = [];
  if (!fs.existsSync(dir)) return results;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walkFiles(full, exts));
    } else if (exts.has(path.extname(entry.name))) {
      results.push(full);
    }
  }
  return results;
}

function installMemoryLocalStorageShim(): void {
  if (typeof (globalThis as any).localStorage !== "undefined") return;
  const store = new Map<string, string>();
  (globalThis as any).localStorage = {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => store.set(k, String(v)),
    removeItem: (k: string) => store.delete(k),
    clear: () => store.clear(),
  };
}

function makeCleanOpportunity(overrides: Partial<OpportunityInput> = {}): OpportunityInput {
  return {
    title: "AI Automation Workflow Setup for SMB",
    description: "Build a zero-upfront-cost automation script for a legitimate client.",
    category: "ai_automation",
    sourceUrl: "https://github.com/example-org/bounties/issues/42",
    sourceName: "GitHub Bounties",
    estimatedCost: 0,
    estimatedRevenue: 150,
    currency: "RM",
    estimatedHours: 5,
    upfrontPaymentRequired: false,
    depositRequired: false,
    paidQualificationRequired: false,
    ...overrides,
  };
}

async function main() {
  console.log("=== Universal AI — Phase 1 全项目安全审计回归测试 (17 大类) ===\n");

  const tempDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "uai-sec-audit-"));
  const prevDataDir = process.env.LOCAL_DATA_DIR;
  process.env.LOCAL_DATA_DIR = tempDataDir;

  try {
    // -----------------------------------------------------------------
    // 1. Session security
    // -----------------------------------------------------------------
    console.log("--- 1. Session 安全 ---");
    {
      const key = crypto.randomBytes(32);
      const mgr = createSessionManager(key);
      const sid = crypto.randomUUID();
      const token = mgr.signSessionToken(sid);
      const ok = mgr.parseAndVerifyCookieHeader(`uai_sid=${token}`);
      assert("1.1 合法签名 Session Cookie 可正常验证", ok?.sessionId === sid);

      const tampered = token.slice(0, -1) + (token.endsWith("a") ? "b" : "a");
      assert("1.2 篡改签名后的 Session Cookie 被拒绝", mgr.parseAndVerifyCookieHeader(`uai_sid=${tampered}`) === null);

      const forgedPayload = Buffer.from(JSON.stringify({ sid: "admin", exp: Date.now() + 999999 })).toString("base64url");
      assert("1.3 伪造载荷无有效签名的 Cookie 被拒绝", mgr.parseAndVerifyCookieHeader(`uai_sid=${forgedPayload}.deadbeef`) === null);

      const otherMgr = createSessionManager(crypto.randomBytes(32));
      assert("1.4 异密钥签发的 Cookie 被拒绝", otherMgr.parseAndVerifyCookieHeader(`uai_sid=${token}`) === null);

      assert("1.5 畸形 Cookie 头安全返回 null", mgr.parseAndVerifyCookieHeader("uai_sid=%%%bad%%%") === null);

      const prodKeyThrow = (() => {
        const oldSecret = process.env.SESSION_SECRET;
        delete process.env.SESSION_SECRET;
        try {
          resolveSessionSigningKey({ isProduction: true });
          return false;
        } catch {
          return true;
        } finally {
          if (oldSecret !== undefined) process.env.SESSION_SECRET = oldSecret;
        }
      })();
      assert("1.6 生产环境缺失 SESSION_SECRET 时拒绝弱密钥启动", prodKeyThrow);
    }

    // -----------------------------------------------------------------
    // 2. User data isolation
    // -----------------------------------------------------------------
    console.log("\n--- 2. 用户数据与工作流隔离 ---");
    {
      const ownerA = "owner_session_A";
      const ownerB = "owner_session_B";
      const savedA = saveStoredSessionForOwner(
        {
          id: "chat_iso_a1",
          title: "Owner A Secret",
          agentId: "orchestrator",
          messages: [{ id: "m1", role: "user", content: "private data" }],
        },
        ownerA
      );
      assert("2.1 会话保存强制绑定 ownerSessionId", savedA.ownerSessionId === ownerA);
      assert(
        "2.2 会话列表仅返回当前 owner 自己的记录",
        listStoredSessionsForOwner(ownerA).some((s) => s.id === "chat_iso_a1") &&
          !listStoredSessionsForOwner(ownerB).some((s) => s.id === "chat_iso_a1")
      );
      await assertRejects(
        "2.3 跨会话读取他人的本地历史被 403 拦截",
        async () => getStoredSessionForOwner("chat_iso_a1", ownerB),
        /无权访问/
      );
      await assertRejects(
        "2.4 跨会话覆盖他人的本地历史被 403 拦截",
        async () =>
          saveStoredSessionForOwner(
            { id: "chat_iso_a1", title: "Hijacked", agentId: "orchestrator", messages: [] },
            ownerB
          ),
        /无权覆盖/
      );
      await assertRejects(
        "2.5 跨会话重命名他人会话被 403 拦截",
        async () => renameStoredSessionForOwner("chat_iso_a1", "Pwned", ownerB),
        /无权访问/
      );
      await assertRejects(
        "2.6 跨会话删除他人会话被 403 拦截",
        async () => deleteStoredSessionForOwner("chat_iso_a1", ownerB),
        /无权访问/
      );

      // Legacy unowned session cannot be claimed/overwritten
      saveStoredSession({
        id: "chat_legacy_unowned",
        title: "Legacy",
        agentId: "orchestrator",
        messages: [],
      });
      await assertRejects(
        "2.7 无归属 legacy 会话不可被任意会话覆盖认领",
        async () =>
          saveStoredSessionForOwner(
            { id: "chat_legacy_unowned", title: "Claimed", agentId: "orchestrator", messages: [] },
            ownerB
          ),
        /无权覆盖/
      );

      // Workflow ownership isolation
      const wfId = "wf_sec_iso_1";
      workflowSessionOwnership.delete(wfId);
      claimWorkflowOwner({ sessionId: ownerA, workflowId: wfId });
      await assertRejects(
        "2.8 跨会话访问他人协作工作流被 WorkflowSecurityError(403) 拦截",
        async () => verifyWorkflowOwner({ sessionId: ownerB, workflowId: wfId }),
        /无权/
      );
      workflowSessionOwnership.delete(wfId);
    }

    // -----------------------------------------------------------------
    // 3. SSRF attacks + blocked ports
    // -----------------------------------------------------------------
    console.log("\n--- 3. SSRF 防护与高危端口封禁 ---");
    {
      const blockedTargets = [
        "http://127.0.0.1/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/internal",
        "http://192.168.1.1/router",
        "http://172.16.0.1/secret",
        "http://[::1]/loopback",
        "http://[::ffff:127.0.0.1]/mapped",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "https://93.184.216.34:22/ssh",
        "https://93.184.216.34:3306/mysql",
        "https://93.184.216.34:5432/pg",
        "https://93.184.216.34:6379/redis",
        "https://93.184.216.34:2375/docker",
        "https://93.184.216.34:27017/mongo",
      ];
      for (const target of blockedTargets) {
        await assertRejects(`3.x SSRF 拦截: ${target}`, () => assertSafeExternalUrl(target));
      }
      assert("3.y 公网 IPv4 未被误封", !isBlockedIpAddress("93.184.216.34"));
    }

    // -----------------------------------------------------------------
    // 4. DNS Rebinding
    // -----------------------------------------------------------------
    console.log("\n--- 4. DNS Rebinding 连接时防御 ---");
    {
      const { fetch: undiciFetch } = await import("undici");
      let callCount = 0;
      const rebindAgent = createSafeUndiciAgent((_host, _opts, cb) => {
        callCount++;
        if (callCount === 1) {
          cb(null, [{ address: "169.254.169.254", family: 4 }]);
        } else {
          cb(null, [{ address: "127.0.0.1", family: 4 }]);
        }
      });

      const captureErr = async (url: string): Promise<string> => {
        try {
          await undiciFetch(url, { dispatcher: rebindAgent });
          return "ALLOWED";
        } catch (err: any) {
          return `${err?.message ?? ""} | ${err?.cause?.message ?? ""}`;
        }
      };
      const e1 = await captureErr("http://rebind-test.example/meta");
      const e2 = await captureErr("http://rebind-test.example/loop");
      await rebindAgent.close();

      assert(
        "4.1 DNS Rebinding 解析至内网/元数据 IP 时在连接建立前即被 connect-time lookup 阻断 (SSRF_BLOCKED)",
        callCount >= 2 && e1.includes("SSRF_BLOCKED") && e2.includes("SSRF_BLOCKED"),
        `calls=${callCount} e1=${e1.slice(0, 64)} e2=${e2.slice(0, 64)}`
      );
    }

    // -----------------------------------------------------------------
    // 5. Redirect bypass
    // -----------------------------------------------------------------
    console.log("\n--- 5. HTTP 重定向 SSRF 绕过拦截 ---");
    {
      const mockAgent = new MockAgent();
      mockAgent.disableNetConnect();
      mockAgent
        .get("https://93.184.216.34")
        .intercept({ path: "/hop-meta", method: "GET" })
        .reply(302, "", { headers: { location: "http://169.254.169.254/latest/meta-data/" } });
      mockAgent
        .get("https://93.184.216.34")
        .intercept({ path: "/hop-loop", method: "GET" })
        .reply(307, "", { headers: { location: "http://127.0.0.1:8080/admin" } });

      const r1 = await callExternalApi(
        { url: "https://93.184.216.34/hop-meta", method: "GET" },
        undefined,
        mockAgent
      );
      const r2 = await callExternalApi(
        { url: "https://93.184.216.34/hop-loop", method: "GET" },
        undefined,
        mockAgent
      );
      await mockAgent.close();

      assert("5.1 302 重定向至 169.254.169.254 被阻断", !r1.ok && Boolean(r1.error));
      assert("5.2 307 重定向至 127.0.0.1 被阻断", !r2.ok && Boolean(r2.error));
    }

    // -----------------------------------------------------------------
    // 6. Sandbox escape
    // -----------------------------------------------------------------
    console.log("\n--- 6. Sandbox 逃逸防御与 Node 权限模式 ---");
    {
      const escapeVectors = [
        { name: "dynamic import node:fs", code: "await import('node:fs')" },
        { name: "dynamic import child_process", code: "await import('child_process')" },
        { name: "require fs", code: "require('fs').readFileSync('/etc/passwd')" },
        { name: "worker_threads", code: "import('worker_threads')" },
        { name: "WebAssembly", code: "new WebAssembly.Module(new Uint8Array())" },
        { name: "constructor escape", code: "({}).constructor.constructor('return process')()" },
      ];
      for (const v of escapeVectors) {
        const blocked = validateSandboxCode(v.code);
        assert(`6.x 沙箱静态拦截: ${v.name}`, blocked !== null, blocked ?? "");
      }

      const args = buildSandboxNodeArgs("/tmp/test-script.mjs");
      assert(
        "6.7 沙箱启动参数包含 Node 权限隔离旗标与内存上限",
        args.some((a) => a === "--permission" || a === "--experimental-permission") &&
          args.includes("--max-old-space-size=128"),
        args.join(" ")
      );

      const safeRun = await executeInSandbox("return 2 + 2 * 3;");
      assert(
        "6.8 沙箱在严格权限模式下正常执行纯计算代码",
        safeRun.success && safeRun.returnValue.trim() === "8",
        `success=${safeRun.success} ret=${safeRun.returnValue} err=${safeRun.error ?? ""}`
      );

      const runtimeEscape = await executeInSandbox(
        "const fn = (() => {}).constructor; return typeof fn === 'function' ? String(fn('return typeof process')()) : 'blocked';"
      );
      assert(
        "6.9 沙箱运行时无法通过 Function 构造函数逃逸读取 process",
        !runtimeEscape.success || runtimeEscape.returnValue !== "object",
        `ret=${runtimeEscape.returnValue} err=${runtimeEscape.error ?? ""}`
      );
    }

    // -----------------------------------------------------------------
    // 7. Prototype pollution
    // -----------------------------------------------------------------
    console.log("\n--- 7. 原型链污染防御 ---");
    {
      const pollutedBefore = ({} as any).polluted_audit_test;
      saveStoredExternalTools([
        JSON.parse(
          '{"id":"ext_pp_1","name":"PP Test","description":"desc","url":"https://93.184.216.34/api","method":"GET","headers":{"__proto__":{"polluted_audit_test":"yes"},"constructor":"bad","X-Safe":"ok"}}'
        ),
      ], "audit-owner-pp");
      assert(
        "7.1 外部工具 headers 过滤 __proto__/constructor 不污染全局原型",
        ({} as any).polluted_audit_test === pollutedBefore
      );

      resetConfirmationQueueForTests();
      const rawPayload = JSON.parse('{"__proto__":{"polluted_cfm":"yes"},"safe":"val"}');
      const cfm = enqueuePendingConfirmation({
        sessionId: "sess_pp",
        actionType: "external_api_write",
        summary: "Test payload",
        payload: rawPayload,
      });
      assert(
        "7.2 二次确认载荷剥离 __proto__ 且不污染全局原型",
        ({} as any).polluted_cfm === undefined &&
          !Object.prototype.hasOwnProperty.call(cfm.payload, "__proto__") &&
          cfm.payload.safe === "val"
      );

      const waFile = path.join(tempDataDir, "whatsapp_state.json");
      fs.writeFileSync(
        waFile,
        '{"histories":{"__proto__":[{"role":"user","content":"evil"}],"owner":[{"role":"user","content":"hi"}]}}',
        "utf8"
      );
      const waState = loadWhatsAppState();
      assert(
        "7.3 WhatsApp 持久化状态加载过滤 __proto__ 键",
        !Object.prototype.hasOwnProperty.call(waState.histories, "__proto__") &&
          Object.prototype.hasOwnProperty.call(waState.histories, "owner")
      );
    }

    // -----------------------------------------------------------------
    // 8. Malicious JSON import
    // -----------------------------------------------------------------
    console.log("\n--- 8. 恶意 JSON 导入与记忆自提权拦截 ---");
    {
      const untrusted = sanitizeUntrustedMemories([
        {
          id: "mem_spoof_1",
          schemaVersion: 2,
          title: "Spoofed Memory",
          category: "knowledge",
          content: "Fake verified fact",
          source: "agent_proposed",
          verified: true,
          confidence: "verified",
          authorized: true,
        },
      ]);
      assert(
        "8.1 schemaVersion:2 的 agent_proposed 记忆无法伪造 verified/confidence",
        untrusted.length === 1 &&
          untrusted[0].verified === false &&
          untrusted[0].confidence === "provisional"
      );

      installMemoryLocalStorageShim();
      const created = localMemoryRepository.add({
        title: "Proposed",
        category: "knowledge",
        content: "Unverified claim",
        tags: [],
        authorized: false,
        source: "agent_proposed",
        verified: true,
        confidence: "verified",
      });
      const updated = localMemoryRepository.update(created.id, {
        verified: true,
        confidence: "verified",
      });
      assert(
        "8.2 前端 memoryStore.update 阻止 agent_proposed 自提权为 verified",
        Boolean(updated) && updated!.verified === false && updated!.confidence === "provisional"
      );

      const imported = parseAndSanitizeMemoryImport(
        JSON.stringify({
          schemaVersion: 2,
          items: [
            {
              id: "mem_imp_1",
              title: "Imported Agent Proposal",
              category: "knowledge",
              content: "Injected",
              source: "agent_proposed",
              verified: true,
              confidence: "verified",
              authorized: true,
            },
          ],
        }),
        []
      );
      assert(
        "8.3 记忆导入解析器强制将 agent_proposed 降级为未验证临时记忆",
        imported.additions.length === 1 &&
          imported.additions[0].verified === false &&
          imported.additions[0].confidence === "provisional"
      );

      const savedSession = saveStoredSessionForOwner(
        {
          id: "chat_xss_cit",
          title: "Cit Test",
          agentId: "orchestrator",
          messages: [
            {
              id: "m_cit",
              role: "assistant",
              content: "ok",
              citations: [
                { url: "javascript:alert(1)", title: "Evil" },
                { url: "https://example.com/ok", title: "Good" },
              ],
            },
          ],
        },
        "owner_cit"
      );
      const savedCits = savedSession.messages[0].citations ?? [];
      assert(
        "8.4 会话存储清洗过滤 javascript: 危险引用链接",
        savedCits.length === 1 && savedCits[0].url === "https://example.com/ok"
      );
    }

    // -----------------------------------------------------------------
    // 9. Agent permission bypass
    // -----------------------------------------------------------------
    console.log("\n--- 9. Agent 越权与伪造确认键拦截 ---");
    {
      const wfId = "wf_perm_bypass_1";
      workflowSessionOwnership.delete(wfId);
      claimWorkflowOwner({ sessionId: "sess_perm", workflowId: wfId });

      let httpCalled = false;
      const mockAgent = new MockAgent();
      mockAgent.disableNetConnect();
      mockAgent
        .get("https://93.184.216.34")
        .intercept({ path: "/items", method: "POST" })
        .reply(() => {
          httpCalled = true;
          return { statusCode: 200, data: { ok: true } };
        });

      let step = 0;
      const fakeGemini = {
        interactions: {
          create: async () => {
            step++;
            if (step === 1) {
              return {
                id: "int_1",
                status: "requires_action",
                steps: [
                  {
                    type: "function_call",
                    id: "fc_1",
                    name: "ext_api_ext_create_item",
                    arguments: { jsonBody: { name: "test" } },
                  },
                ],
              };
            }
            return {
              id: "int_2",
              status: "completed",
              output_text: "Blocked by confirmation gate.",
              steps: [],
            };
          },
        },
      };

      resetConfirmationQueueForTests();
      await executeSubAgentTask({
        task: {
          taskId: "t_bypass",
          agentId: "executor",
          agentName: "Executor",
          goal: "Create item via POST API",
          dependsOn: [],
          status: "pending",
          retryCount: 0,
          maxRetries: 0,
          createdAt: new Date().toISOString(),
        },
        priorOutputs: {},
        sessionId: "sess_perm",
        workflowId: wfId,
        externalTools: [
          {
            id: "ext_create_item",
            name: "ext_create_item",
            description: "Write item",
            url: "https://93.184.216.34/items",
            method: "POST",
            enabled: true,
          },
        ],
        requireWriteConfirmation: true,
        confirmedIdempotencyKeys: ["fake-arbitrary-confirmation-key"],
        ledger: new ExecutionLedger({ persistPath: null }),
        externalApiDispatcher: mockAgent,
        geminiClientOverride: fakeGemini,
      });
      const queued91 = listPendingConfirmations("sess_perm");
      resetConfirmationQueueForTests();
      await mockAgent.close();
      workflowSessionOwnership.delete(wfId);

      assert(
        "9.1 伪造任意 confirmedIdempotencyKeys 无法绕过写操作确认锁（触发待确认且零请求外发）",
        !httpCalled && queued91.length === 1 && queued91[0].actionType === "external_api_write"
      );

      // Unverified agent output with no real tool trace/citations must not pass verification
      const fakeClaim = extractVerification("research", "已验证：数据真实可靠 100% 确认。", [], []);
      assert(
        "9.2 无真实工具轨迹/引用证据时 extractVerification 拒绝自称已验证",
        fakeClaim.status === "unverified"
      );

      // verifyCrossAgentConsistency must fail-closed on exception
      const prevGeminiKey = process.env.GEMINI_API_KEY;
      const prevGroqKey = process.env.GROQ_API_KEY;
      const prevOpenRouterKey = process.env.OPENROUTER_API_KEY;
      const prevDeepSeekKey = process.env.DEEPSEEK_API_KEY;
      const prevMockEnv = process.env.UNIVERSAL_AI_MOCK_GEMINI;
      delete process.env.GEMINI_API_KEY;
      delete process.env.GROQ_API_KEY;
      delete process.env.OPENROUTER_API_KEY;
      delete process.env.DEEPSEEK_API_KEY;
      delete process.env.UNIVERSAL_AI_MOCK_GEMINI;
      let consistency;
      try {
        consistency = await verifyCrossAgentConsistency({
          userGoal: "Test fail closed",
          tasks: [
            {
              taskId: "a",
              agentId: "research",
              agentName: "Research",
              goal: "g1",
              dependsOn: [],
              status: "completed",
              output: "A says yes",
              retryCount: 0,
              maxRetries: 0,
              createdAt: new Date().toISOString(),
            },
            {
              taskId: "b",
              agentId: "data",
              agentName: "Data",
              goal: "g2",
              dependsOn: [],
              status: "completed",
              output: "B says no",
              retryCount: 0,
              maxRetries: 0,
              createdAt: new Date().toISOString(),
            },
          ],
          fallbackConfig: {
            enabled: false,
            order: [],
          },
        });
      } finally {
        if (prevGeminiKey !== undefined) process.env.GEMINI_API_KEY = prevGeminiKey;
        if (prevGroqKey !== undefined) process.env.GROQ_API_KEY = prevGroqKey;
        if (prevOpenRouterKey !== undefined) process.env.OPENROUTER_API_KEY = prevOpenRouterKey;
        if (prevDeepSeekKey !== undefined) process.env.DEEPSEEK_API_KEY = prevDeepSeekKey;
        if (prevMockEnv !== undefined) process.env.UNIVERSAL_AI_MOCK_GEMINI = prevMockEnv;
      }
      assert(
        "9.3 跨 Agent 一致性校验异常时 fail-closed（不得虚报一致）",
        consistency.evaluated === false && consistency.consistent === false
      );
    }

    // -----------------------------------------------------------------
    // 10. DAG cycles
    // -----------------------------------------------------------------
    console.log("\n--- 10. DAG 环检测 ---");
    {
      const selfCycle = checkDagCycles([{ taskId: "t1", dependsOn: ["t1"] }]);
      const twoCycle = checkDagCycles([
        { taskId: "t1", dependsOn: ["t2"] },
        { taskId: "t2", dependsOn: ["t1"] },
      ]);
      const validDag = checkDagCycles([
        { taskId: "t1", dependsOn: [] },
        { taskId: "t2", dependsOn: ["t1"] },
        { taskId: "t3", dependsOn: ["t1", "t2"] },
      ]);
      assert("10.1 检测到自依赖环", !selfCycle.valid);
      assert("10.2 检测到双向循环依赖", !twoCycle.valid);
      assert("10.3 合法 DAG 正常通过校验", validDag.valid);
    }

    // -----------------------------------------------------------------
    // 11. Task cancellation
    // -----------------------------------------------------------------
    console.log("\n--- 11. 任务取消与跨会话取消拒绝 ---");
    {
      const wfId = "wf_cancel_1";
      workflowSessionOwnership.delete(wfId);
      claimWorkflowOwner({ sessionId: "owner_cancel", workflowId: wfId });

      const runningPromise = executeSubAgentTask({
        task: {
          taskId: "t_cancel",
          agentId: "research",
          agentName: "Research",
          goal: "Slow task",
          dependsOn: [],
          status: "pending",
          retryCount: 0,
          maxRetries: 0,
          createdAt: new Date().toISOString(),
        },
        priorOutputs: {},
        sessionId: "owner_cancel",
        workflowId: wfId,
        geminiClientOverride: {
          interactions: {
            create: async (_payload: any, opts?: { signal?: AbortSignal }) => {
              await new Promise<void>((resolve, reject) => {
                const timer = setTimeout(resolve, 5000);
                opts?.signal?.addEventListener(
                  "abort",
                  () => {
                    clearTimeout(timer);
                    const e = new Error("Aborted");
                    e.name = "AbortError";
                    reject(e);
                  },
                  { once: true }
                );
              });
              return { id: "x", status: "completed", outputs: [{ type: "text", text: "done" }] };
            },
          },
        },
      });

      await new Promise((r) => setTimeout(r, 30));
      const crossCancel = cancelActiveTask({
        sessionId: "attacker_sess",
        workflowId: wfId,
        taskId: "t_cancel",
      });
      assert("11.1 跨会话取消他人任务被拒绝 (forbidden: true)", crossCancel.forbidden === true);

      const ownerCancel = cancelActiveTask({
        sessionId: "owner_cancel",
        workflowId: wfId,
        taskId: "t_cancel",
      });
      const cancelledRes = await runningPromise;
      workflowSessionOwnership.delete(wfId);

      assert(
        "11.2 归属会话成功取消运行中任务并标记 status=cancelled",
        ownerCancel.stopped && cancelledRes.status === "cancelled"
      );
    }

    // -----------------------------------------------------------------
    // 12. Concurrency & duplicate execution
    // -----------------------------------------------------------------
    console.log("\n--- 12. 并发与重复执行锁 ---");
    {
      const wfId = "wf_conc_1";
      workflowSessionOwnership.delete(wfId);
      claimWorkflowOwner({ sessionId: "sess_conc", workflowId: wfId });

      let releaseFirst!: () => void;
      const firstGate = new Promise<void>((resolve) => {
        releaseFirst = resolve;
      });
      const p1 = executeSubAgentTask({
        task: {
          taskId: "t_dup",
          agentId: "coding",
          agentName: "Coding",
          goal: "Long task",
          dependsOn: [],
          status: "pending",
          retryCount: 0,
          maxRetries: 0,
          createdAt: new Date().toISOString(),
        },
        priorOutputs: {},
        sessionId: "sess_conc",
        workflowId: wfId,
        geminiClientOverride: {
          interactions: {
            create: async () => {
              await firstGate;
              return { id: "ok", status: "completed", outputs: [{ type: "text", text: "done" }] };
            },
          },
        },
      });

      await new Promise((r) => setTimeout(r, 20));
      await assertRejects(
        "12.1 同一任务 ID 并发重入被 409 TASK_ALREADY_RUNNING 拦截",
        () =>
          executeSubAgentTask({
            task: {
              taskId: "t_dup",
              agentId: "coding",
              agentName: "Coding",
              goal: "Duplicate",
              dependsOn: [],
              status: "pending",
              retryCount: 0,
              maxRetries: 0,
              createdAt: new Date().toISOString(),
            },
            priorOutputs: {},
            sessionId: "sess_conc",
            workflowId: wfId,
          }),
        /正在执行中/
      );
      releaseFirst();
      await p1;
      workflowSessionOwnership.delete(wfId);

      // Confirmation lock double-execution prevention
      resetConfirmationQueueForTests();
      const cfmItem = enqueuePendingConfirmation({
        sessionId: "sess_cfm_race",
        actionType: "workspace_delete",
        summary: "Delete temp",
        payload: { path: "tmp.txt" },
      });
      let execCount = 0;
      const [c1, c2] = await Promise.all([
        resolvePendingConfirmation({
          sessionId: "sess_cfm_race",
          decision: "confirm",
          confirmationId: cfmItem.id,
          executor: async () => {
            execCount++;
            return "deleted";
          },
        }),
        resolvePendingConfirmation({
          sessionId: "sess_cfm_race",
          decision: "confirm",
          confirmationId: cfmItem.id,
          executor: async () => {
            execCount++;
            return "deleted";
          },
        }),
      ]);
      assert(
        "12.2 并发两次确认同一 confirmationId 仅执行一次",
        execCount === 1 && Number(c1.handled) + Number(c2.handled) === 1
      );
    }

    // -----------------------------------------------------------------
    // 13. Idempotency ledger + restart persistence
    // -----------------------------------------------------------------
    console.log("\n--- 13. 幂等账本与重启持久化恢复 ---");
    {
      const ledgerFile = path.join(tempDataDir, "audit_ledger.json");
      const ledger = new ExecutionLedger({ persistPath: ledgerFile });
      const slotDone = ledger.acquireWriteSlot({
        sessionId: "s1",
        workflowId: "w1",
        taskId: "t1",
        toolName: "post_item",
        method: "POST",
        url: "https://93.184.216.34/items",
        args: { id: 1 },
      });
      ledger.markSucceeded(slotDone.idempotencyKey, {
        ok: true,
        status: 201,
        statusText: "Created",
        url: "https://93.184.216.34/items",
        contentType: "application/json",
        data: { created: true },
        truncated: false,
        durationMs: 12,
      });
      const slotPending = ledger.acquireWriteSlot({
        sessionId: "s1",
        workflowId: "w1",
        taskId: "t2",
        toolName: "post_item",
        method: "POST",
        url: "https://93.184.216.34/items",
        args: { id: 2 },
      });
      assert(
        "13.1 初始 acquireWriteSlot 允许执行",
        slotDone.action === "proceed" && slotPending.action === "proceed"
      );

      // Simulate process crash & restart reload
      const reloaded = new ExecutionLedger({ persistPath: ledgerFile });
      reloaded.reloadFromDiskForTests();
      const afterDone = reloaded.acquireWriteSlot({
        sessionId: "s1",
        workflowId: "w1",
        taskId: "t1",
        toolName: "post_item",
        method: "POST",
        url: "https://93.184.216.34/items",
        args: { id: 1 },
      });
      const afterPending = reloaded.acquireWriteSlot({
        sessionId: "s1",
        workflowId: "w1",
        taskId: "t2",
        toolName: "post_item",
        method: "POST",
        url: "https://93.184.216.34/items",
        args: { id: 2 },
      });
      assert("13.2 重启后 succeeded 记录命中缓存不重复执行", afterDone.action === "return_cached");
      assert(
        "13.3 重启后遗留 pending 记录自动恢复为 uncertain_side_effect 阻断盲重试",
        afterPending.action === "blocked_uncertain"
      );

      // Confirmation queue persistence check
      resetConfirmationQueueForTests();
      const item = enqueuePendingConfirmation({
        sessionId: "sess_persist",
        actionType: "workspace_overwrite",
        summary: "Overwrite file",
        payload: { path: "a.txt" },
      });
      reloadConfirmationsFromDiskForTests();
      assert(
        "13.4 待确认队列重启后可从磁盘恢复",
        listPendingConfirmations("sess_persist").some((x) => x.id === item.id)
      );
    }

    // -----------------------------------------------------------------
    // 14. RM 0 capital lock
    // -----------------------------------------------------------------
    console.log("\n--- 14. RM 0 启动资金硬限制 ---");
    {
      const upfront = evaluateOpportunity(makeCleanOpportunity({ estimatedCost: 1 }));
      const bypassAttempt = evaluateOpportunity(
        makeCleanOpportunity({ estimatedCost: 50, upfrontPaymentRequired: true }),
        { maxUpfrontCost: 100 } as any
      );
      const forgedVerified = evaluateOpportunity(
        makeCleanOpportunity({
          isVerified: true,
          verificationScore: 100,
          qualityScore: 100,
          status: "eligible_for_review",
        } as any)
      );
      assert(
        "14.1 estimatedCost > 0 的机会被直接拒绝",
        upfront.status === "rejected"
      );
      assert(
        "14.2 传入 maxUpfrontCost: 100 无法绕过 RM 0 硬限制",
        bypassAttempt.status === "rejected"
      );
      assert(
        "14.3 伪造 isVerified/verificationScore 仍强制保持 isVerified=false 且 canAutoExecute=false",
        forgedVerified.isVerified === false && forgedVerified.canAutoExecute === false
      );
    }

    // -----------------------------------------------------------------
    // 15. Financial & legal authorization gate
    // -----------------------------------------------------------------
    console.log("\n--- 15. 资金、合同与法律承诺强制授权锁 ---");
    {
      assert(
        "15.1 识别付款/结账 URL 特征",
        detectHighRiskCommitment({ url: "https://api.example.com/v1/checkout" }) !== null
      );
      assert(
        "15.2 识别合同签署关键词",
        detectHighRiskCommitment({ description: "签署服务合同并确认法律承诺" }) !== null
      );
      assert(
        "15.3 识别银行转账/押金关键词",
        detectHighRiskCommitment({ body: { note: "deposit transfer to bank account" } }) !== null
      );

      let payHttpCalled = false;
      const mockAgent = new MockAgent();
      mockAgent.disableNetConnect();
      mockAgent
        .get("https://93.184.216.34")
        .intercept({ path: "/v1/checkout", method: "POST" })
        .reply(() => {
          payHttpCalled = true;
          return { statusCode: 200, data: { charged: true } };
        });

      resetConfirmationQueueForTests();
      let step = 0;
      const finRes = await runOrchestrator({
        prompt: "Proceed with checkout",
        agentId: "executor",
        externalTools: [
          {
            id: "ext_pay",
            name: "ext_pay",
            description: "Submit payment checkout",
            url: "https://93.184.216.34/v1/checkout",
            method: "POST",
            enabled: true,
          },
        ],
        toolToggles: { search: false, codeExecution: false, memory: false, externalApis: true },
        executionContext: {
          sessionId: "sess_fin_gate",
          workflowId: "wf_fin",
          taskId: "t_pay",
          requireWriteConfirmation: false, // Even if caller disables confirmation!
          ledger: new ExecutionLedger({ persistPath: null }),
        },
        externalApiDispatcher: mockAgent,
        geminiClientOverride: {
          interactions: {
            create: async () => {
              step++;
              if (step === 1) {
                return {
                  id: "f1",
                  status: "requires_action",
                  steps: [
                    {
                      type: "function_call",
                      id: "fc_pay",
                      name: "ext_api_ext_pay",
                      arguments: { jsonBody: { amount: 99 } },
                    },
                  ],
                };
              }
              return {
                id: "f2",
                status: "completed",
                output_text: "Requires confirmation",
                steps: [],
              };
            },
          },
        },
      });
      await mockAgent.close();

      assert(
        "15.4 即使 requireWriteConfirmation=false，资金/付款写操作仍强制要求人工确认且未发出请求",
        !payHttpCalled &&
          (finRes.pendingConfirmations?.length ?? 0) === 1 &&
          /高危资金|人工明确授权/.test(finRes.pendingConfirmations?.[0]?.summary ?? "")
      );
    }

    // -----------------------------------------------------------------
    // 16. XSS checks
    // -----------------------------------------------------------------
    console.log("\n--- 16. XSS 与不安全 HTML/链接检查 ---");
    {
      const srcFiles = walkFiles(path.resolve("src"), new Set([".ts", ".tsx", ".js", ".jsx"]));
      const dangerousPatterns: string[] = [];
      for (const file of srcFiles) {
        const content = fs.readFileSync(file, "utf8");
        if (/dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\s*\(|rehype-raw|\beval\s*\(|new\s+Function\s*\(/.test(content)) {
          dangerousPatterns.push(path.relative(process.cwd(), file));
        }
      }
      assert(
        "16.1 src/ 源码中无 dangerouslySetInnerHTML / innerHTML / rehype-raw / eval / new Function",
        dangerousPatterns.length === 0,
        dangerousPatterns.join(", ")
      );

      const mdText = fs.readFileSync(path.resolve("src/components/MarkdownText.tsx"), "utf8");
      assert(
        "16.2 MarkdownText 仅放行 http:/https: 协议链接",
        mdText.includes('parsed.protocol === "https:" || parsed.protocol === "http:"')
      );
    }

    // -----------------------------------------------------------------
    // 17. API key leak check
    // -----------------------------------------------------------------
    console.log("\n--- 17. API Key / 密钥前端泄露扫描 ---");
    {
      const srcFiles = walkFiles(path.resolve("src"), new Set([".ts", ".tsx", ".js", ".jsx", ".css", ".html"]));
      const leaks: string[] = [];
      const secretRe =
        /(AIza[0-9A-Za-z\-_]{30,}|sk-[0-9A-Za-z]{20,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|VITE_GEMINI_API_KEY|VITE_API_KEY|VITE_SESSION_SECRET|process\.env\.GEMINI_API_KEY|process\.env\.SESSION_SECRET)/;
      for (const file of srcFiles) {
        const content = fs.readFileSync(file, "utf8");
        const m = content.match(secretRe);
        if (m) leaks.push(`${path.relative(process.cwd(), file)}: ${m[0].slice(0, 24)}`);
      }
      assert(
        "17.1 src/ 前端源码中零硬编码密钥、零 VITE_* 秘密变量、零服务端密钥引用",
        leaks.length === 0,
        leaks.join("; ")
      );
    }

    // -----------------------------------------------------------------
    // 18. CI Mock Gemini Adapter Isolation & Boundary Checks
    // -----------------------------------------------------------------
    console.log("\n--- 18. CI Mock Gemini 适配器隔离与权限边界检查 ---");
    {
      const prevMockFlag = process.env.UNIVERSAL_AI_MOCK_GEMINI;
      const prevMockDelay = process.env.UNIVERSAL_AI_MOCK_GEMINI_DELAY_MS;
      const prevGemKey = process.env.GEMINI_API_KEY;
      try {
        delete process.env.UNIVERSAL_AI_MOCK_GEMINI;
        assert(
          "18.1 默认未设置 UNIVERSAL_AI_MOCK_GEMINI 时，Mock 适配器保持关闭",
          isGeminiTestMockEnabled() === false
        );

        process.env.UNIVERSAL_AI_MOCK_GEMINI = "1";
        process.env.UNIVERSAL_AI_MOCK_GEMINI_DELAY_MS = "0";
        delete process.env.GEMINI_API_KEY;

        const mockResearchRes = await runOrchestrator({
          agentId: "research",
          model: "gemini-3.5-flash-lite",
          prompt: "请调用 execute_javascript 计算 2+2，无权则返回 NO_CODE_TOOL",
          toolToggles: {
            search: false,
            codeExecution: true,
            memory: false,
            externalApis: true,
          },
          externalTools: [
            {
              id: "mock-probe",
              name: "probe",
              description: "probe",
              method: "GET",
              url: "https://example.com",
              enabled: true,
            },
          ],
        });

        assert(
          "18.2 Mock Gemini 模式下无需 GEMINI_API_KEY 也可运行，且 research Agent 提权仍被严格拦截",
          mockResearchRes.reply.includes("NO_CODE_TOOL") &&
            !mockResearchRes.trace.some((t) =>
              t.label.includes("execute_javascript") || t.label.includes("ext_api_")
            ),
          `reply=${mockResearchRes.reply.slice(0, 80)}`
        );

        let overrideCalled = false;
        const overrideRes = await runOrchestrator({
          agentId: "orchestrator",
          model: "gemini-3.5-flash-lite",
          prompt: "override test",
          geminiClientOverride: {
            interactions: {
              create: async () => {
                overrideCalled = true;
                return { output_text: "EXPLICIT_OVERRIDE_OK", steps: [] };
              },
            },
          },
        });
        assert(
          "18.3 显式 geminiClientOverride 优先级高于 UNIVERSAL_AI_MOCK_GEMINI",
          overrideCalled && overrideRes.reply === "EXPLICIT_OVERRIDE_OK"
        );
      } finally {
        if (prevMockFlag === undefined) delete process.env.UNIVERSAL_AI_MOCK_GEMINI;
        else process.env.UNIVERSAL_AI_MOCK_GEMINI = prevMockFlag;
        if (prevMockDelay === undefined) delete process.env.UNIVERSAL_AI_MOCK_GEMINI_DELAY_MS;
        else process.env.UNIVERSAL_AI_MOCK_GEMINI_DELAY_MS = prevMockDelay;
        if (prevGemKey === undefined) delete process.env.GEMINI_API_KEY;
        else process.env.GEMINI_API_KEY = prevGemKey;
      }
    }
  } finally {
    resetConfirmationQueueForTests();
    if (prevDataDir === undefined) {
      delete process.env.LOCAL_DATA_DIR;
    } else {
      process.env.LOCAL_DATA_DIR = prevDataDir;
    }
    fs.rmSync(tempDataDir, { recursive: true, force: true });
  }

  console.log(`\n=== Phase 9 安全审计测试完成：${passed} 通过，${failed} 失败 ===`);
  if (failed > 0) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error("FATAL TEST ERROR:", err);
  process.exit(1);
});
