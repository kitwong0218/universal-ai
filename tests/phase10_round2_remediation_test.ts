import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  BoundedMemoryRateLimitStore,
  createBoundedRateLimiter,
} from "../server/rateLimiter.ts";
import {
  authorizeStoredMemoryForOwner,
  deleteStoredExternalToolForOwner,
  deleteStoredMemoryForOwner,
  listStoredExternalToolsForOwner,
  listStoredMemoriesForOwner,
  sanitizeUntrustedMemories,
  saveStoredExternalToolsForOwner,
  saveStoredMemoriesForOwner,
  verifyStoredMemoryByServer,
} from "../server/storage/localStore.ts";
import {
  consumeWriteAuthorization,
  decideWriteAuthorization,
  issueWriteAuthorization,
  reloadWriteAuthorizationsFromDiskForTests,
  resetWriteAuthorizationsForTests,
} from "../server/tools/writeAuthorization.ts";
import { ExecutionLedger } from "../server/tools/executionLedger.ts";
import {
  localMemoryRepository,
  parseAndSanitizeMemoryImport,
} from "../src/services/memoryStore.ts";

const BASE_URL = process.env.TEST_BASE_URL || "http://127.0.0.1:3000";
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

async function acquireSessionCookie(): Promise<string> {
  const res = await fetch(`${BASE_URL}/api/health`, { method: "GET" });
  const raw = res.headers.get("set-cookie") ?? "";
  const match = raw.match(/uai_sid=[^;]+/);
  return match ? match[0] : "";
}

async function apiReq(
  cookie: string,
  method: "GET" | "POST",
  urlPath: string,
  body?: unknown,
  extraHeaders?: Record<string, string>
): Promise<{ status: number; data: any; headers: Headers }> {
  const headers: Record<string, string> = {
    Origin: BASE_URL,
    "X-Requested-With": "UniversalAI",
    Cookie: cookie,
    ...extraHeaders,
  };
  if (method === "POST") {
    headers["Content-Type"] = "application/json";
  }
  const res = await fetch(`${BASE_URL}${urlPath}`, {
    method,
    headers,
    ...(method === "POST" ? { body: JSON.stringify(body ?? {}) } : {}),
  });
  let data: any = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  return { status: res.status, data, headers: res.headers };
}

function installMemoryLocalStorageShim(): void {
  if (typeof (globalThis as any).localStorage !== "undefined") return;
  const map = new Map<string, string>();
  (globalThis as any).localStorage = {
    getItem: (k: string) => map.get(k) ?? null,
    setItem: (k: string, v: string) => map.set(k, String(v)),
    removeItem: (k: string) => map.delete(k),
    clear: () => map.clear(),
  };
}

async function main() {
  console.log("=== Universal AI — Phase 1 第二轮安全整改集成与回归测试 ===\n");

  const tempDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "uai-round2-test-"));
  const prevDataDir = process.env.LOCAL_DATA_DIR;
  process.env.LOCAL_DATA_DIR = tempDataDir;

  try {
    // =================================================================
    // 1. Storage-layer isolated memories & external-tools + trust rules
    // =================================================================
    console.log("--- 1. 存储层用户隔离与记忆可信等级硬限制 ---");
    {
      const ownerA = "sess_owner_alpha_1";
      const ownerB = "sess_owner_beta_2";

      const savedA = saveStoredMemoriesForOwner(
        [
          {
            id: "mem_a_manual",
            title: "Alpha Manual Note",
            category: "project",
            content: "Private Alpha roadmap",
            source: "manual",
            verified: true,
            authorized: true,
            confidence: "verified",
          },
          {
            id: "mem_a_agent",
            title: "Alpha Proposed Fact",
            category: "knowledge",
            content: "Model claimed fact",
            source: "agent_proposed",
            verified: true,
            authorized: true,
            confidence: "verified",
          },
        ],
        ownerA
      );
      assert(
        "1.1 /save 强制将新录入/导入的 manual 与 agent_proposed 记忆置为 verified=false, authorized=false, provisional",
        savedA.items.length === 2 &&
          savedA.verifiedCount === 0 &&
          savedA.items.every((m) => !m.verified && !m.authorized && m.confidence === "provisional")
      );

      // Attempt to spoof agent_proposed -> manual and elevate verified/authorized
      const spoofed = saveStoredMemoriesForOwner(
        [
          {
            id: "mem_a_agent",
            title: "Alpha Proposed Fact",
            category: "knowledge",
            content: "Model claimed fact",
            source: "manual",
            verified: true,
            authorized: true,
            confidence: "verified",
          },
        ],
        ownerA
      );
      assert(
        "1.2 伪造 source=manual 无法洗白已存在的 agent_proposed 记忆",
        spoofed.items[0].source === "agent_proposed" &&
          spoofed.items[0].verified === false &&
          spoofed.items[0].authorized === false &&
          spoofed.items[0].confidence === "provisional"
      );

      // Owner B cannot read or delete Owner A's memories
      assert(
        "1.3 用户 B 读取到的 memories 为空，完全隔离用户 A 数据",
        listStoredMemoriesForOwner(ownerB).items.length === 0
      );
      assert(
        "1.4 用户 B 尝试删除用户 A 的记忆 ID 返回 false",
        deleteStoredMemoryForOwner("mem_a_agent", ownerB) === false
      );

      // Server-side verification & explicit user authorization
      saveStoredMemoriesForOwner(
        [
          {
            id: "mem_a_verify",
            title: "Verified Fact",
            category: "knowledge",
            content: "Confirmed via official docs",
            source: "manual",
          },
        ],
        ownerA
      );
      const authRes = authorizeStoredMemoryForOwner("mem_a_verify", true, ownerA);
      const crossAuth = authorizeStoredMemoryForOwner("mem_a_verify", false, ownerB);
      assert(
        "1.5 仅归属用户可通过显式授权流程设置 authorized=true",
        authRes?.authorized === true && crossAuth === null
      );

      const verified = verifyStoredMemoryByServer(
        "mem_a_verify",
        ownerA,
        "https://docs.example.com/spec"
      );
      assert(
        "1.6 可信服务端核验流程可将 manual 记忆标记为 verified=true 且记录证据 URL",
        verified?.verified === true &&
          verified?.verifiedByServer === true &&
          verified?.verifiedEvidenceRef === "https://docs.example.com/spec"
      );

      // Modifying content resets server-verified status back to false
      const modified = saveStoredMemoriesForOwner(
        [
          {
            id: "mem_a_verify",
            title: "Verified Fact",
            category: "knowledge",
            content: "Tampered content after verification",
            source: "manual",
            verified: true,
            authorized: true,
          },
        ],
        ownerA
      );
      assert(
        "1.7 修改已核验记忆内容后自动失效 verified 与 authorized",
        modified.items[0].verified === false && modified.items[0].authorized === false
      );

      // Cannot verify agent_proposed even via server helper
      saveStoredMemoriesForOwner(
        [
          {
            id: "mem_prop_lock",
            title: "Agent Claim",
            category: "knowledge",
            content: "Unverified claim",
            source: "agent_proposed",
          },
        ],
        ownerA
      );
      let propVerifyBlocked = false;
      try {
        verifyStoredMemoryByServer("mem_prop_lock", ownerA, "https://docs.example.com/ref");
      } catch {
        propVerifyBlocked = true;
      }
      assert("1.8 agent_proposed 记忆即使调用服务端核验接口也拒绝直接提权", propVerifyBlocked);

      // Client-supplied memory array cross-checked against owner store
      const sanitizedForChat = sanitizeUntrustedMemories(
        [
          {
            id: "mem_evil_inject",
            title: "Fake Verified",
            category: "knowledge",
            content: "Injected",
            source: "manual",
            verified: true,
            authorized: true,
            confidence: "verified",
          },
        ],
        ownerA
      );
      assert(
        "1.9 对话载荷中未登记的伪造 verified/authorized 记忆强制降级为不可信",
        sanitizedForChat.length === 1 &&
          sanitizedForChat[0].verified === false &&
          sanitizedForChat[0].authorized === false
      );

      // External tools per-owner isolation
      saveStoredExternalToolsForOwner(
        [
          {
            id: "tool_alpha_1",
            name: "Alpha Tool",
            description: "Owner A private tool",
            url: "https://93.184.216.34/alpha",
            method: "GET",
            enabled: true,
          },
        ],
        ownerA
      );
      assert(
        "1.10 用户 B 看不到也无法删除用户 A 的 external-tools",
        listStoredExternalToolsForOwner(ownerB).length === 0 &&
          deleteStoredExternalToolForOwner("tool_alpha_1", ownerB) === false
      );

      // Frontend memoryStore source-laundering & import taint checks
      installMemoryLocalStorageShim();
      const imported = parseAndSanitizeMemoryImport(
        JSON.stringify({
          schemaVersion: 2,
          items: [
            {
              id: "imp_agent_1",
              title: "Imported Proposal",
              category: "knowledge",
              content: "Suspicious",
              source: "agent_proposed",
              verified: true,
              authorized: true,
              confidence: "verified",
            },
          ],
        }),
        []
      );
      assert(
        "1.11 前端导入解析剥离伪造 source/verified/authorized 并强制为不可信 provisional 默认状态",
        imported.additions[0].source === "manual" &&
          imported.additions[0].verified === false &&
          imported.additions[0].authorized === false &&
          imported.additions[0].confidence === "provisional"
      );

      const addedProp = localMemoryRepository.add({
        title: "UI Proposal",
        category: "knowledge",
        content: "Original",
        tags: [],
        authorized: false,
        source: "agent_proposed",
        verified: true,
        confidence: "verified",
      });
      const launderAttempt = localMemoryRepository.update(addedProp.id, {
        source: "manual",
        verified: true,
        confidence: "verified",
      });
      assert(
        "1.12 前端 memoryStore.update 阻止将 agent_proposed 篡改为 manual 提权",
        Boolean(launderAttempt) &&
          launderAttempt!.source === "agent_proposed" &&
          launderAttempt!.verified === false
      );
    }

    // =================================================================
    // 2. Bounded Rate Limiter & Resource Exhaustion Protection
    // =================================================================
    console.log("\n--- 2. 限流容量上限、安全淘汰与防伪造 Session 绕过 ---");
    {
      const store = new BoundedMemoryRateLimitStore({ maxKeys: 60, sweepIntervalMs: 1000 });
      const t0 = 1_000_000;
      // Attacker key hits maxRequests=5 and gets blocked
      for (let i = 0; i < 6; i++) {
        store.consume("api:sid:attacker", t0, 60_000, 5);
      }
      const blockedBefore = store.consume("api:sid:attacker", t0 + 10, 60_000, 5);
      assert("2.1 攻击者超限后被拦截 (allowed=false)", !blockedBefore.allowed);

      // Flood 500 unique decoy session keys to attempt OOM and eviction bypass
      for (let i = 0; i < 500; i++) {
        store.consume(`api:sid:decoy_${i}`, t0 + 20 + i, 60_000, 5);
      }
      const stats = store.getStats();
      assert(
        "2.2 遭受 500 个随机新 key 洪泛后 Map 容量严格不超过 maxKeys(60)",
        stats.size <= 60 && stats.evictedOverflow > 0,
        `size=${stats.size} evicted=${stats.evictedOverflow}`
      );
      const blockedAfter = store.consume("api:sid:attacker", t0 + 600, 60_000, 5);
      assert(
        "2.3 低活跃淘汰策略保护高风险封禁记录不被伪造新 Session 挤出",
        !blockedAfter.allowed
      );

      // Advance past windowMs -> expired buckets pruned
      store.consume("api:sid:fresh", t0 + 70_000, 60_000, 5);
      assert(
        "2.4 超过时间窗口后自动清理过期记录",
        store.size() === 1 && store.getStats().prunedExpired > 0
      );

      // Dual-key IP throttle stops session rotation from same IP
      const limiter = createBoundedRateLimiter({
        scope: "test",
        maxRequests: 2,
        ipMaxRequests: 3,
        maxKeys: 50,
      });
      const makeRes = () => {
        let code = 200;
        return {
          get code() {
            return code;
          },
          setHeader() {},
          status(c: number) {
            code = c;
            return this;
          },
          json() {
            return this;
          },
        };
      };
      const statuses: number[] = [];
      for (let i = 0; i < 4; i++) {
        const res = makeRes();
        let nextCalled = false;
        limiter.handler(
          { ip: "203.0.113.10", trustedSessionId: `rotating_${i}` } as any,
          res as any,
          () => {
            nextCalled = true;
          }
        );
        statuses.push(nextCalled ? 200 : res.code);
      }
      assert(
        "2.5 同一 IP 轮换不同 Session Cookie 仍触发 IP 级 429 限流",
        statuses.join(",") === "200,200,200,429",
        statuses.join(",")
      );

      // Different IP still works normally
      const cleanRes = makeRes();
      let cleanNext = false;
      limiter.handler(
        { ip: "203.0.113.99", trustedSessionId: "normal_user" } as any,
        cleanRes as any,
        () => {
          cleanNext = true;
        }
      );
      assert("2.6 正常用户的其他 IP 不受攻击者限流影响", cleanNext);
    }

    // =================================================================
    // 3. One-time Server-Side Write Authorization Store & Restart Safety
    // =================================================================
    console.log("\n--- 3. 服务端一次性写授权绑定与防重放 ---");
    {
      resetWriteAuthorizationsForTests();
      const grant = issueWriteAuthorization({
        sessionId: "sess_w1",
        workflowId: "wf_1",
        taskId: "task_1",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/orders",
        body: { item: "book", qty: 1 },
      });

      const unapproved = consumeWriteAuthorization({
        authorizationId: grant.id,
        sessionId: "sess_w1",
        workflowId: "wf_1",
        taskId: "task_1",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/orders",
        body: { item: "book", qty: 1 },
      });
      assert("3.1 未批准 (pending) 的授权记录拒绝消费", !unapproved.ok && unapproved.statusCode === 403);

      const crossApprove = decideWriteAuthorization({
        authorizationId: grant.id,
        sessionId: "sess_w2",
        decision: "confirm",
      });
      assert("3.2 其他用户无法批准该写操作授权", !crossApprove.ok && crossApprove.statusCode === 403);

      const approved = decideWriteAuthorization({
        authorizationId: grant.id,
        sessionId: "sess_w1",
        decision: "confirm",
      });
      assert("3.3 归属用户批准后状态转为 approved", approved.ok && approved.record?.status === "approved");

      const badUrl = consumeWriteAuthorization({
        authorizationId: grant.id,
        sessionId: "sess_w1",
        workflowId: "wf_1",
        taskId: "task_1",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/evil-endpoint",
        body: { item: "book", qty: 1 },
      });
      const badBody = consumeWriteAuthorization({
        authorizationId: grant.id,
        sessionId: "sess_w1",
        workflowId: "wf_1",
        taskId: "task_1",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/orders",
        body: { item: "book", qty: 999 },
      });
      const badTask = consumeWriteAuthorization({
        authorizationId: grant.id,
        sessionId: "sess_w1",
        workflowId: "wf_1",
        taskId: "other_task",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/orders",
        body: { item: "book", qty: 1 },
      });
      const badUser = consumeWriteAuthorization({
        authorizationId: grant.id,
        sessionId: "sess_w2",
        workflowId: "wf_1",
        taskId: "task_1",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/orders",
        body: { item: "book", qty: 1 },
      });
      assert(
        "3.4 篡改 URL/Body/taskId 或跨用户消费均被严格拒绝",
        !badUrl.ok && !badBody.ok && !badTask.ok && !badUser.ok
      );

      const consumed = consumeWriteAuthorization({
        authorizationId: grant.id,
        sessionId: "sess_w1",
        workflowId: "wf_1",
        taskId: "task_1",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/orders",
        body: { item: "book", qty: 1 },
      });
      assert("3.5 完全匹配的授权记录可成功一次性消费", consumed.ok && Boolean(consumed.idempotencyKey));

      // Simulate restart reload before replay attempt
      reloadWriteAuthorizationsFromDiskForTests();
      const replayed = consumeWriteAuthorization({
        authorizationId: grant.id,
        sessionId: "sess_w1",
        workflowId: "wf_1",
        taskId: "task_1",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/orders",
        body: { item: "book", qty: 1 },
      });
      assert(
        "3.6 重启后再次使用已消费授权仍被 409 WRITE_AUTHORIZATION_REUSED 阻断",
        !replayed.ok && replayed.statusCode === 409
      );

      // Verify uncertain_side_effect safety remains intact
      const ledger = new ExecutionLedger({ persistPath: path.join(tempDataDir, "r2_ledger.json") });
      const slot = ledger.acquireWriteSlot({
        sessionId: "sess_w1",
        workflowId: "wf_1",
        taskId: "task_u",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/orders",
        args: { id: 42 },
      });
      ledger.markUncertain(slot.idempotencyKey, "503 timeout");
      const retryBlocked = ledger.acquireWriteSlot({
        sessionId: "sess_w1",
        workflowId: "wf_1",
        taskId: "task_u",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/orders",
        args: { id: 42 },
      });
      assert(
        "3.7 uncertain_side_effect 仍阻断未确认重试",
        retryBlocked.action === "blocked_uncertain"
      );
    }

    // =================================================================
    // 4. Live HTTP Dual-User Isolation & One-Time Write Auth Tests
    // =================================================================
    console.log("\n--- 4. 真实 HTTP 双用户隔离与写操作授权集成测试 ---");
    {
      const cookieA = await acquireSessionCookie();
      const cookieB = await acquireSessionCookie();
      assert("4.1 成功获取两个独立签名会话 Cookie", Boolean(cookieA && cookieB && cookieA !== cookieB));

      // Memories isolation over HTTP
      const memSaveA = await apiReq(cookieA, "POST", "/api/storage/memories/save", {
        items: [
          {
            id: "http_mem_a1",
            title: "HTTP Secret A",
            category: "project",
            content: "Only A should see this",
            source: "manual",
            verified: true,
            authorized: true,
            confidence: "verified",
          },
        ],
      });
      assert(
        "4.2 HTTP /memories/save 强制置 verified=false 且 authorized=false",
        memSaveA.status === 200 &&
          memSaveA.data?.items?.[0]?.verified === false &&
          memSaveA.data?.items?.[0]?.authorized === false
      );

      const memListB = await apiReq(cookieB, "GET", "/api/storage/memories");
      assert(
        "4.3 HTTP 双用户隔离：B 无法读取 A 的 memories",
        memListB.status === 200 &&
          Array.isArray(memListB.data?.items) &&
          memListB.data.items.length === 0
      );

      const memVerifyNoToken = await apiReq(cookieA, "POST", "/api/storage/memories/verify", {
        id: "http_mem_a1",
        evidenceRef: "https://docs.example.com/proof",
      });
      assert(
        "4.4 HTTP /memories/verify 未带可信服务端核验凭证返回 403",
        memVerifyNoToken.status === 403 && memVerifyNoToken.data?.code === "SERVER_VERIFICATION_REQUIRED"
      );

      const memAuthBOnA = await apiReq(cookieB, "POST", "/api/storage/memories/authorize", {
        id: "http_mem_a1",
        authorized: true,
      });
      const memAuthA = await apiReq(cookieA, "POST", "/api/storage/memories/authorize", {
        id: "http_mem_a1",
        authorized: true,
      });
      assert(
        "4.5 HTTP /memories/authorize 仅归属用户可授权（B 返回 404，A 返回 200 且 authorized=true）",
        memAuthBOnA.status === 404 &&
          memAuthA.status === 200 &&
          memAuthA.data?.item?.authorized === true
      );

      // External tools isolation over HTTP
      const toolSaveA = await apiReq(cookieA, "POST", "/api/storage/external-tools/save", {
        tools: [
          {
            id: "http_tool_a1",
            name: "Alpha Private Tool",
            description: "Secret endpoint",
            url: "https://93.184.216.34/a",
            method: "GET",
            enabled: true,
          },
        ],
      });
      const toolListB = await apiReq(cookieB, "GET", "/api/storage/external-tools");
      const toolDelB = await apiReq(cookieB, "POST", "/api/storage/external-tools/delete", {
        id: "http_tool_a1",
      });
      const toolListA = await apiReq(cookieA, "GET", "/api/storage/external-tools");
      assert(
        "4.6 HTTP 双用户隔离：B 无法读取或删除 A 的 external-tools",
        toolSaveA.status === 200 &&
          toolListB.status === 200 &&
          toolListB.data?.tools?.length === 0 &&
          toolDelB.data?.deleted === false &&
          toolListA.data?.tools?.length === 1
      );

      // One-time external write authorization over HTTP
      const testWfId = "wf-phase10-wauth";
      const testTaskId = "task-phase10-wauth-1";
      const bypassBool = await apiReq(cookieA, "POST", "/api/tools/external-api", {
        url: "http://127.0.0.1:3000/api/health",
        method: "POST",
        body: { test: 1 },
        workflowId: testWfId,
        taskId: testTaskId,
        explicitWriteConfirmed: true, // MUST BE IGNORED!
      });
      const grantId: string = bypassBool.data?.authorization?.id ?? "";
      assert(
        "4.7 HTTP 仅传 explicitWriteConfirmed=true 被 403 拦截并返回服务端待确认 grantId",
        bypassBool.status === 403 &&
          bypassBool.data?.code === "WRITE_CONFIRMATION_REQUIRED" &&
          grantId.startsWith("wauth_")
      );

      const usePending = await apiReq(cookieA, "POST", "/api/tools/external-api", {
        url: "http://127.0.0.1:3000/api/health",
        method: "POST",
        body: { test: 1 },
        workflowId: testWfId,
        taskId: testTaskId,
        authorizationId: grantId,
      });
      assert(
        "4.8 HTTP 使用未批准的 pending authorizationId 返回 403",
        usePending.status === 403 && usePending.data?.code === "WRITE_AUTHORIZATION_NOT_APPROVED"
      );

      const approveByB = await apiReq(cookieB, "POST", "/api/tools/external-api/authorize", {
        authorizationId: grantId,
        decision: "confirm",
      });
      assert("4.9 HTTP B 无法批准 A 的写操作授权 (403)", approveByB.status === 403);

      const approveByA = await apiReq(cookieA, "POST", "/api/tools/external-api/authorize", {
        authorizationId: grantId,
        decision: "confirm",
      });
      assert("4.10 HTTP A 成功批准一次性写授权 (200 approved)", approveByA.status === 200);

      const useByB = await apiReq(cookieB, "POST", "/api/tools/external-api", {
        url: "http://127.0.0.1:3000/api/health",
        method: "POST",
        body: { test: 1 },
        workflowId: testWfId,
        taskId: testTaskId,
        authorizationId: grantId,
      });
      const useTampered = await apiReq(cookieA, "POST", "/api/tools/external-api", {
        url: "http://127.0.0.1:3000/api/health",
        method: "POST",
        body: { test: 999 },
        workflowId: testWfId,
        taskId: testTaskId,
        authorizationId: grantId,
      });
      assert(
        "4.11 HTTP 跨用户或篡改请求体使用授权被 403 拒绝",
        useByB.status === 403 &&
          useTampered.status === 403 &&
          useTampered.data?.code === "WRITE_AUTHORIZATION_MISMATCH"
      );

      // Consume once (target is loopback so SSRF guard STILL blocks actual HTTP call safely!)
      const consumeOnce = await apiReq(cookieA, "POST", "/api/tools/external-api", {
        url: "http://127.0.0.1:3000/api/health",
        method: "POST",
        body: { test: 1 },
        workflowId: testWfId,
        taskId: testTaskId,
        authorizationId: grantId,
      });
      const replay = await apiReq(cookieA, "POST", "/api/tools/external-api", {
        url: "http://127.0.0.1:3000/api/health",
        method: "POST",
        body: { test: 1 },
        workflowId: testWfId,
        taskId: testTaskId,
        authorizationId: grantId,
      });
      assert(
        "4.12 HTTP 授权消费后仍受 SSRF 拦截且再次重放返回 409 WRITE_AUTHORIZATION_REUSED",
        consumeOnce.status === 400 &&
          consumeOnce.data?.ok === false &&
          replay.status === 409 &&
          replay.data?.code === "WRITE_AUTHORIZATION_REUSED"
      );

      // Clean up test session data created on live server
      await apiReq(cookieA, "POST", "/api/storage/memories/delete", { id: "http_mem_a1" });
      await apiReq(cookieA, "POST", "/api/storage/external-tools/delete", { id: "http_tool_a1" });
    }
  } finally {
    resetWriteAuthorizationsForTests();
    if (prevDataDir === undefined) {
      delete process.env.LOCAL_DATA_DIR;
    } else {
      process.env.LOCAL_DATA_DIR = prevDataDir;
    }
    fs.rmSync(tempDataDir, { recursive: true, force: true });
  }

  console.log(`\n=== Phase 10 第二轮安全整改测试完成：${passed} 通过，${failed} 失败 ===`);
  if (failed > 0) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error("FATAL TEST ERROR:", err);
  process.exit(1);
});
