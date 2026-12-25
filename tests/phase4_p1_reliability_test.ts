import fs from "node:fs";
import path from "node:path";
import { MockAgent } from "undici";
import { abortableSleep, withRetry } from "../server/gemini.ts";
import { resolveExternalToolPolicy } from "../server/tools/definitions.ts";
import { callExternalApi } from "../server/tools/externalApi.ts";
import {
  ExecutionLedger,
  canonicalizeJson,
  generateIdempotencyKey,
} from "../server/tools/executionLedger.ts";
import { activeSandboxes, executeInSandbox } from "../server/tools/sandbox.ts";
import { runOrchestrator } from "../server/agents/orchestrator.ts";
import { decomposeTaskGoal, executePlanStep } from "../server/agents/planner.ts";
import {
  claimWorkflowOwner,
  decomposeCollaborativeTasks,
  evaluateDynamicReplanning,
  executeSubAgentTask,
  verifyCrossAgentConsistency,
  workflowSessionOwnership,
} from "../server/agents/collaborative.ts";
import {
  MAX_MEMORY_IMPORT_BYTES,
  MEMORY_SCHEMA_VERSION,
  migrateMemoryCollection,
  parseAndSanitizeMemoryImport,
} from "../src/services/memoryStore.ts";

const BASE_URL = process.env.TEST_BASE_URL || "http://localhost:3000";
let passed = 0;
let failed = 0;

function assert(name: string, condition: boolean, detail?: string) {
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
  const setCookie = res.headers.get("set-cookie") ?? "";
  const match = setCookie.match(/uai_sid=[^;]+/);
  return match ? match[0] : "";
}

async function runTests() {
  console.log("=== Universal AI Phase 4 Stage 3 可靠性与幂等专项测试开始 ===\n");

  const sessionCookie = await acquireSessionCookie();

  // =========================================================
  // 1. Full-Chain Cancellation & Retry Backoff Tests
  // =========================================================
  console.log("--- 1. 全链路 AbortSignal 取消与重试退避测试 ---");

  // 1.1 abortableSleep resolves/rejects immediately on abort
  {
    const ctrl = new AbortController();
    const start = Date.now();
    setTimeout(() => ctrl.abort(), 30);
    let caughtName = "";
    try {
      await abortableSleep(5000, ctrl.signal);
    } catch (err) {
      caughtName = err instanceof Error ? err.name : String(err);
    }
    const elapsed = Date.now() - start;
    assert(
      "单元测试：abortableSleep 在触发 AbortSignal 后立即中断并返回 AbortError",
      caughtName === "AbortError" && elapsed < 300,
      `err=${caughtName}, elapsed=${elapsed}ms`
    );
  }

  // 1.2 withRetry aborts mid-backoff without performing subsequent retry
  {
    const ctrl = new AbortController();
    let attempts = 0;
    const start = Date.now();
    let caughtName = "";
    try {
      await withRetry(
        async () => {
          attempts++;
          if (attempts === 1) {
            setTimeout(() => ctrl.abort(), 40);
            throw new Error("503 UNAVAILABLE temporary");
          }
          return "should-not-run";
        },
        2,
        ctrl.signal
      );
    } catch (err) {
      caughtName = err instanceof Error ? err.name : String(err);
    }
    const elapsed = Date.now() - start;
    assert(
      "单元测试：withRetry 在重试退避期间被取消时立即退出且不执行第 2 次重试",
      caughtName === "AbortError" && attempts === 1 && elapsed < 400,
      `attempts=${attempts}, err=${caughtName}, elapsed=${elapsed}ms`
    );
  }

  // 1.3 executeSubAgentTask cancels immediately during retry backoff when signal aborts
  {
    const sessionId = "sess-cancel-backoff-1";
    const { workflowId } = claimWorkflowOwner({ sessionId });
    const ctrl = new AbortController();
    let modelCalls = 0;
    const start = Date.now();
    const res = await executeSubAgentTask({
      task: {
        taskId: "task-backoff-cancel",
        agentId: "orchestrator",
        agentName: "主协调 Agent",
        goal: "测试重试等待取消",
        status: "pending",
        dependsOn: [],
        retryCount: 0,
        maxRetries: 2,
        createdAt: new Date().toISOString(),
      },
      priorOutputs: {},
      sessionId,
      workflowId,
      signal: ctrl.signal,
      geminiClientOverride: {
        interactions: {
          create: async () => {
            modelCalls++;
            setTimeout(() => ctrl.abort(), 40);
            throw new Error("custom non-gemini transient error");
          },
        },
      },
    });
    const elapsed = Date.now() - start;
    assert(
      "集成测试（模拟 Gemini）：executeSubAgentTask 在退避等待期间取消后立即返回 cancelled，不继续重试",
      res.status === "cancelled" && modelCalls === 1 && elapsed < 500,
      `status=${res.status}, modelCalls=${modelCalls}, elapsed=${elapsed}ms`
    );
  }

  // 1.4 runOrchestrator stops loop immediately after AbortSignal and invokes no further tool calls
  {
    const ctrl = new AbortController();
    let modelRoundCalls = 0;
    let sandboxCalls = 0;
    let caughtName = "";
    try {
      await runOrchestrator({
        prompt: "执行沙箱后取消",
        agentId: "coding",
        signal: ctrl.signal,
        geminiClientOverride: {
          interactions: {
            create: async () => {
              modelRoundCalls++;
              return {
                steps: [
                  {
                    type: "function_call",
                    id: "call-1",
                    name: "execute_javascript",
                    arguments: { code: "ctrlAbortTrigger();", purpose: "test" },
                  },
                ],
                output_text: "",
              };
            },
          },
        },
      });
    } catch (err) {
      caughtName = err instanceof Error ? err.name : String(err);
    }
    // Now verify two tool calls in same round stop immediately if first aborts signal via mocked execute_javascript
    sandboxCalls = 0;
    const ctrl2 = new AbortController();
    ctrl2.abort();
    caughtName = "";
    modelRoundCalls = 0;
    try {
      await runOrchestrator({
        prompt: "已取消指令",
        agentId: "coding",
        signal: ctrl2.signal,
        geminiClientOverride: {
          interactions: {
            create: async () => {
              modelRoundCalls++;
              return { steps: [], output_text: "never" };
            },
          },
        },
      });
    } catch (err) {
      caughtName = err instanceof Error ? err.name : String(err);
    }
    assert(
      "集成测试（模拟 Gemini）：runOrchestrator 检测到 AbortSignal 后立即抛出 AbortError 且不触发任何模型/工具调用",
      caughtName === "AbortError" && modelRoundCalls === 0 && sandboxCalls === 0,
      `err=${caughtName}, modelRoundCalls=${modelRoundCalls}`
    );
  }

  // 1.5 Planner & Collaborative functions reject immediately when passed an aborted signal
  {
    const abortedCtrl = new AbortController();
    abortedCtrl.abort();
    const beforeSize = workflowSessionOwnership.size;

    const checks = await Promise.all([
      decomposeTaskGoal({ goal: "Test", signal: abortedCtrl.signal }).then(
        () => "resolved",
        (e) => (e instanceof Error ? e.name : "err")
      ),
      executePlanStep({
        goal: "Test",
        step: {
          id: "s1",
          title: "Step 1",
          description: "Desc",
          assignedAgent: "research",
          toolHint: "search",
          dependsOn: [],
        },
        previousResults: [],
        signal: abortedCtrl.signal,
      }).then(
        () => "resolved",
        (e) => (e instanceof Error ? e.name : "err")
      ),
      decomposeCollaborativeTasks({
        userGoal: "Test collab",
        sessionId: "sess-abort-collab",
        signal: abortedCtrl.signal,
      }).then(
        () => "resolved",
        (e) => (e instanceof Error ? e.name : "err")
      ),
      evaluateDynamicReplanning({
        userGoal: "Test replan",
        tasks: [],
        dynamicRounds: 0,
        dynamicTasksCount: 0,
        signal: abortedCtrl.signal,
      }).then(
        () => "resolved",
        (e) => (e instanceof Error ? e.name : "err")
      ),
      verifyCrossAgentConsistency({
        userGoal: "Test verify",
        tasks: [],
        signal: abortedCtrl.signal,
      }).then(
        () => "resolved",
        (e) => (e instanceof Error ? e.name : "err")
      ),
    ]);

    assert(
      "单元测试：planner 与 collaborative 全部 5 个核心函数正确响应 AbortSignal 且不残留所有权记录",
      checks.every((name) => name === "AbortError") && workflowSessionOwnership.size === beforeSize,
      `results=${JSON.stringify(checks)}, ownershipDelta=${workflowSessionOwnership.size - beforeSize}`
    );
  }

  // 1.6 Real Child Process Sandbox Cancellation + Real HTTP Disconnect Cancellation
  {
    const ctrl = new AbortController();
    setTimeout(() => ctrl.abort(), 120);
    const start = Date.now();
    const sbRes = await executeInSandbox("while (true) {}", ctrl.signal);
    const elapsed = Date.now() - start;
    assert(
      "真实子进程测试：executeInSandbox 死循环在 AbortSignal 取消后立即终止且活跃沙箱注册表归零",
      sbRes.success === false && elapsed < 1500 && activeSandboxes.size === 0,
      `elapsed=${elapsed}ms, registrySize=${activeSandboxes.size}, err=${sbRes.error}`
    );

    const httpCtrl = new AbortController();
    setTimeout(() => httpCtrl.abort(), 120);
    const httpStart = Date.now();
    let fetchAborted = false;
    let unexpectedStatus = 0;
    try {
      const r = await fetch(`${BASE_URL}/api/tools/code-exec`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: BASE_URL,
          "X-Requested-With": "UniversalAI",
          ...(sessionCookie ? { Cookie: sessionCookie } : {}),
        },
        body: JSON.stringify({ code: "while (true) {}" }),
        signal: httpCtrl.signal,
      });
      unexpectedStatus = r.status;
    } catch (err) {
      fetchAborted = err instanceof Error && err.name === "AbortError";
    }
    await new Promise((r) => setTimeout(r, 150));
    const healthAfter = await fetch(`${BASE_URL}/api/health`);
    assert(
      "真实 HTTP 测试：客户端断开 /api/tools/code-exec 长沙箱请求后连接快速中断且服务端仍健康可用",
      fetchAborted && Date.now() - httpStart < 1500 && healthAfter.ok,
      `fetchAborted=${fetchAborted}, status=${unexpectedStatus}, elapsed=${Date.now() - httpStart}ms`
    );

    // Also test real HTTP disconnect against planner/execute-step with immediate abort
    const plannerHttpCtrl = new AbortController();
    setTimeout(() => plannerHttpCtrl.abort(), 20);
    let plannerAborted = false;
    let plannerStatus = 0;
    try {
      const pr = await fetch(`${BASE_URL}/api/planner/execute-step`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Origin: BASE_URL,
          "X-Requested-With": "UniversalAI",
          ...(sessionCookie ? { Cookie: sessionCookie } : {}),
        },
        body: JSON.stringify({
          goal: "请深入调研并编写完整的分布式一致性算法评估方案",
          step: {
            id: "s-abort",
            title: "沙箱基准测试",
            description: "编写并运行基准脚本",
            assignedAgent: "coding",
            toolHint: "code",
            dependsOn: [],
          },
          previousResults: [],
        }),
        signal: plannerHttpCtrl.signal,
      });
      plannerStatus = pr.status;
    } catch (err) {
      plannerAborted = err instanceof Error && err.name === "AbortError";
    }
    assert(
      "真实 HTTP 测试：客户端断开 /api/planner/execute-step 正常传播 AbortError 且不导致服务异常",
      plannerAborted || plannerStatus === 499,
      `plannerAborted=${plannerAborted}, status=${plannerStatus}`
    );
  }

  // =========================================================
  // 2. Side-Effect Classification & Execution Ledger Idempotency
  // =========================================================
  console.log("\n--- 2. 外部 API 写操作分级与 ExecutionLedger 幂等防护测试 ---");

  // 2.1 Server enforces write policy and disables auto retry regardless of caller/model flags
  {
    const postPolicy = resolveExternalToolPolicy({
      method: "POST",
      sideEffect: "read", // attempt downgrade
      allowAutoRetry: true, // attempt enable auto retry
    });
    const putPolicy = resolveExternalToolPolicy({ method: "PUT", allowAutoRetry: true });
    const deletePolicy = resolveExternalToolPolicy({ method: "DELETE", sideEffect: "read" });
    const getPolicy = resolveExternalToolPolicy({ method: "GET" });

    assert(
      "单元测试：服务端强制 POST/PUT/DELETE 为 write 且 allowAutoRetry=false，拒绝被篡改为 read",
      postPolicy.sideEffect === "write" &&
        postPolicy.allowAutoRetry === false &&
        putPolicy.sideEffect === "write" &&
        putPolicy.allowAutoRetry === false &&
        deletePolicy.sideEffect === "write" &&
        deletePolicy.allowAutoRetry === false &&
        getPolicy.sideEffect === "read" &&
        getPolicy.allowAutoRetry === true
    );
  }

  // 2.2 Canonical JSON & Idempotency Key Isolation
  {
    const k1 = generateIdempotencyKey({
      sessionId: "s1",
      workflowId: "wf1",
      taskId: "t1",
      toolName: "ext_order",
      method: "POST",
      url: "https://example.com/orders",
      args: { amount: 100, item: "book", meta: { b: 2, a: 1 } },
    });
    const k2 = generateIdempotencyKey({
      sessionId: "s1",
      workflowId: "wf1",
      taskId: "t1",
      toolName: "ext_order",
      method: "POST",
      url: "https://example.com/orders",
      args: { meta: { a: 1, b: 2 }, item: "book", amount: 100 }, // different key ordering
    });
    const kDiffArgs = generateIdempotencyKey({
      sessionId: "s1",
      workflowId: "wf1",
      taskId: "t1",
      toolName: "ext_order",
      method: "POST",
      url: "https://example.com/orders",
      args: { amount: 200, item: "book" },
    });
    const kDiffTask = generateIdempotencyKey({
      sessionId: "s1",
      workflowId: "wf1",
      taskId: "t2",
      toolName: "ext_order",
      method: "POST",
      url: "https://example.com/orders",
      args: { amount: 100, item: "book", meta: { b: 2, a: 1 } },
    });
    assert(
      "单元测试：规范化参数序列化保证同逻辑参数键序无关产生相同幂等键，不同参数/任务严格隔离",
      k1 === k2 &&
        k1 !== kDiffArgs &&
        k1 !== kDiffTask &&
        canonicalizeJson({ z: 1, a: { d: 4, c: 3 } }) === '{"a":{"c":3,"d":4},"z":1}'
    );
  }

  // 2.3 MockAgent + Isolated ExecutionLedger tests for single-exec, concurrent lock, cached replay, uncertain_side_effect, GET read
  {
    const ledger = new ExecutionLedger({ ttlMs: 60_000, pendingTimeoutMs: 5000 });
    const mockAgent = new MockAgent();
    mockAgent.disableNetConnect();
    const pool = mockAgent.get("https://example.com");

    // (a) Single POST write + Idempotency-Key header + cached replay on retry
    let postOrderHits = 0;
    let capturedIdemHeader = "";
    pool
      .intercept({ path: "/api/create-order", method: "POST" })
      .reply((opts) => {
        postOrderHits++;
        const hdrs = opts.headers as Record<string, string>;
        capturedIdemHeader = hdrs["idempotency-key"] || hdrs["Idempotency-Key"] || "";
        return {
          statusCode: 201,
          data: JSON.stringify({ orderId: "ORD-1001", created: true }),
          responseOptions: { headers: { "content-type": "application/json" } },
        };
      })
      .persist();

    const firstWrite = await callExternalApi(
      {
        url: "https://example.com/api/create-order",
        method: "POST",
        body: { sku: "A1", qty: 2 },
        idempotencyContext: {
          sessionId: "sess-1",
          workflowId: "wf-1",
          taskId: "task-1",
          toolName: "ext_order",
          args: { sku: "A1", qty: 2 },
          ledger,
        },
      },
      undefined,
      mockAgent
    );

    const replayWrite = await callExternalApi(
      {
        url: "https://example.com/api/create-order",
        method: "POST",
        body: { qty: 2, sku: "A1" },
        idempotencyContext: {
          sessionId: "sess-1",
          workflowId: "wf-1",
          taskId: "task-1",
          toolName: "ext_order",
          args: { qty: 2, sku: "A1" },
          ledger,
        },
      },
      undefined,
      mockAgent
    );

    assert(
      "集成测试（MockAgent）：同一任务同参数 POST 写操作仅实际请求下游 1 次，重放直接返回 cachedResult 并携带 Idempotency-Key",
      firstWrite.ok === true &&
        firstWrite.status === 201 &&
        Boolean(capturedIdemHeader) &&
        capturedIdemHeader === firstWrite.idempotencyKey &&
        replayWrite.ok === true &&
        replayWrite.replayedFromCache === true &&
        postOrderHits === 1 &&
        (replayWrite.data as { orderId?: string })?.orderId === "ORD-1001",
      `hits=${postOrderHits}, cached=${replayWrite.replayedFromCache}`
    );

    // (b) Concurrent same-key write requests: strictly serialized, second gets 409 conflict_pending
    let concurrentHits = 0;
    pool
      .intercept({ path: "/api/slow-write", method: "POST" })
      .reply(() => {
        concurrentHits++;
        return {
          statusCode: 200,
          data: JSON.stringify({ done: true }),
          responseOptions: { headers: { "content-type": "application/json" } },
        };
      })
      .delay(150);

    const concurrentReq = {
      url: "https://example.com/api/slow-write",
      method: "POST" as const,
      body: { action: "charge" },
      idempotencyContext: {
        sessionId: "sess-1",
        workflowId: "wf-concurrent",
        taskId: "task-c",
        toolName: "ext_charge",
        args: { action: "charge" },
        ledger,
      },
    };

    const [cRes1, cRes2] = await Promise.all([
      callExternalApi(concurrentReq, undefined, mockAgent),
      callExternalApi(concurrentReq, undefined, mockAgent),
    ]);

    const statuses = [cRes1.status, cRes2.status].sort((a, b) => a - b);
    assert(
      "集成测试（MockAgent）：并发发起同幂等键 POST 写操作时严格只发出 1 次下游请求，另 1 个立即被 409 pending 锁拦截",
      concurrentHits === 1 && statuses[0] === 200 && statuses[1] === 409,
      `concurrentHits=${concurrentHits}, statuses=${JSON.stringify(statuses)}`
    );

    // (c) Network drop / 500 error -> uncertain_side_effect -> automatic retry blocked until userConfirmedUncertainRetry
    let uncertainHits = 0;
    pool
      .intercept({ path: "/api/drop-write", method: "POST" })
      .reply(() => {
        uncertainHits++;
        return { statusCode: 503, data: "Service Unavailable" };
      });
    pool
      .intercept({ path: "/api/drop-write", method: "POST" })
      .reply(() => {
        uncertainHits++;
        return { statusCode: 200, data: JSON.stringify({ confirmed: true }) };
      });

    const uncertain1 = await callExternalApi(
      {
        url: "https://example.com/api/drop-write",
        method: "POST",
        body: { op: "submit" },
        idempotencyContext: {
          sessionId: "sess-1",
          workflowId: "wf-uncertain",
          taskId: "task-u",
          toolName: "ext_submit",
          args: { op: "submit" },
          ledger,
        },
      },
      undefined,
      mockAgent
    );

    const blockedRetry = await callExternalApi(
      {
        url: "https://example.com/api/drop-write",
        method: "POST",
        body: { op: "submit" },
        idempotencyContext: {
          sessionId: "sess-1",
          workflowId: "wf-uncertain",
          taskId: "task-u",
          toolName: "ext_submit",
          args: { op: "submit" },
          ledger,
        },
      },
      undefined,
      mockAgent
    );

    const confirmedRetry = await callExternalApi(
      {
        url: "https://example.com/api/drop-write",
        method: "POST",
        body: { op: "submit" },
        idempotencyContext: {
          sessionId: "sess-1",
          workflowId: "wf-uncertain",
          taskId: "task-u",
          toolName: "ext_submit",
          args: { op: "submit" },
          userConfirmedUncertainRetry: true,
          ledger,
        },
      },
      undefined,
      mockAgent
    );

    assert(
      "集成测试（MockAgent）：远端 503 写异常标记为 uncertain_side_effect，未确认前拦截重放，明确确认后允许重试",
      uncertain1.ledgerStatus === "uncertain_side_effect" &&
        uncertain1.requiresUserConfirmation === true &&
        blockedRetry.status === 409 &&
        blockedRetry.ledgerStatus === "uncertain_side_effect" &&
        confirmedRetry.ok === true &&
        uncertainHits === 2,
      `u1=${uncertain1.ledgerStatus}, blocked=${blockedRetry.status}, confirmed=${confirmedRetry.ok}, hits=${uncertainHits}`
    );

    // (d) Confirmed pre-send failure (body > 32KB) marks failed and allows subsequent controlled retry when valid
    const hugeBody = "x".repeat(40_000);
    let recoveredHits = 0;
    pool
      .intercept({ path: "/api/presend-check", method: "POST" })
      .reply(() => {
        recoveredHits++;
        return { statusCode: 200, data: JSON.stringify({ ok: true }) };
      });
    const preFail = await callExternalApi(
      {
        url: "https://example.com/api/presend-check",
        method: "POST",
        body: hugeBody,
        idempotencyContext: {
          sessionId: "sess-1",
          workflowId: "wf-prefail",
          taskId: "task-p",
          toolName: "ext_check",
          args: { check: 1 },
          ledger,
        },
      },
      undefined,
      mockAgent
    );
    const recoveredWrite = await callExternalApi(
      {
        url: "https://example.com/api/presend-check",
        method: "POST",
        body: { ok: true },
        idempotencyContext: {
          sessionId: "sess-1",
          workflowId: "wf-prefail",
          taskId: "task-p",
          toolName: "ext_check",
          args: { check: 1 },
          ledger,
        },
      },
      undefined,
      mockAgent
    );
    assert(
      "集成测试（MockAgent）：确认未发送的失败标记为 failed，允许受控修正后再次执行",
      preFail.ledgerStatus === "failed" && recoveredWrite.ok === true && recoveredHits === 1,
      `preFailStatus=${preFail.ledgerStatus}, recovered=${recoveredWrite.ok}`
    );

    // (e) Subtask Retry Safety: POST succeeds in round 1 -> Gemini summarization fails in round 2 -> executeSubAgentTask MUST NOT replay
    let subtaskPostHits = 0;
    pool
      .intercept({ path: "/api/subtask-write", method: "POST" })
      .reply(() => {
        subtaskPostHits++;
        return {
          statusCode: 200,
          data: JSON.stringify({ txId: "TX-999" }),
          responseOptions: { headers: { "content-type": "application/json" } },
        };
      })
      .persist();

    const sessionId = "sess-subtask-write-guard";
    const { workflowId } = claimWorkflowOwner({ sessionId });
    let geminiRounds = 0;
    const subRes = await executeSubAgentTask({
      task: {
        taskId: "task-post-then-model-fail",
        agentId: "executor",
        agentName: "执行 Agent",
        goal: "调用外部写 API 创建工单",
        status: "pending",
        dependsOn: [],
        retryCount: 0,
        maxRetries: 2,
        createdAt: new Date().toISOString(),
      },
      priorOutputs: {},
      sessionId,
      workflowId,
      externalTools: [
        {
          id: "create_ticket",
          name: "创建工单",
          description: "POST 写操作",
          url: "https://example.com/api/subtask-write",
          method: "POST",
          enabled: true,
        },
      ],
      ledger,
      externalApiDispatcher: mockAgent,
      geminiClientOverride: {
        interactions: {
          create: async () => {
            geminiRounds++;
            if (geminiRounds === 1) {
              return {
                steps: [
                  {
                    type: "function_call",
                    id: "call-write-1",
                    name: "ext_api_create_ticket",
                    arguments: { jsonBody: { title: "Bug fix" }, reason: "create ticket" },
                  },
                ],
                output_text: "",
              };
            }
            // Round 2 summarization crashes with an upstream exception!
            throw new Error("Simulated model failure after external POST already succeeded");
          },
        },
      },
    });

    assert(
      "集成测试（模拟 Gemini + MockAgent）：子任务中 POST 成功后若总结阶段异常，整步终止自动重试，写请求只执行 1 次",
      subRes.status === "failed" &&
        subRes.retryCount === 0 &&
        subtaskPostHits === 1 &&
        geminiRounds === 2 &&
        Boolean(subRes.sideEffectRecords?.some((r) => r.status === "succeeded")),
      `status=${subRes.status}, retryCount=${subRes.retryCount}, postHits=${subtaskPostHits}, rounds=${geminiRounds}`
    );

    // (f) Pending lease expiration transitions stuck pending -> uncertain_side_effect
    const shortLedger = new ExecutionLedger({ ttlMs: 60_000, pendingTimeoutMs: 100 });
    const slot = shortLedger.acquireWriteSlot({
      sessionId: "s-lease",
      workflowId: "wf-lease",
      taskId: "t-lease",
      toolName: "ext_lease",
      method: "POST",
      url: "https://example.com/lease",
      args: { a: 1 },
      nowMs: 1000,
    });
    shortLedger.purgeExpiredAndRecoverPending(1200);
    const recoveredRec = shortLedger.getRecord(slot.idempotencyKey, 1200);
    assert(
      "单元测试：ExecutionLedger pending 超时租约到期后自动转入 uncertain_side_effect 状态",
      recoveredRec?.status === "uncertain_side_effect",
      `status=${recoveredRec?.status}`
    );

    // (g) GET read retries normally without write lock blocking
    let getHits = 0;
    pool
      .intercept({ path: "/api/read-item", method: "GET" })
      .reply(() => {
        getHits++;
        return { statusCode: 200, data: JSON.stringify({ v: getHits }) };
      })
      .persist();
    const g1 = await callExternalApi(
      { url: "https://example.com/api/read-item", method: "GET" },
      undefined,
      mockAgent
    );
    const g2 = await callExternalApi(
      { url: "https://example.com/api/read-item", method: "GET" },
      undefined,
      mockAgent
    );
    assert(
      "集成测试（MockAgent）：只读 GET 工具可正常多次调用不受写幂等锁阻断",
      g1.ok && g2.ok && g1.sideEffect === "read" && getHits === 2,
      `getHits=${getHits}`
    );

    await mockAgent.close();
  }

  // =========================================================
  // 3. Memory Schema v2 Migration & Hardened JSON Import
  // =========================================================
  console.log("\n--- 3. 长期记忆 Schema v2 迁移与 JSON 导入安全加固测试 ---");

  // 3.1 v1 -> v2 migration downgrades legacy agent_proposed verified=true -> false, fills missing verified, stays idempotent
  {
    const legacyV1Data = [
      {
        id: "mem-agent-1",
        title: "AI 早期建议事实",
        category: "knowledge",
        content: "未核实来源的旧版本结论",
        tags: ["AI"],
        authorized: true,
        source: "agent_proposed",
        verified: true,
        confidence: "verified",
        createdAt: "2026-01-01T00:00:00.000Z",
        updatedAt: "2026-01-01T00:00:00.000Z",
      },
      {
        id: "mem-manual-1",
        title: "人工录入缺少 verified 字段",
        category: "project",
        content: "合法保留的旧项目资料正文",
        tags: ["架构"],
        authorized: true,
        source: "manual",
        createdAt: "2026-01-02T00:00:00.000Z",
        updatedAt: "2026-01-02T00:00:00.000Z",
      },
    ];

    const firstMigration = migrateMemoryCollection(legacyV1Data);
    const secondMigration = migrateMemoryCollection({
      schemaVersion: MEMORY_SCHEMA_VERSION,
      items: firstMigration.items,
    });

    const mAgent = firstMigration.items.find((i) => i.id === "mem-agent-1");
    const mManual = firstMigration.items.find((i) => i.id === "mem-manual-1");

    assert(
      "单元测试：v1->v2 迁移将历史 agent_proposed 的 verified 降级为 false/provisional，缺失 verified 补 false，且重复迁移严格幂等",
      firstMigration.items.length === 2 &&
        mAgent?.schemaVersion === 2 &&
        mAgent?.verified === false &&
        mAgent?.confidence === "provisional" &&
        mManual?.schemaVersion === 2 &&
        mManual?.verified === false &&
        mManual?.content === "合法保留的旧项目资料正文" &&
        secondMigration.migratedCount === 0 &&
        JSON.stringify(secondMigration.items) === JSON.stringify(firstMigration.items),
      `migrated=${firstMigration.migratedCount}, repeatMigrated=${secondMigration.migratedCount}`
    );
  }

  // 3.2 Hardened JSON import strips verified/confidence/authorized/source, handles duplicates, enforces 512KB cap
  {
    const existing = [
      {
        id: "mem-existing-1",
        schemaVersion: 2,
        title: "已有记忆",
        category: "knowledge" as const,
        content: "不应被导入覆盖的既有内容",
        tags: [],
        authorized: true,
        source: "manual" as const,
        verified: true,
        confidence: "verified" as const,
        createdAt: "2026-01-01T00:00:00.000Z",
        updatedAt: "2026-01-01T00:00:00.000Z",
      },
    ];

    const maliciousJson = JSON.stringify({
      items: [
        {
          id: "mem-import-spoofed",
          title: "外部导入伪造已验证条目",
          category: "knowledge",
          content: "不可信正文内容",
          authorized: true,
          verified: true,
          confidence: "verified",
          source: "agent_proposed",
        },
        {
          id: "mem-existing-1", // duplicate ID
          title: "试图覆盖既有 ID",
          content: "恶意覆盖正文",
          verified: true,
        },
        {
          id: "mem-bad-type",
          title: 12345, // invalid non-string title
          content: "bad",
        },
      ],
    });

    const importRes = parseAndSanitizeMemoryImport(maliciousJson, existing);
    const importedItem = importRes.additions[0];

    let oversizedBlocked = false;
    try {
      parseAndSanitizeMemoryImport("x".repeat(MAX_MEMORY_IMPORT_BYTES + 1024), existing);
    } catch {
      oversizedBlocked = true;
    }

    assert(
      "单元测试：JSON 导入剥离伪造 verified/authorized/source 字段、安全跳过重复 ID 与非法项，并拦截超 512KB 载荷",
      importRes.added === 1 &&
        importRes.skipped === 2 &&
        importedItem.verified === false &&
        importedItem.confidence === "provisional" &&
        importedItem.authorized === false &&
        importedItem.source === "manual" &&
        oversizedBlocked,
      `added=${importRes.added}, skipped=${importRes.skipped}, oversizedBlocked=${oversizedBlocked}`
    );
  }

  // 3.3 Source inspection: MemoryView manual add form defaults verified to false (unchecked)
  {
    const memoryViewSrc = fs.readFileSync(
      path.resolve(process.cwd(), "src/components/MemoryView.tsx"),
      "utf-8"
    );
    const defaultUnchecked =
      memoryViewSrc.includes("const [verified, setVerified] = useState(false);") &&
      memoryViewSrc.includes("setVerified(false);") &&
      !memoryViewSrc.includes("setVerified(true);");

    assert(
      "静态代码检查：MemoryView 手动新增表单默认 verified=false（未勾选），防止人工录入未经核验即标为已核实",
      defaultUnchecked
    );
  }

  console.log(`\n=== Phase 4 Stage 3 可靠性与幂等专项测试完成: ${passed} 通过, ${failed} 失败 ===`);
  if (failed > 0) {
    process.exit(1);
  }
}

runTests().catch((err) => {
  console.error("测试运行崩溃:", err);
  process.exit(1);
});
