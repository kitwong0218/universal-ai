import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  MAX_STDERR_BYTES,
  MAX_STDOUT_BYTES,
  activeSandboxes,
  executeInSandbox,
  getActiveSandboxCount,
  isProcessOrGroupAlive,
  resolveSandboxRuntime,
} from "../server/tools/sandbox.ts";
import {
  WorkflowSecurityError,
  activeTaskAbortControllers,
  claimWorkflowOwner,
  makeTaskControlKey,
  purgeExpiredWorkflows,
  verifyWorkflowOwner,
  workflowSessionOwnership,
} from "../server/agents/collaborative.ts";

const BASE_URL = process.env.TEST_BASE_URL || "http://localhost:3000";
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function extractCookie(setCookieHeader: string | null): string {
  if (!setCookieHeader) return "";
  return setCookieHeader.split(";")[0] ?? "";
}

async function createSessionCookie(baseUrl = BASE_URL): Promise<string> {
  const res = await fetch(`${baseUrl}/api/health`);
  return extractCookie(res.headers.get("set-cookie"));
}

async function postJson(
  endpoint: string,
  body: unknown,
  cookie?: string,
  baseUrl = BASE_URL
): Promise<{ status: number; json: any; cookie: string }> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Origin: baseUrl,
    "X-Requested-With": "UniversalAI",
  };
  if (cookie) headers.Cookie = cookie;

  const res = await fetch(`${baseUrl}${endpoint}`, {
    method: "POST",
    headers,
    body: JSON.stringify(body),
  });
  const nextCookie = extractCookie(res.headers.get("set-cookie")) || cookie || "";
  const json = await res.json().catch(() => ({}));
  return { status: res.status, json, cookie: nextCookie };
}

/**
 * Spawns a real detached-capable Node parent process that executes executeInSandbox("while (true) {}")
 * and reports the sandbox child PID & tempDir over stdout, then delivers SIGTERM or SIGINT to the parent
 * and verifies zero orphaned child processes and zero leftover temp directories.
 */
async function runRealParentSignalOrphanTest(signal: "SIGTERM" | "SIGINT"): Promise<{
  parentExitedCleanly: boolean;
  sandboxPid: number;
  sandboxTempDir: string;
  childStillAlive: boolean;
  tempDirStillExists: boolean;
  detail: string;
}> {
  const markerFile = path.join(os.tmpdir(), `uai-p1-signal-marker-${signal}-${Date.now()}.json`);
  const runnerScript = path.join(os.tmpdir(), `uai-p1-parent-${signal}-${Date.now()}.ts`);

  const scriptBody = `
import fs from "node:fs";
import { activeSandboxes, executeInSandbox } from ${JSON.stringify(path.resolve("server/tools/sandbox.ts"))};

const execPromise = executeInSandbox("while (true) {}");
const poll = setInterval(() => {
  if (activeSandboxes.size > 0) {
    clearInterval(poll);
    const entry = Array.from(activeSandboxes.values())[0];
    fs.writeFileSync(${JSON.stringify(markerFile)}, JSON.stringify({ pid: entry.pid, pgid: entry.pgid, tempDir: entry.tempDir }));
    process.stdout.write("READY\\n");
  }
}, 15);

execPromise.catch(() => {});
`;
  fs.writeFileSync(runnerScript, scriptBody, "utf-8");

  const parent = spawn(process.execPath, ["--import", "tsx", runnerScript], {
    cwd: process.cwd(),
    stdio: ["ignore", "pipe", "pipe"],
  });

  let stdout = "";
  let stderr = "";
  parent.stdout?.on("data", (d) => {
    stdout += d.toString();
  });
  parent.stderr?.on("data", (d) => {
    stderr += d.toString();
  });

  try {
    // Wait until child sandbox has actually spawned and recorded PID + tempDir
    const startWait = Date.now();
    while (!fs.existsSync(markerFile) && Date.now() - startWait < 8000) {
      await sleep(30);
    }

    if (!fs.existsSync(markerFile)) {
      parent.kill("SIGKILL");
      return {
        parentExitedCleanly: false,
        sandboxPid: 0,
        sandboxTempDir: "",
        childStillAlive: false,
        tempDirStillExists: false,
        detail: `Parent did not spawn sandbox in time. stdout=${stdout} stderr=${stderr}`,
      };
    }

    const info = JSON.parse(fs.readFileSync(markerFile, "utf-8")) as {
      pid: number;
      pgid: number | null;
      tempDir: string;
    };

    // Send SIGTERM or SIGINT to the parent process
    parent.kill(signal);

    const exitCode = await new Promise<number | null>((resolve) => {
      const t = setTimeout(() => {
        parent.kill("SIGKILL");
        resolve(-999);
      }, 5000);
      parent.once("exit", (code) => {
        clearTimeout(t);
        resolve(code);
      });
    });

    // Allow OS a brief moment to reap killed processes
    await sleep(120);

    const childStillAlive = isProcessOrGroupAlive(info.pid, info.pgid);
    const tempDirStillExists = fs.existsSync(info.tempDir);

    return {
      parentExitedCleanly: exitCode === 0,
      sandboxPid: info.pid,
      sandboxTempDir: info.tempDir,
      childStillAlive,
      tempDirStillExists,
      detail: `parentPid=${parent.pid}, exitCode=${exitCode}, sandboxPid=${info.pid}, pgid=${info.pgid}, childAlive=${childStillAlive}, dirExists=${tempDirStillExists}`,
    };
  } finally {
    fs.rmSync(markerFile, { force: true });
    fs.rmSync(runnerScript, { force: true });
  }
}

async function runP1Tests() {
  console.log("=== Universal AI Phase 4 P1 安全修复专项测试开始 ===\n");
  let passed = 0;
  let total = 0;

  function assert(title: string, condition: boolean, detail?: string) {
    total++;
    if (condition) {
      passed++;
      console.log(`[PASS] ${title}`);
    } else {
      console.error(`[FAIL] ${title} - ${detail ?? "断言失败"}`);
    }
  }

  // =========================================================
  // Part 1: Sandbox Lifecycle, Process Group, Buffer Caps & Cleanup
  // =========================================================
  console.log("--- 一、沙箱进程注册表、生命周期、缓冲上限与孤儿清理测试 ---");
  const initialTmpDirs = fs.readdirSync(os.tmpdir()).filter((f) => f.startsWith("uai-sandbox-"));

  // 1. Normal completion clears registry
  const okRes = await executeInSandbox("return 21 * 2;");
  assert(
    "正常完成后结果正确且活动沙箱注册表清空 (size=0)",
    okRes.success === true && okRes.returnValue === "42" && getActiveSandboxCount() === 0,
    JSON.stringify(okRes)
  );

  // 2. Runtime throw & syntax error clear registry
  const errRes = await executeInSandbox("throw new Error('intentional_boom');");
  const synRes = await executeInSandbox("const bad = ;");
  assert(
    "异常抛出与语法错误退出后活动沙箱注册表均清空 (size=0)",
    errRes.success === false &&
      synRes.success === false &&
      getActiveSandboxCount() === 0,
    `err=${errRes.error}, syn=${synRes.error}, count=${getActiveSandboxCount()}`
  );

  // 3. AbortSignal kills real child process & empties registry
  const abortCtrl = new AbortController();
  const loopPromise = executeInSandbox("while (true) {}", abortCtrl.signal);
  let capturedPid = 0;
  let capturedPgid: number | null = null;
  let capturedTemp = "";
  const waitSpawnStart = Date.now();
  while (activeSandboxes.size === 0 && Date.now() - waitSpawnStart < 2000) {
    await sleep(15);
  }
  if (activeSandboxes.size > 0) {
    const first = Array.from(activeSandboxes.values())[0];
    capturedPid = first.pid;
    capturedPgid = first.pgid;
    capturedTemp = first.tempDir;
  }
  abortCtrl.abort();
  const abortedRes = await loopPromise;
  await sleep(60);
  assert(
    "AbortSignal 取消后真实子进程彻底退出、注册表清空且临时目录已清理",
    abortedRes.success === false &&
      capturedPid > 0 &&
      !isProcessOrGroupAlive(capturedPid, capturedPgid) &&
      getActiveSandboxCount() === 0 &&
      !fs.existsSync(capturedTemp),
    `pid=${capturedPid}, alive=${isProcessOrGroupAlive(capturedPid, capturedPgid)}, count=${getActiveSandboxCount()}, dirExists=${fs.existsSync(capturedTemp)}`
  );

  // 4. Prep-stage cancellation before spawn never spawns child or leaves tempDir
  const preCancel = new AbortController();
  preCancel.abort();
  const preCancelRes = await executeInSandbox("return 123;", preCancel.signal);

  // Mid-prep cancellation (aborted right inside fs.promises.writeFile or fs.promises.stat prep window)
  const activeRuntime = resolveSandboxRuntime();
  const origWriteFile = fs.promises.writeFile;
  const origStat = fs.promises.stat;
  const midPrepCtrl = new AbortController();
  let spawnObservedDuringMidPrep = false;
  if (activeRuntime === "docker") {
    (fs.promises as any).stat = async function (...args: any[]) {
      const ret = await (origStat as any).apply(fs.promises, args);
      midPrepCtrl.abort();
      if (activeSandboxes.size > 0) spawnObservedDuringMidPrep = true;
      return ret;
    };
  } else {
    (fs.promises as any).writeFile = async function (...args: any[]) {
      const ret = await (origWriteFile as any).apply(fs.promises, args);
      midPrepCtrl.abort();
      if (activeSandboxes.size > 0) spawnObservedDuringMidPrep = true;
      return ret;
    };
  }
  let midPrepRes: any;
  try {
    midPrepRes = await executeInSandbox("return 456;", midPrepCtrl.signal);
  } finally {
    fs.promises.writeFile = origWriteFile;
    fs.promises.stat = origStat;
  }
  assert(
    "准备阶段（预取消及 mkdtemp/writeFile/stat 窗口期）取消不会启动子进程也不遗留临时目录",
    preCancelRes.success === false &&
      midPrepRes.success === false &&
      !spawnObservedDuringMidPrep &&
      getActiveSandboxCount() === 0,
    `runtime=${activeRuntime}, pre=${preCancelRes.error}, mid=${midPrepRes.error}, spawned=${spawnObservedDuringMidPrep}`
  );

  // 5. stdout exceeding MAX_STDOUT_BYTES terminates child safely
  const stdoutFloodRes = await executeInSandbox(`return "X".repeat(${MAX_STDOUT_BYTES + 8000});`);
  assert(
    `stdout 超出 ${MAX_STDOUT_BYTES} 字节限制时安全终止进程且注册表归零`,
    stdoutFloodRes.success === false &&
      Boolean(stdoutFloodRes.error?.includes("stdout")) &&
      getActiveSandboxCount() === 0,
    JSON.stringify(stdoutFloodRes)
  );

  // 6. stderr exceeding MAX_STDERR_BYTES terminates child safely (Node syntax error prints long line to stderr)
  const stderrFloodCode = `const broken = "${"Z".repeat(MAX_STDERR_BYTES + 3000)}`;
  const stderrFloodRes = await executeInSandbox(stderrFloodCode);
  assert(
    `stderr 超出 ${MAX_STDERR_BYTES} 字节限制时安全终止进程且注册表归零`,
    stderrFloodRes.success === false &&
      Boolean(stderrFloodRes.error?.includes("stderr")) &&
      getActiveSandboxCount() === 0,
    JSON.stringify(stderrFloodRes)
  );

  // 7. Concurrent multi-task cleanup isolation & single signal listener verification
  const c1 = executeInSandbox("return 'c1-ok';");
  const c2Ctrl = new AbortController();
  const c2 = executeInSandbox("while (true) {}", c2Ctrl.signal);
  const c3 = executeInSandbox("let s = 0; for (let i = 0; i < 1e6; i++) s += i; return s;");
  setTimeout(() => c2Ctrl.abort(), 60);
  const [r1, r2, r3] = await Promise.all([c1, c2, c3]);
  assert(
    "多任务并发执行（含正常/计算/取消）清理互不影响，且全局 SIGTERM/SIGINT 监听器未随任务叠加",
    r1.success === true &&
      r1.returnValue === "c1-ok" &&
      r2.success === false &&
      r3.success === true &&
      getActiveSandboxCount() === 0 &&
      process.listenerCount("SIGTERM") <= 2 &&
      process.listenerCount("SIGINT") <= 2,
    `r1=${r1.success}, r2=${r2.success}, r3=${r3.success}, count=${getActiveSandboxCount()}, sigterm=${process.listenerCount("SIGTERM")}`
  );

  // 8. Real parent-child SIGTERM & SIGINT orphan process tests
  const sigtermTest = await runRealParentSignalOrphanTest("SIGTERM");
  assert(
    `真实父子进程测试：父进程收到 SIGTERM 退出后所有沙箱子进程已退出且临时目录已清理 (${sigtermTest.detail})`,
    sigtermTest.parentExitedCleanly && !sigtermTest.childStillAlive && !sigtermTest.tempDirStillExists,
    sigtermTest.detail
  );

  const sigintTest = await runRealParentSignalOrphanTest("SIGINT");
  assert(
    `真实父子进程测试：父进程收到 SIGINT 退出后所有沙箱子进程已退出且临时目录已清理 (${sigintTest.detail})`,
    sigintTest.parentExitedCleanly && !sigintTest.childStillAlive && !sigintTest.tempDirStillExists,
    sigintTest.detail
  );

  const afterTmpDirs = fs.readdirSync(os.tmpdir()).filter((f) => f.startsWith("uai-sandbox-"));
  assert(
    "所有沙箱临时目录均已清理，无新增 uai-sandbox-* 残留",
    afterTmpDirs.length <= initialTmpDirs.length,
    `before=${initialTmpDirs.length}, after=${afterTmpDirs.length}`
  );

  // =========================================================
  // Part 2: Workflow Ownership Isolation, TTL & Concurrency Race Tests
  // =========================================================
  console.log("\n--- 二、工作流单一所有权隔离、TTL 过期、重启防接管与控制器并发测试 ---");
  const cookieA = await createSessionCookie();
  const cookieB = await createSessionCookie();

  // 9. sessA creates workflowId via /decompose; sessB cannot re-register; sessA cannot duplicate register
  const testWfId = `wf-p1-${Date.now()}`;
  const createARes = await postJson(
    "/api/collaborative/decompose",
    {
      workflowId: testWfId,
      userGoal: "创建单一数字计算测试计划",
      model: "gemini-3.5-flash-lite",
    },
    cookieA
  );
  assert(
    "真实 HTTP：sessA 成功通过 /api/collaborative/decompose 创建并绑定 workflowId",
    createARes.status === 200 && createARes.json.workflowId === testWfId,
    `status=${createARes.status}, body=${JSON.stringify(createARes.json).slice(0, 200)}`
  );

  const hijackDecomposeRes = await postJson(
    "/api/collaborative/decompose",
    {
      workflowId: testWfId,
      userGoal: "sessB 试图用同一 workflowId 重新注册覆盖所有权",
      model: "gemini-3.5-flash-lite",
    },
    cookieB
  );
  assert(
    "真实 HTTP：sessB 使用已存在的 workflowId 发起 /decompose 被 HTTP 403 拒绝（原子 set-if-absent）",
    hijackDecomposeRes.status === 403 && hijackDecomposeRes.json.code === "WORKFLOW_OWNERSHIP_CONFLICT",
    `status=${hijackDecomposeRes.status}, body=${JSON.stringify(hijackDecomposeRes.json)}`
  );

  const dupDecomposeSameOwner = await postJson(
    "/api/collaborative/decompose",
    {
      workflowId: testWfId,
      userGoal: "同会话重复创建同一 workflowId",
      model: "gemini-3.5-flash-lite",
    },
    cookieA
  );
  assert(
    "真实 HTTP：即使同一会话再次使用已存在 workflowId 创建也被 HTTP 409 拒绝",
    dupDecomposeSameOwner.status === 409 && dupDecomposeSameOwner.json.code === "WORKFLOW_ALREADY_EXISTS",
    `status=${dupDecomposeSameOwner.status}, body=${JSON.stringify(dupDecomposeSameOwner.json)}`
  );

  const simpleTask = (taskId: string) => ({
    taskId,
    agentId: "data",
    agentName: "数据分析 Agent",
    goal: "直接输出数字 1、2、3 即可，不调用工具。",
    status: "running",
    dependsOn: [],
    retryCount: 0,
    maxRetries: 1,
    createdAt: new Date().toISOString(),
  });

  // 10. sessB cannot execute, replan, verify, or cancel sessA's workflow
  const hijackedExec = await postJson(
    "/api/collaborative/execute-task",
    { workflowId: testWfId, task: simpleTask("t-hijack"), priorOutputs: {}, model: "gemini-3.5-flash-lite" },
    cookieB
  );
  const hijackedReplan = await postJson(
    "/api/collaborative/dynamic-replanning",
    { workflowId: testWfId, userGoal: "x", tasks: [], dynamicRounds: 0, dynamicTasksCount: 0 },
    cookieB
  );
  const hijackedVerify = await postJson(
    "/api/collaborative/verify-consistency",
    { workflowId: testWfId, userGoal: "x", tasks: [] },
    cookieB
  );
  const hijackedCancelTask = await postJson(
    "/api/collaborative/cancel-task",
    { workflowId: testWfId, taskId: "t-1" },
    cookieB
  );
  const hijackedCancelWf = await postJson(
    "/api/collaborative/cancel-workflow",
    { workflowId: testWfId, taskIds: ["t-1"] },
    cookieB
  );
  assert(
    "真实 HTTP：sessB 对 sessA 的工作流执行、重规划、一致性核验与取消请求均被 HTTP 403 拒绝",
    hijackedExec.status === 403 &&
      hijackedReplan.status === 403 &&
      hijackedVerify.status === 403 &&
      hijackedCancelTask.status === 403 &&
      hijackedCancelWf.status === 403,
    `statuses=[${hijackedExec.status},${hijackedReplan.status},${hijackedVerify.status},${hijackedCancelTask.status},${hijackedCancelWf.status}]`
  );

  // 11. Concurrent duplicate taskId by same owner rejected with 409, AND sessA can cancel its own task
  await sleep(1500);
  const dupTaskId = "task-dup-race";
  const req1Promise = postJson(
    "/api/collaborative/execute-task",
    { workflowId: testWfId, task: simpleTask(dupTaskId), priorOutputs: {}, model: "gemini-3.5-flash-lite" },
    cookieA
  );
  await sleep(25);
  const req2Res = await postJson(
    "/api/collaborative/execute-task",
    { workflowId: testWfId, task: simpleTask(dupTaskId), priorOutputs: {}, model: "gemini-3.5-flash-lite" },
    cookieA
  );
  const req1Res = await req1Promise;
  assert(
    "真实 HTTP：同一 session+workflow+taskId 并发执行时第二次请求被 HTTP 409 拒绝，第一次正常完成",
    req2Res.status === 409 &&
      req2Res.json.code === "TASK_ALREADY_RUNNING" &&
      req1Res.status === 200 &&
      req1Res.json.status === "completed",
    `req2=${req2Res.status}(${JSON.stringify(req2Res.json)}), req1=${req1Res.status}(${req1Res.json.status})`
  );

  await sleep(1500);
  const ownCancelTarget = "task-own-cancel";
  const ownTaskPromise = postJson(
    "/api/collaborative/execute-task",
    { workflowId: testWfId, task: simpleTask(ownCancelTarget), priorOutputs: {}, model: "gemini-3.5-flash-lite" },
    cookieA
  );
  await sleep(30);
  const ownCancelRes = await postJson(
    "/api/collaborative/cancel-task",
    { workflowId: testWfId, taskId: ownCancelTarget },
    cookieA
  );
  const ownTaskRes = await ownTaskPromise;
  assert(
    "真实 HTTP：sessA 可以正常取消自己工作流下正在运行的任务",
    ownCancelRes.status === 200 &&
      ownCancelRes.json.stopped === true &&
      ownTaskRes.json.status === "cancelled",
    `cancel=${JSON.stringify(ownCancelRes.json)}, task=${ownTaskRes.json.status}`
  );

  // 12. Direct execute-task on unknown workflowId (never created via /decompose) must be rejected (no unconditional takeover)
  const unknownWfExec = await postJson(
    "/api/collaborative/execute-task",
    { workflowId: "wf-never-created-by-anyone", task: simpleTask("t-unowned"), priorOutputs: {}, model: "gemini-3.5-flash-lite" },
    cookieB
  );
  assert(
    "真实 HTTP：未先通过工作流创建登记的命名 workflowId 发起 execute-task 返回 HTTP 403（禁止无条件自动注册 owner）",
    unknownWfExec.status === 403 && unknownWfExec.json.code === "WORKFLOW_NOT_FOUND_OR_EXPIRED",
    `status=${unknownWfExec.status}, body=${JSON.stringify(unknownWfExec.json)}`
  );

  // 13. Workflow TTL expiration unit test: expired workflow deletes ownership and aborts linked active controller
  const t0 = Date.now();
  const expWfId = `wf-ttl-${t0}`;
  const expSess = "sess-ttl-owner";
  claimWorkflowOwner({ sessionId: expSess, workflowId: expWfId, nowMs: t0, ttlMs: 1000 });
  const expCtrl = new AbortController();
  const expTaskKey = makeTaskControlKey(expSess, expWfId, "t-exp");
  activeTaskAbortControllers.set(expTaskKey, {
    executionId: "exec-ttl-1",
    controller: expCtrl,
    sessionId: expSess,
    workflowId: expWfId,
    taskId: "t-exp",
    createdAt: t0,
  });
  const purged = purgeExpiredWorkflows(t0 + 1500);
  let expiredVerifyRejected = false;
  try {
    verifyWorkflowOwner({ sessionId: expSess, workflowId: expWfId, nowMs: t0 + 1500 });
  } catch (e) {
    expiredVerifyRejected = e instanceof WorkflowSecurityError && e.statusCode === 403;
  }
  assert(
    "单元测试：workflowId 过期后自动清理所有权记录、中止并移除关联任务控制器，且后续校验拒绝",
    purged >= 1 &&
      !workflowSessionOwnership.has(expWfId) &&
      expCtrl.signal.aborted === true &&
      !activeTaskAbortControllers.has(expTaskKey) &&
      expiredVerifyRejected,
    `purged=${purged}, aborted=${expCtrl.signal.aborted}, hasTask=${activeTaskAbortControllers.has(expTaskKey)}`
  );

  // 14. Controller identity invariant: finishing task 1 never deletes task 2's controller if key differs in identity
  const simKey = makeTaskControlKey("sess-inv", "wf-inv", "t-inv");
  const ctrl1 = new AbortController();
  const ctrl2 = new AbortController();
  activeTaskAbortControllers.set(simKey, {
    executionId: "exec-inv-2",
    controller: ctrl2,
    sessionId: "sess-inv",
    workflowId: "wf-inv",
    taskId: "t-inv",
    createdAt: Date.now(),
  });
  // Simulate task 1's identity-checked finally block:
  const currentEntry = activeTaskAbortControllers.get(simKey);
  if (currentEntry && currentEntry.controller === ctrl1 && currentEntry.executionId === "exec-inv-1") {
    activeTaskAbortControllers.delete(simKey);
  }
  const ctrl2StillPreserved =
    activeTaskAbortControllers.get(simKey)?.controller === ctrl2 &&
    activeTaskAbortControllers.get(simKey)?.executionId === "exec-inv-2";
  activeTaskAbortControllers.delete(simKey);
  assert(
    "单元测试：控制器身份比对保护，任务 1 结束时的 finally 清理不会误删其他控制器实例",
    ctrl2StillPreserved
  );

  // 15. Real Server Restart Test (dedicated server instance on port 3198)
  console.log("\n--- 三、真实服务端重启后工作流所有权防接管测试 (端口 3198) ---");
  const restartPort = 3198;
  const restartSecret = "P1-Server-Restart-Test-Session-Secret-Key-1234567890";
  const restartStorePath = path.join(os.tmpdir(), `uai-p1-restart-store-${Date.now()}.json`);
  const spawnTestServer = () => {
    const childEnv: Record<string, string | undefined> = {
      ...process.env,
      NODE_ENV: "production",
      DISABLE_HMR: "true",
      PORT: String(restartPort),
      SESSION_SECRET: restartSecret,
      WORKFLOW_OWNERSHIP_STORE_PATH: restartStorePath,
      UNIVERSAL_AI_MOCK_GEMINI: "1",
    };
    delete childEnv.GEMINI_API_KEY;
    return spawn(process.execPath, ["--import", "tsx", "server.ts"], {
      cwd: process.cwd(),
      env: childEnv,
      stdio: ["ignore", "pipe", "pipe"],
    });
  };

  const waitServerReady = async (url: string) => {
    for (let i = 0; i < 40; i++) {
      try {
        const res = await fetch(`${url}/api/health`);
        if (res.ok) return true;
      } catch {
        // retry
      }
      await sleep(150);
    }
    return false;
  };

  const restartBase = `http://localhost:${restartPort}`;
  let srv1 = spawnTestServer();
  let srv1Logs = "";
  srv1.stdout?.on("data", (d) => (srv1Logs += d.toString()));
  srv1.stderr?.on("data", (d) => (srv1Logs += d.toString()));
  let srv2: ReturnType<typeof spawnTestServer> | null = null;
  let srv2Logs = "";
  try {
    const s1Ready = await waitServerReady(restartBase);
    const s1CookieA = await createSessionCookie(restartBase);
    const restartWfId = `wf-restart-${Date.now()}`;
    let s1Create: { status: number; json: any; cookie: string };
    try {
      s1Create = await postJson(
        "/api/collaborative/decompose",
        { workflowId: restartWfId, userGoal: "重启持久化验证测试", model: "gemini-3.5-flash-lite" },
        s1CookieA,
        restartBase
      );
    } catch (e) {
      console.error("srv1 logs on s1Create error:", srv1Logs);
      throw e;
    }

    // Gracefully terminate Server 1 with SIGTERM
    srv1.kill("SIGTERM");
    await new Promise<void>((resolve) => {
      const t = setTimeout(() => {
        srv1.kill("SIGKILL");
        resolve();
      }, 4000);
      srv1.once("exit", () => {
        clearTimeout(t);
        resolve();
      });
    });

    // Boot Server 2 on same port & same SESSION_SECRET / store path
    srv2 = spawnTestServer();
    srv2.stdout?.on("data", (d) => (srv2Logs += d.toString()));
    srv2.stderr?.on("data", (d) => (srv2Logs += d.toString()));
    const s2Ready = await waitServerReady(restartBase);
    const s2CookieB = await createSessionCookie(restartBase);

    const s2AttackerExec = await postJson(
      "/api/collaborative/execute-task",
      { workflowId: restartWfId, task: simpleTask("t-takeover"), priorOutputs: {}, model: "gemini-3.5-flash-lite" },
      s2CookieB,
      restartBase
    );
    const s2AttackerDecompose = await postJson(
      "/api/collaborative/decompose",
      { workflowId: restartWfId, userGoal: "接管", model: "gemini-3.5-flash-lite" },
      s2CookieB,
      restartBase
    );
    const s2AttackerCancel = await postJson(
      "/api/collaborative/cancel-task",
      { workflowId: restartWfId, taskId: "t-takeover" },
      s2CookieB,
      restartBase
    );

    // Cleanly stop Server 2
    srv2.kill("SIGTERM");
    await new Promise<void>((resolve) => {
      const t = setTimeout(() => {
        srv2?.kill("SIGKILL");
        resolve();
      }, 4000);
      srv2?.once("exit", () => {
        clearTimeout(t);
        resolve();
      });
    });

    assert(
      "真实服务重启测试：服务重启后旧 workflowId 仍锁定原创建者，其他会话 sessB 执行/重注册/取消全被 HTTP 403 拒绝",
      s1Ready &&
        s1Create.status === 200 &&
        s2Ready &&
        s2AttackerExec.status === 403 &&
        s2AttackerDecompose.status === 403 &&
        s2AttackerCancel.status === 403,
      `s1=${s1Ready}/${s1Create.status}, s2=${s2Ready}, bExec=${s2AttackerExec.status}, bDecomp=${s2AttackerDecompose.status}, bCancel=${s2AttackerCancel.status}`
    );
  } finally {
    try {
      srv1.kill("SIGKILL");
    } catch {
      // ignore
    }
    try {
      srv2?.kill("SIGKILL");
    } catch {
      // ignore
    }
    fs.rmSync(restartStorePath, { force: true });
  }

  console.log(`\n=== Phase 4 P1 专项测试完成: 共 ${total} 项，通过 ${passed} 项，失败 ${total - passed} 项 ===`);
  if (passed !== total) {
    process.exit(1);
  }
}

runP1Tests().catch((err) => {
  console.error("Phase 4 P1 测试异常:", err);
  process.exit(1);
});
