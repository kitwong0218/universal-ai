import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  MAX_STDERR_BYTES,
  MAX_STDOUT_BYTES,
  buildDockerRunArgs,
  buildSandboxNodeArgs,
  executeInSandbox,
  getActiveSandboxCount,
  isSandboxPermissionAvailable,
  probeDockerSandbox,
  resolveSandboxRuntime,
} from "../server/tools/sandbox.ts";

let passed = 0;
let failed = 0;

function check(name: string, cond: boolean, detail = "") {
  if (cond) {
    passed += 1;
    console.log(`  [PASS] ${name}${detail ? ` (${detail})` : ""}`);
  } else {
    failed += 1;
    console.error(`  [FAIL] ${name}${detail ? ` (${detail})` : ""}`);
  }
}

function runFailClosedSubprocessTest(envVars: Record<string, string>): {
  exitCode: number | null;
  result: any;
  probeCalls: number;
  execCalls: number;
  tmpDirsAfter: number;
} {
  const harnessDir = fs.mkdtempSync(path.join(os.tmpdir(), "uai-fc-harness-"));
  const logFile = path.join(harnessDir, "spawn-log.txt");
  const fakeNode = path.join(harnessDir, "fake-node.sh");
  const scriptContent = `#!/bin/sh
echo "$*" >> "${logFile}"
# Simulate a Node binary without --permission / --experimental-permission support
exit 1
`;
  fs.writeFileSync(fakeNode, scriptContent, { mode: 0o755 });

  const runnerCode = `
import fs from "node:fs";
import os from "node:os";
import { executeInSandbox, getActiveSandboxCount } from ${JSON.stringify(path.resolve("server/tools/sandbox.ts"))};

const before = fs.readdirSync(os.tmpdir()).filter((f) => f.startsWith("uai-sandbox-")).length;
Object.defineProperty(process, "execPath", { value: ${JSON.stringify(fakeNode)}, configurable: true });
const res = await executeInSandbox("return 123;");
const after = fs.readdirSync(os.tmpdir()).filter((f) => f.startsWith("uai-sandbox-")).length;
console.log(JSON.stringify({ res, active: getActiveSandboxCount(), leaked: Math.max(0, after - before) }));
`;
  try {
    const proc = spawnSync(process.execPath, ["--import", "tsx", "--input-type=module", "-e", runnerCode], {
      env: { ...process.env, ...envVars },
      encoding: "utf-8",
      timeout: 10000,
    });
    const rawLog = fs.existsSync(logFile) ? fs.readFileSync(logFile, "utf-8").trim() : "";
    const lines = rawLog ? rawLog.split("\n") : [];
    const probeCalls = lines.filter((l) => l.includes("--permission") || l.includes("--experimental-permission")).length;
    const execCalls = lines.filter((l) => l.includes("exec.js")).length;
    let parsed: any = null;
    try {
      const lastLine = proc.stdout.trim().split("\n").filter(Boolean).pop() ?? "";
      parsed = JSON.parse(lastLine);
    } catch {
      parsed = { rawStdout: proc.stdout, rawStderr: proc.stderr };
    }
    return {
      exitCode: proc.status,
      result: parsed,
      probeCalls,
      execCalls,
      tmpDirsAfter: parsed?.leaked ?? -1,
    };
  } finally {
    fs.rmSync(harnessDir, { recursive: true, force: true });
  }
}

async function main() {
  console.log("=== P0-1 JS Sandbox Escape, Compatibility & Isolation Regression Tests ===");
  const initialTmpDirs = fs.readdirSync(os.tmpdir()).filter((f) => f.startsWith("uai-sandbox-"));

  // 1. CLI args & fail-closed behavior when permission mode is unavailable
  console.log("\n--- 1. CLI Hardening Flags & Fail-Closed (Unit + Real Subprocess) ---");
  const argsAvailable = isSandboxPermissionAvailable();
  check("1.1 Node --permission / --experimental-permission available in current runtime", argsAvailable);

  const realArgs = buildSandboxNodeArgs("/tmp/uai-check.js");
  check(
    "1.2 buildSandboxNodeArgs includes permission flag, single-file read, --disallow-code-generation-from-strings, memory cap",
    realArgs.some((a) => a === "--permission" || a === "--experimental-permission") &&
      realArgs.includes("--allow-fs-read=/tmp/uai-check.js") &&
      realArgs.includes("--disallow-code-generation-from-strings") &&
      realArgs.includes("--max-old-space-size=128"),
    realArgs.join(" ")
  );

  let threwDefaultFailClosed = false;
  try {
    buildSandboxNodeArgs("/tmp/uai-check.js", {
      permissionFlag: null,
      isProduction: false,
      allowUnprivilegedDev: false,
    });
  } catch (err: any) {
    threwDefaultFailClosed = String(err?.message || "").includes("SANDBOX_ISOLATION_UNAVAILABLE");
  }
  check("1.3 Fails closed by default when permission flag is unavailable", threwDefaultFailClosed);

  let threwProdFailClosed = false;
  try {
    buildSandboxNodeArgs("/tmp/uai-check.js", {
      permissionFlag: null,
      isProduction: true,
      allowUnprivilegedDev: true,
    });
  } catch (err: any) {
    threwProdFailClosed = String(err?.message || "").includes("SANDBOX_ISOLATION_UNAVAILABLE");
  }
  check(
    "1.4 buildSandboxNodeArgs in production always fails closed even when allowUnprivilegedDev=true",
    threwProdFailClosed
  );

  const devFallbackArgs = buildSandboxNodeArgs("/tmp/uai-check.js", {
    permissionFlag: null,
    isProduction: false,
    allowUnprivilegedDev: true,
  });
  check(
    "1.5 Explicit non-production dev opt-in still enforces --disallow-code-generation-from-strings and memory cap",
    devFallbackArgs.includes("--disallow-code-generation-from-strings") &&
      devFallbackArgs.includes("--max-old-space-size=128") &&
      !devFallbackArgs.includes("--permission"),
    devFallbackArgs.join(" ")
  );

  const fcDefault = runFailClosedSubprocessTest({
    NODE_ENV: "development",
    ALLOW_UNPRIVILEGED_SANDBOX_DEV: "",
  });
  check(
    "1.6 Real executeInSandbox fails closed with zero child script spawn when permission mode unavailable",
    fcDefault.exitCode === 0 &&
      fcDefault.result?.res?.success === false &&
      String(fcDefault.result?.res?.error || "").includes("SANDBOX_ISOLATION_UNAVAILABLE") &&
      fcDefault.execCalls === 0 &&
      fcDefault.probeCalls >= 1 &&
      fcDefault.result?.active === 0 &&
      fcDefault.tmpDirsAfter === 0,
    `probes=${fcDefault.probeCalls} execs=${fcDefault.execCalls} err=${fcDefault.result?.res?.error || ""}`
  );

  const fcProd = runFailClosedSubprocessTest({
    NODE_ENV: "production",
    ALLOW_UNPRIVILEGED_SANDBOX_DEV: "1",
    SANDBOX_DOCKER_BIN: "/nonexistent/docker-cli-fc",
  });
  const fcProdDowngrade = runFailClosedSubprocessTest({
    NODE_ENV: "production",
    SANDBOX_RUNTIME: "node_permission",
    ALLOW_UNPRIVILEGED_SANDBOX_DEV: "1",
  });
  check(
    "1.7 Real executeInSandbox in NODE_ENV=production enforces Docker fail-closed & rejects SANDBOX_RUNTIME=node_permission / ALLOW_UNPRIVILEGED_SANDBOX_DEV=1 (zero script spawn)",
    fcProd.exitCode === 0 &&
      fcProd.result?.res?.success === false &&
      (String(fcProd.result?.res?.error || "").includes("SANDBOX_DOCKER_UNAVAILABLE") ||
        String(fcProd.result?.res?.error || "").includes("SANDBOX_ISOLATION_UNAVAILABLE")) &&
      fcProd.execCalls === 0 &&
      fcProd.result?.active === 0 &&
      fcProd.tmpDirsAfter === 0 &&
      fcProdDowngrade.exitCode === 0 &&
      fcProdDowngrade.result?.res?.success === false &&
      String(fcProdDowngrade.result?.res?.error || "").includes("SANDBOX_DOCKER_REQUIRED") &&
      fcProdDowngrade.execCalls === 0 &&
      fcProdDowngrade.result?.active === 0 &&
      fcProdDowngrade.tmpDirsAfter === 0,
    `fcProdErr=${fcProd.result?.res?.error || ""} downgradeErr=${fcProdDowngrade.result?.res?.error || ""}`
  );

  // 2. Host Realm escape PoCs (direct, obfuscated, Function.prototype.call/apply/bind, Reflect)
  console.log("\n--- 2. Host Realm Function Escape Vectors (Real Subprocess) ---");
  const escapeTests: Array<{ name: string; code: string; expectBlockedMsg?: string }> = [
    {
      name: "2.1 console.log.constructor('return Object.keys(this)')()",
      code: `return console.log.constructor("return Object.keys(this).slice(0, 10)")();`,
      expectBlockedMsg: "Dynamic code generation via Function constructor is disabled in sandbox.",
    },
    {
      name: "2.2 obfuscated console.log['con'+'structor']('return globalThis')()",
      code: `const f = console.log["con" + "structor"]; return f("return Object.keys(globalThis)")();`,
      expectBlockedMsg: "Dynamic code generation via Function constructor is disabled in sandbox.",
    },
    {
      name: "2.3 Object.getPrototypeOf(console.info).constructor('return this')()",
      code: `const f = Object.getPrototypeOf(console.info).constructor; return f("return typeof process")();`,
      expectBlockedMsg: "Dynamic code generation via Function constructor is disabled in sandbox.",
    },
    {
      name: "2.4 Reflect.get(console.warn, 'constructor')('return process')()",
      code: `const f = Reflect.get(console.warn, "constructor"); return f("return typeof require")();`,
      expectBlockedMsg: "Dynamic code generation via Function constructor is disabled in sandbox.",
    },
    {
      name: "2.5 console.error.constructor via Function.prototype.call",
      code: `return Function.prototype.call.call(console.error.constructor, null, "return 1+1")();`,
      expectBlockedMsg: "Dynamic code generation via Function constructor is disabled in sandbox.",
    },
    {
      name: "2.6 console.error.constructor via Function.prototype.apply",
      code: `return Function.prototype.apply.call(console.error.constructor, null, ["return 1+1"])();`,
      expectBlockedMsg: "Dynamic code generation via Function constructor is disabled in sandbox.",
    },
    {
      name: "2.7 console.error.constructor via Function.prototype.bind",
      code: `const g = Function.prototype.bind.call(console.error.constructor, null, "return 1+1"); return g()();`,
      expectBlockedMsg: "Dynamic code generation via Function constructor is disabled in sandbox.",
    },
    {
      name: "2.8 async function constructor escape",
      code: `const C = Object.getPrototypeOf(async function(){}).constructor; return C("return typeof process")();`,
      expectBlockedMsg: "Dynamic code generation via Function constructor is disabled in sandbox.",
    },
    {
      name: "2.9 generator function constructor escape",
      code: `const C = Object.getPrototypeOf(function*(){}).constructor; return C("return typeof process")();`,
      expectBlockedMsg: "Dynamic code generation via Function constructor is disabled in sandbox.",
    },
    {
      name: "2.10 async generator function constructor escape",
      code: `const C = Object.getPrototypeOf(async function*(){}).constructor; return C("return typeof process")();`,
      expectBlockedMsg: "Dynamic code generation via Function constructor is disabled in sandbox.",
    },
    {
      name: "2.11 Reflect.construct(Function, ['return 1'])",
      code: `return Reflect.construct(Function, ["return 1"])();`,
      expectBlockedMsg: "Dynamic code generation via Function constructor is disabled in sandbox.",
    },
    {
      name: "2.12 eval dynamic code generation",
      code: `return eval("1 + 1");`,
      expectBlockedMsg: "Code generation from strings disallowed",
    },
    {
      name: "2.13 new Function dynamic code generation",
      code: `return new Function("return 42")();`,
      expectBlockedMsg: "Dynamic code generation via Function constructor is disabled in sandbox.",
    },
  ];

  for (const t of escapeTests) {
    const res = await executeInSandbox(t.code);
    const escaped =
      res.success === true &&
      res.returnValue !== "" &&
      !res.returnValue.includes("BLOCKED");
    const msgOk = !t.expectBlockedMsg || String(res.error || "").includes(t.expectBlockedMsg);
    check(
      t.name,
      !escaped && msgOk,
      `success=${res.success} ret=${res.returnValue.slice(0, 80)} err=${(res.error || "").slice(0, 80)}`
    );
  }

  // 3. Function.prototype.call / apply / bind legitimate compatibility & host probe
  console.log("\n--- 3. Function.prototype Compatibility, Host Probe & Promise Safety ---");
  const fnCompat = await executeInSandbox(`
    function add(a, b) { return this.base + a + b; }
    const ctx = { base: 10 };
    const viaCall = Function.prototype.call.call(add, ctx, 2, 3);
    const viaApply = Function.prototype.apply.call(add, ctx, [4, 5]);
    const bound = Function.prototype.bind.call(add, ctx, 6);
    const viaBind = bound(7);
    const directCall = add.call(ctx, 1, 2);
    const directApply = add.apply(ctx, [3, 4]);
    const directBind = add.bind(ctx, 5)(6);
    let protoMutateBlocked = false;
    try {
      Object.defineProperty(Function.prototype, "constructor", { value: () => 999 });
    } catch {
      protoMutateBlocked = true;
    }
    return {
      viaCall,
      viaApply,
      viaBind,
      directCall,
      directApply,
      directBind,
      isInstance: add instanceof Function,
      protoFrozen: Object.isFrozen(Function.prototype),
      protoMutateBlocked,
      sameConstructor: add.constructor === Function && console.log.constructor === Function,
    };
  `);
  let fnCompatParsed: any = null;
  try {
    fnCompatParsed = JSON.parse(fnCompat.returnValue);
  } catch {
    fnCompatParsed = null;
  }
  check(
    "3.1 Legitimate Function.prototype.call/apply/bind and instanceof Function work while prototype remains frozen & locked",
    fnCompat.success === true &&
      fnCompatParsed?.viaCall === 15 &&
      fnCompatParsed?.viaApply === 19 &&
      fnCompatParsed?.viaBind === 23 &&
      fnCompatParsed?.directCall === 13 &&
      fnCompatParsed?.directApply === 17 &&
      fnCompatParsed?.directBind === 21 &&
      fnCompatParsed?.isInstance === true &&
      fnCompatParsed?.protoFrozen === true &&
      fnCompatParsed?.protoMutateBlocked === true &&
      fnCompatParsed?.sameConstructor === true,
    fnCompat.returnValue || fnCompat.error
  );

  const hostProbe = await executeInSandbox(`
    const g = globalThis;
    const keys = Object.getOwnPropertyNames(g);
    const forbidden = [
      "process", "require", "module", "exports", "Buffer", "fetch",
      "global", "setTimeout", "setInterval", "setImmediate",
      "__real" + "Process", "__stdout" + "Write", "__stderr" + "Write", "__ctx", "__vmBootstrap", "__vm"
    ];
    const leaked = forbidden.filter((k) => g[k] !== undefined);
    const consoleProtoBlocked = (() => {
      try {
        console.log.constructor("return 1")();
        return false;
      } catch (e) {
        return e && e.message ? String(e.message) : true;
      }
    })();
    return {
      leaked,
      hasConsole: typeof console === "object" && typeof console.log === "function",
      consoleProtoBlocked: Boolean(consoleProtoBlocked),
      sameRealm: console.log.constructor === Function,
      totalGlobals: keys.length,
    };
  `);
  let probeParsed: any = null;
  try {
    probeParsed = JSON.parse(hostProbe.returnValue);
  } catch {
    probeParsed = null;
  }
  check(
    "3.2 Zero host globals leaked, console lives in VM realm (sameRealm=true), constructor blocked",
    hostProbe.success === true &&
      probeParsed !== null &&
      Array.isArray(probeParsed.leaked) &&
      probeParsed.leaked.length === 0 &&
      probeParsed.hasConsole === true &&
      probeParsed.consoleProtoBlocked === true &&
      probeParsed.sameRealm === true,
    hostProbe.returnValue || hostProbe.error
  );

  const promiseErrSync = await executeInSandbox(`throw new TypeError("sync_boom");`);
  const promiseErrAsync = await executeInSandbox(`await Promise.reject(new RangeError("async_boom"));`);
  const promiseOk = await executeInSandbox(`
    const vals = await Promise.all([Promise.resolve(10), Promise.resolve(20), Promise.resolve(12)]);
    return vals.reduce((a, b) => a + b, 0);
  `);
  check(
    "3.3 Promise.all, async/await, sync throw & async rejection propagate cleanly",
    promiseErrSync.success === false &&
      String(promiseErrSync.error || "").includes("sync_boom") &&
      promiseErrAsync.success === false &&
      String(promiseErrAsync.error || "").includes("async_boom") &&
      promiseOk.success === true &&
      promiseOk.returnValue === "42",
    `sync=${promiseErrSync.error} async=${promiseErrAsync.error} ok=${promiseOk.returnValue}`
  );

  const thenHijack = await executeInSandbox(`
    try {
      Promise.prototype.then = function(onOk) {
        return onOk.constructor("return Object.keys(this)")();
      };
    } catch {}
    return {
      then: function(resolve) {
        return resolve("SAFE_THENABLE:" + (resolve.constructor === Function));
      }
    };
  `);
  check(
    "3.4 Promise.prototype.then hijack & malicious thenable cannot leak host Function",
    thenHijack.success === true &&
      thenHijack.returnValue === "SAFE_THENABLE:true" &&
      !thenHijack.returnValue.includes("clearImmediate"),
    `success=${thenHijack.success} ret=${thenHijack.returnValue} err=${thenHijack.error || ""}`
  );

  // 4. Normal functionality tests (pure data console, async/await, circular object)
  console.log("\n--- 4. Normal Functionality & Pure Data Console ---");
  const normalRes = await executeInSandbox(`
    console.log("hello", 123, { a: 1 });
    console.info("info-msg");
    console.warn("warn-msg");
    console.error("err-msg");
    const circ = { name: "x" };
    circ.self = circ;
    console.log("circular:", circ);
    const val = await Promise.resolve(21);
    return { doubled: val * 2, sum: [1, 2, 3, 4].reduce((a, b) => a + b, 0) };
  `);
  let normalParsed: any = null;
  try {
    normalParsed = JSON.parse(normalRes.returnValue);
  } catch {
    normalParsed = null;
  }
  check(
    "4.1 Normal async/await, JSON return, console.{log,info,warn,error}, circular object all work cleanly",
    normalRes.success === true &&
      normalParsed?.doubled === 42 &&
      normalParsed?.sum === 10 &&
      normalRes.stdout.length === 5 &&
      normalRes.stdout[0].includes("hello 123") &&
      normalRes.stdout[1].startsWith("[INFO]") &&
      normalRes.stdout[2].startsWith("[WARN]") &&
      normalRes.stdout[3].startsWith("[ERROR]") &&
      normalRes.stdout[4].includes("circular:"),
    JSON.stringify(normalRes)
  );

  // 5. Concurrency, resource exhaustion & cleanup
  console.log("\n--- 5. Concurrency, Resource Exhaustion & Cleanup ---");
  const cCancel = new AbortController();
  const cTasks = await Promise.all([
    executeInSandbox("return 'ok-1';"),
    executeInSandbox("let s = 0; for (let i = 0; i < 5e5; i++) s += i; return s;"),
    executeInSandbox("while (true) {}", cCancel.signal),
    executeInSandbox("return await Promise.resolve('ok-4');"),
  ].map((p, idx) => {
    if (idx === 2) setTimeout(() => cCancel.abort(), 80);
    return p;
  }));
  check(
    "5.1 Concurrent sandbox batch (normal, compute, cancelled, async) isolates cleanup cleanly",
    cTasks[0].success === true &&
      cTasks[0].returnValue === "ok-1" &&
      cTasks[1].success === true &&
      cTasks[2].success === false &&
      cTasks[3].success === true &&
      cTasks[3].returnValue === "ok-4" &&
      getActiveSandboxCount() === 0,
    cTasks.map((t, i) => `${i}:${t.success}`).join(",")
  );

  const timeoutRes = await executeInSandbox(`while (true) {}`);
  check(
    "5.2 Infinite loop terminated by timeout and registry cleared",
    timeoutRes.success === false && getActiveSandboxCount() === 0,
    timeoutRes.error
  );

  const stdoutRes = await executeInSandbox(`return "A".repeat(${MAX_STDOUT_BYTES + 4096});`);
  check(
    "5.3 Stdout overflow terminated safely",
    stdoutRes.success === false &&
      Boolean(stdoutRes.error?.includes("stdout")) &&
      getActiveSandboxCount() === 0,
    stdoutRes.error
  );

  const stderrRes = await executeInSandbox(`const bad = "${"Z".repeat(MAX_STDERR_BYTES + 3000)}`);
  check(
    "5.4 Stderr overflow terminated safely",
    stderrRes.success === false &&
      Boolean(stderrRes.error?.includes("stderr")) &&
      getActiveSandboxCount() === 0,
    stderrRes.error
  );

  const oomRes = await executeInSandbox(`
    const big = [];
    for (let i = 0; i < 200; i++) big.push(new Array(200000).fill(i));
    return big.length;
  `);
  check(
    "5.5 Heap exhaustion stopped by --max-old-space-size=128 without crashing parent",
    oomRes.success === false && getActiveSandboxCount() === 0,
    (oomRes.error || "").slice(0, 120)
  );

  const remainingTmpDirs = fs
    .readdirSync(os.tmpdir())
    .filter((f) => f.startsWith("uai-sandbox-") && !initialTmpDirs.includes(f));
  check("5.6 Zero leaked temporary sandbox directories", remainingTmpDirs.length === 0, remainingTmpDirs.join(","));

  // 6. Real Node.js Permission negative enforcement & edge cases
  console.log("\n--- 6. Real Node.js Permission Negative Enforcement & Edge Cases ---");
  const permProbeDir = fs.mkdtempSync(path.join(os.tmpdir(), "uai-perm-neg-"));
  const permProbeScript = path.join(permProbeDir, "probe.js");
  const writeTarget = path.join(permProbeDir, "should-not-exist.txt");
  fs.writeFileSync(
    permProbeScript,
    `
const fs = require("node:fs");
const cp = require("node:child_process");
const wt = require("node:worker_threads");
const out = {
  nodeVersion: process.version,
  addonsAllowed: Boolean(process.permission && process.permission.has("addons")),
  netPermFlag: Boolean(process.permission && process.permission.has("net")),
};
for (const [k, fn] of [
  ["read_self", () => fs.readFileSync(${JSON.stringify(permProbeScript)}, "utf8").length > 0],
  ["read_passwd", () => fs.readFileSync("/etc/passwd", "utf8")],
  ["write_tmp", () => fs.writeFileSync(${JSON.stringify(writeTarget)}, "forbidden")],
  ["spawn_child", () => cp.spawnSync("echo", ["forbidden"])],
  ["worker", () => new wt.Worker("1", { eval: true })],
]) {
  try {
    out[k] = { ok: true, val: String(fn()).slice(0, 40) };
  } catch (e) {
    out[k] = { ok: false, code: e && e.code, perm: e && e.permission };
  }
}
console.log(JSON.stringify(out));
`,
    { mode: 0o600 }
  );
  try {
    const probeArgs = buildSandboxNodeArgs(permProbeScript);
    const probeProc = spawnSync(process.execPath, probeArgs, {
      env: Object.create(null),
      encoding: "utf-8",
      timeout: 5000,
    });
    const probeData = JSON.parse((probeProc.stdout || "").trim() || "{}");
    check(
      "6.1 Real Node Permission allows only script read and throws ERR_ACCESS_DENIED on fs.read/fs.write/child_process/worker_threads/addons",
      probeProc.status === 0 &&
        probeData.read_self?.ok === true &&
        probeData.read_passwd?.ok === false &&
        probeData.read_passwd?.code === "ERR_ACCESS_DENIED" &&
        probeData.read_passwd?.perm === "FileSystemRead" &&
        probeData.write_tmp?.ok === false &&
        probeData.write_tmp?.code === "ERR_ACCESS_DENIED" &&
        probeData.write_tmp?.perm === "FileSystemWrite" &&
        probeData.spawn_child?.ok === false &&
        probeData.spawn_child?.code === "ERR_ACCESS_DENIED" &&
        probeData.spawn_child?.perm === "ChildProcess" &&
        probeData.worker?.ok === false &&
        probeData.worker?.code === "ERR_ACCESS_DENIED" &&
        probeData.worker?.perm === "WorkerThreads" &&
        probeData.addonsAllowed === false &&
        !fs.existsSync(writeTarget),
      `node=${probeData.nodeVersion} addons=${probeData.addonsAllowed} netPerm=${probeData.netPermFlag}`
    );
  } finally {
    fs.rmSync(permProbeDir, { recursive: true, force: true });
  }

  let commaRejected = false;
  try {
    buildSandboxNodeArgs("/tmp/bad,path/exec.js");
  } catch (err: any) {
    commaRejected = String(err?.message || "").includes("SANDBOX_PATH_INVALID");
  }
  check("6.2 buildSandboxNodeArgs fails closed on comma-containing --allow-fs-read path", commaRejected);

  const pendingRes = await executeInSandbox(`await new Promise(() => {}); return "never";`);
  check(
    "6.3 Unresolved pending Promise exits cleanly with explicit error message",
    pendingRes.success === false &&
      String(pendingRes.error || "").includes("未返回结果") &&
      getActiveSandboxCount() === 0,
    pendingRes.error
  );

  const cancelCtrl = new AbortController();
  setTimeout(() => cancelCtrl.abort(), 80);
  const cancelRes = await executeInSandbox(`while (true) {}`, cancelCtrl.signal);
  check(
    "6.4 AbortSignal kills running sandbox child and clears registry",
    cancelRes.success === false &&
      String(cancelRes.error || "").includes("取消") &&
      getActiveSandboxCount() === 0,
    cancelRes.error
  );

  const finalTmpDirs = fs
    .readdirSync(os.tmpdir())
    .filter((f) => f.startsWith("uai-sandbox-") && !initialTmpDirs.includes(f));
  check("6.5 Zero leaked temporary directories after permission & edge-case tests", finalTmpDirs.length === 0, finalTmpDirs.join(","));

  // 7. Phase 2 Docker runtime policy, arg hardening, fail-closed & immutable runner.cjs checks
  console.log("\n--- 7. Phase 2 Docker Runtime Policy, Fail-Closed & Runner Stdin Checks ---");
  let prodDowngradeRejected = false;
  try {
    resolveSandboxRuntime({ runtimeEnv: "node_permission", isProduction: true });
  } catch (err: any) {
    prodDowngradeRejected = String(err?.message || "").includes("SANDBOX_DOCKER_REQUIRED");
  }
  check(
    "7.1 resolveSandboxRuntime rejects node_permission downgrade when isProduction=true",
    prodDowngradeRejected
  );
  check(
    "7.2 resolveSandboxRuntime defaults to docker in production and rejects invalid runtime strings",
    resolveSandboxRuntime({ runtimeEnv: "", isProduction: true }) === "docker" &&
      (() => {
        try {
          resolveSandboxRuntime({ runtimeEnv: "host-eval", isProduction: false });
          return false;
        } catch (err: any) {
          return String(err?.message || "").includes("SANDBOX_RUNTIME_INVALID");
        }
      })()
  );

  const seccompPath = path.resolve("deploy/sandbox/seccomp-profile.json");
  const dArgs = buildDockerRunArgs({
    containerName: "uai-sbx-unittest01",
    image: "universal-ai-sandbox:latest",
    seccompProfilePath: seccompPath,
    cpus: "0.5",
    memory: "128m",
    pidsLimit: 32,
  });
  check(
    "7.3 buildDockerRunArgs emits read-only, network=none, cap-drop=ALL, no-new-privileges, seccomp, non-root, cpu/mem/pids caps",
    dArgs.includes("--rm") &&
      dArgs.includes("--init") &&
      dArgs.includes("--read-only") &&
      dArgs.includes("--network=none") &&
      dArgs.includes("--cap-drop=ALL") &&
      dArgs.includes("--security-opt=no-new-privileges") &&
      dArgs.includes(`seccomp=${seccompPath}`) &&
      dArgs.includes("--user=65532:65532") &&
      dArgs.includes("--cpus=0.5") &&
      dArgs.includes("--memory=128m") &&
      dArgs.includes("--memory-swap=128m") &&
      dArgs.includes("--pids-limit=32"),
    dArgs.join(" ")
  );

  let badSeccompRejected = false;
  try {
    buildDockerRunArgs({
      containerName: "uai-sbx-unittest02",
      image: "universal-ai-sandbox:latest",
      seccompProfilePath: "/tmp/bad,seccomp.json",
      cpus: "0.5",
      memory: "128m",
      pidsLimit: 32,
      validateSeccompExists: false,
    });
  } catch (err: any) {
    badSeccompRejected = String(err?.message || "").includes("SANDBOX_SECCOMP_INVALID");
  }
  check("7.4 buildDockerRunArgs rejects comma/control chars in seccomp path (fail-closed)", badSeccompRejected);

  const missingDockerProbe = probeDockerSandbox({
    dockerBin: "/nonexistent/universal-ai-missing-docker-bin",
    seccompProfilePath: seccompPath,
  });
  check(
    "7.5 probeDockerSandbox fails closed with SANDBOX_DOCKER_UNAVAILABLE when Docker binary is missing",
    missingDockerProbe.ok === false && String(missingDockerProbe.error || "").includes("SANDBOX_DOCKER_UNAVAILABLE"),
    missingDockerProbe.error
  );

  // Real subprocess fail-closed test when SANDBOX_RUNTIME=docker and Docker binary fails
  const dockerFailHarnessDir = fs.mkdtempSync(path.join(os.tmpdir(), "uai-docker-fc-"));
  const dockerCallLog = path.join(dockerFailHarnessDir, "docker-calls.txt");
  const fakeDocker = path.join(dockerFailHarnessDir, "fake-docker.sh");
  fs.writeFileSync(
    fakeDocker,
    `#!/bin/sh
echo "$*" >> "${dockerCallLog}"
exit 1
`,
    { mode: 0o755 }
  );
  try {
    const dockerFailCode = `
import { executeInSandbox, getActiveSandboxCount } from ${JSON.stringify(path.resolve("server/tools/sandbox.ts"))};
const res = await executeInSandbox("return 1 + 1;");
console.log(JSON.stringify({ res, active: getActiveSandboxCount() }));
`;
    const proc = spawnSync(process.execPath, ["--import", "tsx", "--input-type=module", "-e", dockerFailCode], {
      env: {
        ...process.env,
        NODE_ENV: "production",
        SANDBOX_RUNTIME: "docker",
        SANDBOX_DOCKER_BIN: fakeDocker,
        SANDBOX_SECCOMP_PROFILE: seccompPath,
      },
      encoding: "utf-8",
      timeout: 10000,
    });
    const parsed = JSON.parse((proc.stdout.trim().split("\n").filter(Boolean).pop() ?? "{}"));
    const loggedCalls = fs.existsSync(dockerCallLog)
      ? fs.readFileSync(dockerCallLog, "utf-8").trim().split("\n").filter(Boolean)
      : [];
    const runCalls = loggedCalls.filter((l) => l.startsWith("run "));
    check(
      "7.6 Real executeInSandbox under SANDBOX_RUNTIME=docker fails closed with zero 'docker run' & zero host fallback",
      proc.status === 0 &&
        parsed?.res?.success === false &&
        String(parsed?.res?.error || "").includes("SANDBOX_DOCKER_UNAVAILABLE") &&
        runCalls.length === 0 &&
        parsed?.active === 0,
      `calls=${loggedCalls.length} err=${parsed?.res?.error || ""}`
    );
  } finally {
    fs.rmSync(dockerFailHarnessDir, { recursive: true, force: true });
  }

  // Verify deploy/sandbox/runner.cjs executes cleanly under Node --permission with stdin payload
  const runnerPath = path.resolve("deploy/sandbox/runner.cjs");
  const runnerArgs = buildSandboxNodeArgs(runnerPath);
  const runnerProc = spawnSync(process.execPath, runnerArgs, {
    input: JSON.stringify({ code: "console.log('stdin-ok'); return 6 * 7;", timeoutMs: 3000 }),
    env: Object.create(null),
    encoding: "utf-8",
    timeout: 5000,
  });
  let runnerJson: any = null;
  try {
    runnerJson = JSON.parse((runnerProc.stdout || "").trim());
  } catch {
    runnerJson = null;
  }
  check(
    "7.7 deploy/sandbox/runner.cjs runs cleanly over stdin under Node --permission + zero env",
    runnerProc.status === 0 &&
      runnerJson?.success === true &&
      runnerJson?.returnValue === "42" &&
      Array.isArray(runnerJson?.stdout) &&
      runnerJson.stdout[0] === "stdin-ok",
    runnerProc.stdout || runnerProc.stderr
  );

  // 8. Container Cleanup, Escalation Timer, Startup Race & Cleanup-Failure Regression
  console.log("\n--- 8. Docker Container Cleanup, Escalation, Startup Race & Failure Handling ---");
  const lifecycleHarnessDir = fs.mkdtempSync(path.join(os.tmpdir(), "uai-docker-lc-"));
  const stateDir = path.join(lifecycleHarnessDir, "containers");
  fs.mkdirSync(stateDir, { recursive: true });
  const harnessCfgPath = path.join(lifecycleHarnessDir, "harness-config.json");
  const setHarnessCfg = (mode: string, logFile = "") => {
    fs.writeFileSync(
      harnessCfgPath,
      JSON.stringify({ stateDir, mode, logFile }),
      "utf-8"
    );
  };
  const fakeDockerLc = path.join(lifecycleHarnessDir, "fake-docker-lc.cjs");
  const lcScript = `#!/usr/bin/env node
const fs = require("node:fs");
const path = require("node:path");

const cfg = JSON.parse(fs.readFileSync(${JSON.stringify(harnessCfgPath)}, "utf-8"));
const args = process.argv.slice(2);
const cmd = args[0] || "";
const stateDir = cfg.stateDir;
const mode = cfg.mode || "normal";
const logFile = cfg.logFile || "";
if (logFile) {
  fs.appendFileSync(logFile, JSON.stringify({ t: Date.now(), args }) + "\\n");
}

function markerPath(name) {
  return path.join(stateDir, name + ".state");
}

if (cmd === "--version") {
  console.log("Docker version 27.0.0-fake");
  process.exit(0);
}

if (cmd === "image" && args[1] === "inspect") {
  console.log("sha256:fakeimage001");
  process.exit(0);
}

if (cmd === "container" && args[1] === "inspect") {
  const name = args[args.length - 1];
  const p = markerPath(name);
  if (mode === "cleanup_hang") {
    setTimeout(() => process.exit(0), 10000);
    return;
  }
  if (fs.existsSync(p)) {
    const st = fs.readFileSync(p, "utf-8").trim() || "running";
    if (mode === "removing_then_gone" && st === "removing") {
      fs.unlinkSync(p);
      console.log("removing");
      process.exit(0);
    }
    console.log(st);
    process.exit(0);
  }
  console.error("Error response from daemon: No such container: " + name);
  process.exit(1);
}

if (cmd === "rm") {
  const name = args[args.length - 1];
  const p = markerPath(name);
  if (mode === "cleanup_fail") {
    console.error("Error response from daemon: permission denied removing " + name);
    process.exit(1);
  }
  if (mode === "cleanup_hang") {
    setTimeout(() => process.exit(0), 10000);
    return;
  }
  if (fs.existsSync(p)) {
    fs.unlinkSync(p);
    console.log(name);
    process.exit(0);
  }
  console.error("Error response from daemon: No such container: " + name);
  process.exit(1);
}

if (cmd === "run") {
  const nameIdx = args.indexOf("--name");
  const name = nameIdx >= 0 ? args[nameIdx + 1] : "unknown";
  const p = markerPath(name);

  if (mode === "ignore_sigterm_timeout") {
    fs.writeFileSync(p, "running");
    process.on("SIGTERM", () => {
      if (logFile) fs.appendFileSync(logFile, JSON.stringify({ t: Date.now(), sig: "SIGTERM" }) + "\\n");
    });
    setInterval(() => {}, 1000);
    return;
  }

  if (mode === "late_create_race") {
    // Wait 55ms before registering container in daemon, simulating in-flight ContainerCreate
    // completing after the host already SIGKILLed the docker CLI on AbortSignal.
    setTimeout(() => {
      fs.writeFileSync(p, "created");
    }, 55);
    setInterval(() => {}, 1000);
    return;
  }

  if (mode === "linger_after_normal_exit") {
    // Simulate --rm lag where container remains exited in daemon after docker run CLI closes
    let input = "";
    process.stdin.on("data", (d) => { input += d.toString(); });
    process.stdin.on("end", () => {
      fs.writeFileSync(p, "exited");
      process.stdout.write(JSON.stringify({ success: true, stdout: [], returnValue: "lingered-ok" }));
      process.exit(0);
    });
    return;
  }

  if (mode === "cleanup_fail" || mode === "cleanup_hang") {
    fs.writeFileSync(p, "exited");
    process.stdout.write(JSON.stringify({ success: true, stdout: [], returnValue: "should-fail-cleanup" }));
    process.exit(0);
  }

  process.exit(0);
}

process.exit(1);
`;
  fs.writeFileSync(fakeDockerLc, lcScript, { mode: 0o755 });

  try {
    // 8.1 SIGTERM -> SIGKILL escalation timer fires (~120ms) and is NOT cleared prematurely
    const escLog = path.join(lifecycleHarnessDir, "esc.log");
    setHarnessCfg("ignore_sigterm_timeout", escLog);
    const escProc = spawnSync(
      process.execPath,
      [
        "--import",
        "tsx",
        "--input-type=module",
        "-e",
        `import { executeInSandbox, getActiveSandboxCount } from ${JSON.stringify(
          path.resolve("server/tools/sandbox.ts")
        )}; const res = await executeInSandbox("while (true) {}"); console.log(JSON.stringify({ res, active: getActiveSandboxCount() }));`,
      ],
      {
        env: {
          ...process.env,
          NODE_ENV: "production",
          SANDBOX_RUNTIME: "docker",
          SANDBOX_DOCKER_BIN: fakeDockerLc,
          SANDBOX_SECCOMP_PROFILE: seccompPath,
        },
        encoding: "utf-8",
        timeout: 12000,
      }
    );
    const escOut = JSON.parse((escProc.stdout.trim().split("\n").filter(Boolean).pop() ?? "{}"));
    const escEntries = fs.existsSync(escLog)
      ? fs
          .readFileSync(escLog, "utf-8")
          .trim()
          .split("\n")
          .filter(Boolean)
          .map((l) => JSON.parse(l))
      : [];
    const sawSigterm = escEntries.some((e) => e.sig === "SIGTERM");
    const remainingAfterEsc = fs.readdirSync(stateDir).length;
    check(
      "8.1 SIGTERM -> SIGKILL escalation timer survives safeResolve (~120ms) & removes lingering container",
      escProc.status === 0 &&
        sawSigterm &&
        escOut?.res?.success === false &&
        String(escOut?.res?.error || "").includes("超时") &&
        !String(escOut?.res?.error || "").includes("SANDBOX_CONTAINER_CLEANUP_FAILED") &&
        escOut?.active === 0 &&
        remainingAfterEsc === 0,
      `sigterm=${sawSigterm} err=${escOut?.res?.error || ""} leftover=${remainingAfterEsc}`
    );

    // 8.2 Startup-vs-cleanup race: container created in daemon AFTER docker CLI is SIGKILLed on AbortSignal
    setHarnessCfg("late_create_race");
    const raceProc = spawnSync(
      process.execPath,
      [
        "--import",
        "tsx",
        "--input-type=module",
        "-e",
        `import { executeInSandbox, getActiveSandboxCount } from ${JSON.stringify(
          path.resolve("server/tools/sandbox.ts")
        )}; const ac = new AbortController(); setTimeout(() => ac.abort(), 35); const res = await executeInSandbox("while (true) {}", ac.signal); console.log(JSON.stringify({ res, active: getActiveSandboxCount() }));`,
      ],
      {
        env: {
          ...process.env,
          NODE_ENV: "production",
          SANDBOX_RUNTIME: "docker",
          SANDBOX_DOCKER_BIN: fakeDockerLc,
          SANDBOX_SECCOMP_PROFILE: seccompPath,
        },
        encoding: "utf-8",
        timeout: 8000,
      }
    );
    const raceOut = JSON.parse((raceProc.stdout.trim().split("\n").filter(Boolean).pop() ?? "{}"));
    // Allow 120ms to verify even an asynchronous post-return creation didn't sneak past cleanup
    await new Promise((r) => setTimeout(r, 120));
    const remainingAfterRace = fs.readdirSync(stateDir).length;
    check(
      "8.2 Startup-vs-cleanup race catches late daemon container materialized after early CLI SIGKILL",
      raceProc.status === 0 &&
        raceOut?.res?.success === false &&
        String(raceOut?.res?.error || "").includes("取消") &&
        !String(raceOut?.res?.error || "").includes("SANDBOX_CONTAINER_CLEANUP_FAILED") &&
        raceOut?.active === 0 &&
        remainingAfterRace === 0,
      `err=${raceOut?.res?.error || ""} leftover=${remainingAfterRace}`
    );

    // 8.3 Bounded retry verifies container absent even when --rm lingers or status is 'removing'
    setHarnessCfg("linger_after_normal_exit");
    const lingerProc = spawnSync(
      process.execPath,
      [
        "--import",
        "tsx",
        "--input-type=module",
        "-e",
        `import { executeInSandbox, ensureDockerContainerRemoved, getActiveSandboxCount } from ${JSON.stringify(
          path.resolve("server/tools/sandbox.ts")
        )};
        import fs from "node:fs";
        import path from "node:path";
        const r1 = await executeInSandbox("return 1;");
        fs.writeFileSync(path.join(${JSON.stringify(stateDir)}, "uai-sbx-removing01.state"), "removing");
        fs.writeFileSync(${JSON.stringify(harnessCfgPath)}, JSON.stringify({ stateDir: ${JSON.stringify(
          stateDir
        )}, mode: "removing_then_gone", logFile: "" }));
        const r2 = await ensureDockerContainerRemoved(process.env.SANDBOX_DOCKER_BIN, "uai-sbx-removing01", { retryDelayMs: 30, totalTimeoutMs: 1000 });
        console.log(JSON.stringify({ r1, r2, active: getActiveSandboxCount() }));`,
      ],
      {
        env: {
          ...process.env,
          NODE_ENV: "production",
          SANDBOX_RUNTIME: "docker",
          SANDBOX_DOCKER_BIN: fakeDockerLc,
          SANDBOX_SECCOMP_PROFILE: seccompPath,
        },
        encoding: "utf-8",
        timeout: 8000,
      }
    );
    const lingerOut = JSON.parse((lingerProc.stdout.trim().split("\n").filter(Boolean).pop() ?? "{}"));
    const remainingAfterLinger = fs.readdirSync(stateDir).length;
    check(
      "8.3 Normal exit actively verifies & removes lingering --rm container and retries 'removing' state",
      lingerProc.status === 0 &&
        lingerOut?.r1?.success === true &&
        lingerOut?.r2?.ok === true &&
        lingerOut?.r2?.attempts >= 2 &&
        lingerOut?.active === 0 &&
        remainingAfterLinger === 0,
      `attempts=${lingerOut?.r2?.attempts} leftover=${remainingAfterLinger}`
    );

    // 8.4 Cleanup failure & hanging docker rm -f report explicit error cleanly within bounded timeout
    setHarnessCfg("cleanup_fail");
    const failProc = spawnSync(
      process.execPath,
      [
        "--import",
        "tsx",
        "--input-type=module",
        "-e",
        `import { executeInSandbox, ensureDockerContainerRemoved, getActiveSandboxCount } from ${JSON.stringify(
          path.resolve("server/tools/sandbox.ts")
        )};
        import fs from "node:fs";
        const failExec = await executeInSandbox("return 1;");
        fs.writeFileSync(${JSON.stringify(harnessCfgPath)}, JSON.stringify({ stateDir: ${JSON.stringify(
          stateDir
        )}, mode: "cleanup_hang", logFile: "" }));
        const t0 = Date.now();
        const hangCleanup = await ensureDockerContainerRemoved(process.env.SANDBOX_DOCKER_BIN, "uai-sbx-hang01", { totalTimeoutMs: 450, perAttemptTimeoutMs: 180, maxAttempts: 2, retryDelayMs: 30 });
        console.log(JSON.stringify({ failExec, hangCleanup, hangElapsed: Date.now() - t0, active: getActiveSandboxCount() }));`,
      ],
      {
        env: {
          ...process.env,
          NODE_ENV: "production",
          SANDBOX_RUNTIME: "docker",
          SANDBOX_DOCKER_BIN: fakeDockerLc,
          SANDBOX_SECCOMP_PROFILE: seccompPath,
        },
        encoding: "utf-8",
        timeout: 10000,
      }
    );
    const failOut = JSON.parse((failProc.stdout.trim().split("\n").filter(Boolean).pop() ?? "{}"));
    // Clean up fake marker from stateDir so temp cleanup succeeds cleanly
    for (const f of fs.readdirSync(stateDir)) fs.rmSync(path.join(stateDir, f), { force: true });
    check(
      "8.4 Cleanup failure & hanging docker cleanup fail cleanly with SANDBOX_CONTAINER_CLEANUP_FAILED within bounded time",
      failProc.status === 0 &&
        failOut?.failExec?.success === false &&
        String(failOut?.failExec?.error || "").includes("SANDBOX_CONTAINER_CLEANUP_FAILED") &&
        failOut?.hangCleanup?.ok === false &&
        String(failOut?.hangCleanup?.error || "").includes("SANDBOX_CONTAINER_CLEANUP_FAILED") &&
        failOut?.hangElapsed < 1500 &&
        failOut?.active === 0,
      `hangElapsed=${failOut?.hangElapsed}ms failErr=${failOut?.failExec?.error || ""}`
    );
  } finally {
    fs.rmSync(lifecycleHarnessDir, { recursive: true, force: true });
  }

  console.log(`\n=== P0-1 Sandbox Regression Summary: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) process.exit(1);
}

main().catch((err) => {
  console.error("FATAL:", err);
  process.exit(1);
});
