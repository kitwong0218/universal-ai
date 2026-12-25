import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export interface SandboxExecutionResult {
  success: boolean;
  stdout: string[];
  returnValue: string;
  durationMs: number;
  error?: string;
}

export interface ActiveSandboxEntry {
  sandboxId: string;
  child: ChildProcess;
  pid: number;
  pgid: number | null;
  tempDir: string;
  controller: AbortController;
  startedAt: number;
  terminated: boolean;
}

export const MAX_CODE_LENGTH = 16000;
export const MAX_OUTPUT_CHARS = 12000;
export const MAX_STDOUT_BYTES = 32 * 1024;
export const MAX_STDERR_BYTES = 8 * 1024;
export const EXECUTION_TIMEOUT_MS = 3000;
export const MAX_CONCURRENT_SANDBOX = 8;
export const SHUTDOWN_GRACE_MS = 400;

export const activeSandboxes = new Map<string, ActiveSandboxEntry>();

let shuttingDown = false;
let shutdownPromise: Promise<void> | null = null;
let signalHooksInstalled = false;
let autoExitOnSignal = true;

export function getActiveSandboxCount(): number {
  return activeSandboxes.size;
}

export function isSandboxShuttingDown(): boolean {
  return shuttingDown;
}

const FORBIDDEN_SANDBOX_PATTERNS: Array<{ re: RegExp; label: string }> = [
  { re: /\bimport\s*\(/, label: "动态 import()" },
  { re: /\bimport\s*\.\s*meta\b/, label: "import.meta" },
  { re: /\bnode\s*:\s*[a-z_][a-z0-9_]*/i, label: "Node 内置模块协议 (node:*)" },
  { re: /\brequire\s*\(/, label: "CommonJS require()" },
  { re: /\bchild_process\b/, label: "child_process" },
  { re: /\bworker_threads\b/, label: "worker_threads" },
  { re: /\bWebAssembly\b/, label: "WebAssembly" },
  { re: /\b__realProcess\b/, label: "沙箱内部保留标识符 (__realProcess)" },
  { re: /\bgetBuiltinModule\b/, label: "Node getBuiltinModule" },
  { re: /\bconstructor\s*\.\s*constructor\b/, label: "构造器逃逸链 (constructor.constructor)" },
];

export function validateSandboxCode(code: string): string | null {
  for (const rule of FORBIDDEN_SANDBOX_PATTERNS) {
    if (rule.re.test(code)) return rule.label;
  }
  return null;
}

let cachedPermissionFlag: string | null | undefined;

export function detectNodePermissionFlag(): string | null {
  if (cachedPermissionFlag !== undefined) return cachedPermissionFlag;
  const candidates = ["--permission", "--experimental-permission"];
  for (const flag of candidates) {
    try {
      const probe = spawnSync(process.execPath, [flag, "-e", ""], {
        env: Object.create(null),
        timeout: 2000,
        stdio: "ignore",
      });
      if (probe.status === 0) {
        cachedPermissionFlag = flag;
        return flag;
      }
    } catch {
      // Try next candidate
    }
  }
  cachedPermissionFlag = null;
  return null;
}

export function buildSandboxNodeArgs(scriptPath: string): string[] {
  const permFlag = detectNodePermissionFlag();
  if (permFlag) {
    return [
      permFlag,
      `--allow-fs-read=${scriptPath}`,
      "--max-old-space-size=128",
      scriptPath,
    ];
  }
  return ["--max-old-space-size=128", scriptPath];
}

function removeTempDirSyncSafe(tempDir: string): void {
  if (!tempDir) return;
  try {
    fs.rmSync(tempDir, { recursive: true, force: true });
  } catch {
    // Best-effort cleanup so one failure never blocks other entries
  }
}

/**
 * Terminates a sandbox process and its process group cross-platform.
 * - POSIX (Linux/macOS): sends signal to -pid (process group), falling back to pid.
 * - Windows: never passes negative PID; uses taskkill /PID <pid> /T [/F].
 */
export function terminateProcessGroup(
  pid: number,
  pgid: number | null,
  signal: "SIGTERM" | "SIGKILL"
): void {
  if (!Number.isInteger(pid) || pid <= 0) return;

  if (process.platform === "win32") {
    try {
      const args = signal === "SIGKILL" ? ["/PID", String(pid), "/T", "/F"] : ["/PID", String(pid), "/T"];
      spawnSync("taskkill", args, { stdio: "ignore", windowsHide: true });
    } catch {
      try {
        process.kill(pid, signal);
      } catch {
        // Already dead
      }
    }
    return;
  }

  // POSIX process group kill (-pgid / -pid)
  const targetGroup = pgid && pgid > 0 ? pgid : pid;
  try {
    process.kill(-targetGroup, signal);
    return;
  } catch {
    // Fallback to direct PID if process group already dissolved or unavailable
  }

  try {
    process.kill(pid, signal);
  } catch {
    // Process already exited
  }
}

export function isProcessOrGroupAlive(pid: number, pgid: number | null): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  if (process.platform !== "win32" && pgid && pgid > 0) {
    try {
      process.kill(-pgid, 0);
      return true;
    } catch (err: any) {
      if (err?.code === "EPERM") return true;
    }
  }
  try {
    process.kill(pid, 0);
    return true;
  } catch (err: any) {
    return err?.code === "EPERM";
  }
}

async function waitForChildExit(entry: ActiveSandboxEntry, timeoutMs: number): Promise<void> {
  if (entry.child.exitCode !== null || entry.child.signalCode !== null) {
    return;
  }
  if (!isProcessOrGroupAlive(entry.pid, entry.pgid)) {
    return;
  }
  await new Promise<void>((resolve) => {
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      clearTimeout(pollTimer);
      clearTimeout(deadlineTimer);
      entry.child.removeListener("close", finish);
      entry.child.removeListener("exit", finish);
      resolve();
    };
    entry.child.once("close", finish);
    entry.child.once("exit", finish);
    const pollTimer = setInterval(() => {
      if (!isProcessOrGroupAlive(entry.pid, entry.pgid)) {
        finish();
      }
    }, 25);
    const deadlineTimer = setTimeout(finish, timeoutMs);
  });
}

/**
 * Gracefully shuts down all active sandboxes:
 * 1. Marks shuttingDown=true so new tasks are rejected immediately.
 * 2. Aborts all active task controllers.
 * 3. Sends SIGTERM to every active sandbox process group.
 * 4. Waits up to graceWaitMs for clean exit; force-kills (SIGKILL) any survivors.
 * 5. Cleans up every temporary directory safely even if an individual step throws.
 */
export async function shutdownAllSandboxes(
  _reason = "服务正在关闭",
  graceWaitMs = SHUTDOWN_GRACE_MS
): Promise<void> {
  shuttingDown = true;
  if (shutdownPromise) return shutdownPromise;

  shutdownPromise = (async () => {
    const entries = Array.from(activeSandboxes.values());
    if (entries.length === 0) return;

    // Step 1: Send graceful SIGTERM to every active sandbox process group
    for (const entry of entries) {
      try {
        entry.terminated = true;
        terminateProcessGroup(entry.pid, entry.pgid, "SIGTERM");
      } catch {
        // Ignore single termination failure
      }
    }

    // Step 2: Bounded wait for child processes to exit cleanly
    await Promise.allSettled(entries.map((entry) => waitForChildExit(entry, graceWaitMs)));

    // Step 3: Force-kill any surviving processes / process groups with SIGKILL
    const survivors = entries.filter(
      (entry) =>
        entry.child.exitCode === null &&
        entry.child.signalCode === null &&
        isProcessOrGroupAlive(entry.pid, entry.pgid)
    );
    for (const entry of survivors) {
      try {
        terminateProcessGroup(entry.pid, entry.pgid, "SIGKILL");
      } catch {
        // Ignore single force-kill failure
      }
    }
    if (survivors.length > 0) {
      await Promise.allSettled(survivors.map((entry) => waitForChildExit(entry, 150)));
    }

    // Step 4: Abort any unresolved controllers, clean up every temp directory, and deregister all entries safely
    for (const entry of entries) {
      try {
        entry.controller.abort();
      } catch {
        // Ignore
      }
      try {
        activeSandboxes.delete(entry.sandboxId);
      } catch {
        // Ignore
      }
      removeTempDirSyncSafe(entry.tempDir);
    }
  })();

  try {
    await shutdownPromise;
  } finally {
    shutdownPromise = null;
  }
}

/**
 * Installs single process-level SIGTERM / SIGINT hooks (never per-task).
 * When hosted inside server.ts, server.ts disables autoExit so HTTP server, workflows,
 * and sandboxes shut down in one coordinated sequence before process.exit(0).
 */
export function configureSandboxShutdownHooks(options?: { autoExit?: boolean }): void {
  if (typeof options?.autoExit === "boolean") {
    autoExitOnSignal = options.autoExit;
  }
  if (signalHooksInstalled) return;
  signalHooksInstalled = true;

  const onSignal = (sig: "SIGTERM" | "SIGINT") => {
    if (!autoExitOnSignal) return;
    void shutdownAllSandboxes(`收到 ${sig} 信号`).finally(() => {
      process.exit(0);
    });
  };

  process.once("SIGTERM", () => onSignal("SIGTERM"));
  process.once("SIGINT", () => onSignal("SIGINT"));
}

// Install once on module load for standalone runners; server.ts calls configureSandboxShutdownHooks({ autoExit: false })
configureSandboxShutdownHooks();

export async function executeInSandbox(
  code: string,
  signal?: AbortSignal
): Promise<SandboxExecutionResult> {
  const start = Date.now();

  if (shuttingDown) {
    return {
      success: false,
      stdout: [],
      returnValue: "",
      durationMs: 0,
      error: "服务正在关闭，已停止接收新的沙箱执行任务。",
    };
  }

  if (signal?.aborted) {
    return {
      success: false,
      stdout: [],
      returnValue: "",
      durationMs: 0,
      error: "任务已被取消，未启动沙箱进程。",
    };
  }

  if (typeof code !== "string" || code.trim().length === 0) {
    return {
      success: false,
      stdout: [],
      returnValue: "",
      durationMs: 0,
      error: "代码内容不能为空。",
    };
  }
  if (code.length > MAX_CODE_LENGTH) {
    return {
      success: false,
      stdout: [],
      returnValue: "",
      durationMs: 0,
      error: `代码长度超出限制（最多 ${MAX_CODE_LENGTH} 字符）。`,
    };
  }

  if (activeSandboxes.size >= MAX_CONCURRENT_SANDBOX) {
    return {
      success: false,
      stdout: [],
      returnValue: "",
      durationMs: 0,
      error: `当前沙箱并发执行任务过多（已达上限 ${MAX_CONCURRENT_SANDBOX}），请稍后重试。`,
    };
  }

  const forbiddenPattern = validateSandboxCode(code);
  if (forbiddenPattern) {
    return {
      success: false,
      stdout: [],
      returnValue: "",
      durationMs: 0,
      error: `沙箱安全拦截：禁止在沙箱代码中使用 ${forbiddenPattern}。`,
    };
  }

  // Create temporary directory with restrictive permissions (0o700)
  let tempDir = "";
  try {
    tempDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), "uai-sandbox-"));
    if (shuttingDown || signal?.aborted) {
      removeTempDirSyncSafe(tempDir);
      return {
        success: false,
        stdout: [],
        returnValue: "",
        durationMs: Date.now() - start,
        error: shuttingDown
          ? "服务正在关闭，未启动沙箱进程。"
          : "任务在准备阶段已被取消，未启动沙箱进程。",
      };
    }

    await fs.promises.chmod(tempDir, 0o700);
    if (shuttingDown || signal?.aborted) {
      removeTempDirSyncSafe(tempDir);
      return {
        success: false,
        stdout: [],
        returnValue: "",
        durationMs: Date.now() - start,
        error: shuttingDown
          ? "服务正在关闭，未启动沙箱进程。"
          : "任务在准备阶段已被取消，未启动沙箱进程。",
      };
    }
  } catch (err) {
    removeTempDirSyncSafe(tempDir);
    return {
      success: false,
      stdout: [],
      returnValue: "",
      durationMs: Date.now() - start,
      error: `创建沙箱临时目录失败：${err instanceof Error ? err.message : String(err)}`,
    };
  }

  const scriptPath = path.join(tempDir, "exec.js");
  const serializedUserCode = JSON.stringify(code);
  const runnerContent = `
"use strict";
const __vm = require("node:vm");
const __stdoutWrite = process.stdout.write.bind(process.stdout);
const __stderrWrite = process.stderr.write.bind(process.stderr);
const __defer = setImmediate;

try {
  Object.defineProperty(process, "getBuiltinModule", { value: undefined, writable: false, configurable: false });
} catch {}
try {
  Object.defineProperty(process, "dlopen", { value: undefined, writable: false, configurable: false });
} catch {}

globalThis.process = undefined;
globalThis.require = undefined;
globalThis.module = undefined;
globalThis.exports = undefined;
globalThis.Buffer = undefined;
globalThis.fetch = undefined;
globalThis.WebAssembly = undefined;
globalThis.setTimeout = undefined;
globalThis.setInterval = undefined;
globalThis.setImmediate = undefined;
globalThis.clearTimeout = undefined;
globalThis.clearInterval = undefined;
globalThis.clearImmediate = undefined;
globalThis.queueMicrotask = undefined;
globalThis.global = undefined;

const __logs = [];
const __pushLog = (prefix, args) => {
  if (__logs.length >= 80) return;
  const formatted = args.map(a => {
    if (a === undefined) return "undefined";
    if (a === null) return "null";
    if (typeof a === "string") return a;
    try { return JSON.stringify(a, null, 2); } catch { return Object.prototype.toString.call(a); }
  }).join(" ");
  __logs.push(prefix + formatted);
};

const __frozenConsole = Object.freeze({
  log: (...args) => __pushLog("", args),
  info: (...args) => __pushLog("[INFO] ", args),
  warn: (...args) => __pushLog("[WARN] ", args),
  error: (...args) => __pushLog("[ERROR] ", args),
});

const __sandboxEnv = Object.create(null);
__sandboxEnv.console = __frozenConsole;

const __ctx = __vm.createContext(__sandboxEnv, {
  name: "universal-ai-sandbox",
  codeGeneration: { strings: false, wasm: false },
});

// Harden prototypes and strip constructor code-gen inside the isolated VM context
__vm.runInContext(\`
  "use strict";
  Object.freeze(Object.prototype);
  Object.freeze(Array.prototype);
  Object.freeze(String.prototype);
  Object.freeze(Number.prototype);
  Object.freeze(Boolean.prototype);
  Object.freeze(Function.prototype);
  globalThis.globalThis = globalThis;
  const __blockedFn = function() {
    throw new Error("Dynamic code generation via Function constructor is disabled in sandbox.");
  };
  globalThis.Function = __blockedFn;
  try {
    const __asyncFnProto = Object.getPrototypeOf(async function() {});
    if (__asyncFnProto && __asyncFnProto.constructor) {
      Object.defineProperty(__asyncFnProto, "constructor", { value: __blockedFn, writable: false, configurable: false });
    }
    const __genFnProto = Object.getPrototypeOf(function*() {});
    if (__genFnProto && __genFnProto.constructor) {
      Object.defineProperty(__genFnProto, "constructor", { value: __blockedFn, writable: false, configurable: false });
    }
    const __asyncGenFnProto = Object.getPrototypeOf(async function*() {});
    if (__asyncGenFnProto && __asyncGenFnProto.constructor) {
      Object.defineProperty(__asyncGenFnProto, "constructor", { value: __blockedFn, writable: false, configurable: false });
    }
    Object.defineProperty(Function.prototype, "constructor", { value: __blockedFn, writable: false, configurable: false });
  } catch {}
\`, __ctx);

const __userCode = ${serializedUserCode};
const __wrappedScript = "(async function() {\\n" + __userCode + "\\n})()";

Promise.resolve().then(() => {
  return __vm.runInContext(__wrappedScript, __ctx, { timeout: ${EXECUTION_TIMEOUT_MS}, breakOnSigint: true });
}).then(res => {
  let serialized = "";
  if (res !== undefined) {
    try {
      serialized = typeof res === "string" ? res : JSON.stringify(res, null, 2);
    } catch {
      serialized = String(res);
    }
  }
  __stdoutWrite(JSON.stringify({ success: true, stdout: __logs, returnValue: serialized }));
}).catch(err => {
  const errMsg = err && err.message ? String(err.message) : String(err);
  if (err && err.name === "SyntaxError" && typeof err.stack === "string") {
    __stderrWrite(err.stack + "\\n");
    __defer(() => {
      __stdoutWrite(JSON.stringify({ success: false, stdout: __logs, error: errMsg }));
    });
    return;
  }
  __stdoutWrite(JSON.stringify({ success: false, stdout: __logs, error: errMsg }));
});
`;

  try {
    await fs.promises.writeFile(scriptPath, runnerContent, { encoding: "utf-8", mode: 0o600 });
    if (shuttingDown || signal?.aborted) {
      removeTempDirSyncSafe(tempDir);
      return {
        success: false,
        stdout: [],
        returnValue: "",
        durationMs: Date.now() - start,
        error: shuttingDown
          ? "服务正在关闭，未启动沙箱进程。"
          : "任务在脚本写入后已被取消，未启动沙箱进程。",
      };
    }

    return await new Promise<SandboxExecutionResult>((resolve) => {
      let resolved = false;
      let cleaned = false;
      let childClosed = false;
      let escalateTimer: NodeJS.Timeout | undefined;
      let executionTimer: NodeJS.Timeout | undefined;

      const sandboxId = crypto.randomUUID();
      const internalController = new AbortController();

      // Spawn child with OS-level Node permission isolation (read-only single script file,
      // zero FS write, zero child_process, zero worker_threads, zero native addons),
      // V8 memory cap (--max-old-space-size=128), empty env, and detached process group (POSIX).
      const nodeArgs = buildSandboxNodeArgs(scriptPath);
      const child = spawn(process.execPath, nodeArgs, {
        stdio: ["ignore", "pipe", "pipe"],
        env: Object.create(null),
        detached: process.platform !== "win32",
      });

      const pid = child.pid ?? 0;
      const pgid = process.platform !== "win32" && pid > 0 ? pid : null;

      if (!pid) {
        removeTempDirSyncSafe(tempDir);
        resolve({
          success: false,
          stdout: [],
          returnValue: "",
          durationMs: Date.now() - start,
          error: "沙箱子进程启动失败（未分配有效 PID）。",
        });
        return;
      }

      const entry: ActiveSandboxEntry = {
        sandboxId,
        child,
        pid,
        pgid,
        tempDir,
        controller: internalController,
        startedAt: start,
        terminated: false,
      };
      activeSandboxes.set(sandboxId, entry);

      const forceTerminateEntry = (sig: "SIGTERM" | "SIGKILL") => {
        if (childClosed && !isProcessOrGroupAlive(entry.pid, entry.pgid)) return;
        entry.terminated = true;
        terminateProcessGroup(entry.pid, entry.pgid, sig);
      };

      const onExternalAbort = () => {
        internalController.abort();
      };
      if (signal) {
        signal.addEventListener("abort", onExternalAbort, { once: true });
      }

      const onInternalAbort = () => {
        forceTerminateEntry("SIGKILL");
        safeResolve({
          success: false,
          stdout: [],
          returnValue: "",
          durationMs: Date.now() - start,
          error: shuttingDown
            ? "服务正在关闭，沙箱子进程已终止。"
            : "沙箱子进程已被用户主动取消强杀。",
        });
      };
      internalController.signal.addEventListener("abort", onInternalAbort, { once: true });

      const cleanupResources = () => {
        if (cleaned) return;
        cleaned = true;

        if (executionTimer) clearTimeout(executionTimer);
        if (escalateTimer) clearTimeout(escalateTimer);

        if (signal) {
          signal.removeEventListener("abort", onExternalAbort);
        }
        internalController.signal.removeEventListener("abort", onInternalAbort);

        activeSandboxes.delete(sandboxId);

        if (!childClosed) {
          forceTerminateEntry("SIGKILL");
        }
        removeTempDirSyncSafe(tempDir);
      };

      const safeResolve = (res: SandboxExecutionResult) => {
        if (resolved) return;
        resolved = true;
        cleanupResources();
        resolve(res);
      };

      // If shutdown or abort happened right around spawn, kill immediately
      if (shuttingDown || signal?.aborted) {
        forceTerminateEntry("SIGKILL");
        safeResolve({
          success: false,
          stdout: [],
          returnValue: "",
          durationMs: Date.now() - start,
          error: shuttingDown
            ? "服务正在关闭，沙箱子进程已终止。"
            : "沙箱子进程已被用户主动取消强杀。",
        });
        return;
      }

      const stdoutChunks: Buffer[] = [];
      let stdoutBytes = 0;
      const stderrChunks: Buffer[] = [];
      let stderrBytes = 0;

      child.stdout?.on("data", (chunk: Buffer) => {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        stdoutBytes += buf.byteLength;
        if (stdoutBytes > MAX_STDOUT_BYTES) {
          child.stdout?.destroy();
          child.stderr?.destroy();
          forceTerminateEntry("SIGKILL");
          safeResolve({
            success: false,
            stdout: [],
            returnValue: "",
            durationMs: Date.now() - start,
            error: `沙箱标准输出 (stdout) 超出最大缓冲区限制（${MAX_STDOUT_BYTES} 字节），已安全终止。`,
          });
          return;
        }
        stdoutChunks.push(buf);
      });

      child.stderr?.on("data", (chunk: Buffer) => {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        stderrBytes += buf.byteLength;
        if (stderrBytes > MAX_STDERR_BYTES) {
          child.stdout?.destroy();
          child.stderr?.destroy();
          forceTerminateEntry("SIGKILL");
          safeResolve({
            success: false,
            stdout: [],
            returnValue: "",
            durationMs: Date.now() - start,
            error: `沙箱标准错误 (stderr) 超出最大缓冲区限制（${MAX_STDERR_BYTES} 字节），已安全终止。`,
          });
          return;
        }
        stderrChunks.push(buf);
      });

      executionTimer = setTimeout(() => {
        forceTerminateEntry("SIGTERM");
        escalateTimer = setTimeout(() => {
          forceTerminateEntry("SIGKILL");
        }, 120);
        safeResolve({
          success: false,
          stdout: [],
          returnValue: "",
          durationMs: Date.now() - start,
          error: `脚本执行超时（超过 ${EXECUTION_TIMEOUT_MS}ms）。`,
        });
      }, EXECUTION_TIMEOUT_MS);

      child.on("close", (codeSign) => {
        childClosed = true;
        // Ensure temp dir cleanup after child exits even if kill happened slightly before close
        removeTempDirSyncSafe(tempDir);

        const durationMs = Date.now() - start;
        const stdoutData = Buffer.concat(stdoutChunks).toString("utf-8");
        const stderrData = Buffer.concat(stderrChunks).toString("utf-8");

        if (codeSign !== 0 && !stdoutData) {
          safeResolve({
            success: false,
            stdout: [],
            returnValue: "",
            durationMs,
            error: stderrData.trim().slice(0, 1000) || `沙箱进程异常退出（退出码：${codeSign}）。`,
          });
          return;
        }

        try {
          const parsed = JSON.parse(stdoutData.trim());
          const returnValue = String(parsed.returnValue ?? "").slice(0, MAX_OUTPUT_CHARS);
          safeResolve({
            success: Boolean(parsed.success),
            stdout: Array.isArray(parsed.stdout) ? parsed.stdout.map(String) : [],
            returnValue,
            durationMs,
            error: parsed.error ? String(parsed.error) : undefined,
          });
        } catch {
          safeResolve({
            success: false,
            stdout: [],
            returnValue: "",
            durationMs,
            error: stderrData.trim().slice(0, 1000) || "沙箱返回了无法解析的响应数据。",
          });
        }
      });

      child.on("error", (err) => {
        childClosed = true;
        safeResolve({
          success: false,
          stdout: [],
          returnValue: "",
          durationMs: Date.now() - start,
          error: err.message,
        });
      });
    });
  } catch (err) {
    removeTempDirSyncSafe(tempDir);
    return {
      success: false,
      stdout: [],
      returnValue: "",
      durationMs: Date.now() - start,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}
