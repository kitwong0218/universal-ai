import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export type SandboxRuntime = "docker" | "node_permission";

export interface SandboxExecutionResult {
  success: boolean;
  stdout: string[];
  returnValue: string;
  durationMs: number;
  error?: string;
}

export interface ActiveSandboxEntry {
  sandboxId: string;
  runtime: SandboxRuntime;
  child: ChildProcess;
  pid: number;
  pgid: number | null;
  tempDir: string;
  containerName?: string;
  dockerBin?: string;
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

export const DEFAULT_SANDBOX_DOCKER_IMAGE = "universal-ai-sandbox:latest";
export const DEFAULT_SANDBOX_DOCKER_CPUS = "0.5";
export const DEFAULT_SANDBOX_DOCKER_MEMORY = "128m";
export const DEFAULT_SANDBOX_DOCKER_PIDS_LIMIT = 32;
export const DEFAULT_SANDBOX_SECCOMP_PROFILE = path.resolve(
  process.cwd(),
  "deploy",
  "sandbox",
  "seccomp-profile.json"
);

export const activeSandboxes = new Map<string, ActiveSandboxEntry>();

let shuttingDown = false;
let shutdownPromise: Promise<void> | null = null;
let signalHooksInstalled = false;
let autoExitOnSignal = true;
let warnedDevNodePermissionDefault = false;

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

export function resolveSandboxRuntime(options?: {
  runtimeEnv?: string;
  isProduction?: boolean;
}): SandboxRuntime {
  const raw = (options?.runtimeEnv ?? process.env.SANDBOX_RUNTIME ?? "").trim().toLowerCase();
  const isProduction = options?.isProduction ?? process.env.NODE_ENV === "production";

  if (raw === "docker") {
    return "docker";
  }

  if (raw === "node_permission") {
    if (isProduction) {
      throw new Error(
        "SANDBOX_DOCKER_REQUIRED: 生产环境禁止将 SANDBOX_RUNTIME 降级为 node_permission，必须使用 Docker / cgroups v2 / seccomp 容器隔离（fail-closed）。"
      );
    }
    return "node_permission";
  }

  if (raw !== "") {
    throw new Error(
      `SANDBOX_RUNTIME_INVALID: 不支持的 SANDBOX_RUNTIME="${raw}"（仅允许 "docker" 或非生产环境 "node_permission"，已 fail-closed）。`
    );
  }

  if (isProduction) {
    return "docker";
  }

  if (!warnedDevNodePermissionDefault) {
    warnedDevNodePermissionDefault = true;
    console.warn(
      "[sandbox] 非生产环境未显式设置 SANDBOX_RUNTIME，默认使用第一层 Node.js --permission + VM 隔离；生产环境默认强制 Docker 容器隔离。"
    );
  }
  return "node_permission";
}

export interface DockerSandboxConfig {
  dockerBin: string;
  image: string;
  seccompProfilePath: string;
  cpus: string;
  memory: string;
  pidsLimit: number;
}

export interface DockerSandboxConfigOverrides {
  dockerBin?: string;
  image?: string;
  seccompProfilePath?: string;
  cpus?: string;
  memory?: string;
  pidsLimit?: number | string;
}

const SAFE_CONTAINER_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{1,62}$/;
const SAFE_DOCKER_IMAGE_RE = /^[a-zA-Z0-9][a-zA-Z0-9._\/:@-]{0,254}$/;
const SAFE_CPUS_RE = /^\d+(?:\.\d+)?$/;
const SAFE_MEMORY_RE = /^\d+[kmgKMG]?$/;

export function getDockerSandboxConfig(
  overrides?: DockerSandboxConfigOverrides
): DockerSandboxConfig {
  const dockerBin = (overrides?.dockerBin ?? process.env.SANDBOX_DOCKER_BIN ?? "docker").trim();
  if (!dockerBin || dockerBin.startsWith("-") || /[\0\r\n]/.test(dockerBin)) {
    throw new Error("SANDBOX_DOCKER_CONFIG_INVALID: SANDBOX_DOCKER_BIN 配置非法（fail-closed）。");
  }

  const image = (
    overrides?.image ??
    process.env.SANDBOX_DOCKER_IMAGE ??
    DEFAULT_SANDBOX_DOCKER_IMAGE
  ).trim();
  if (!SAFE_DOCKER_IMAGE_RE.test(image)) {
    throw new Error(
      `SANDBOX_DOCKER_CONFIG_INVALID: SANDBOX_DOCKER_IMAGE="${image}" 包含非法字符（fail-closed）。`
    );
  }

  const rawSeccomp = (
    overrides?.seccompProfilePath ??
    process.env.SANDBOX_SECCOMP_PROFILE ??
    DEFAULT_SANDBOX_SECCOMP_PROFILE
  ).trim();
  if (!rawSeccomp || /[,\r\n\0]/.test(rawSeccomp)) {
    throw new Error(
      "SANDBOX_SECCOMP_INVALID: SANDBOX_SECCOMP_PROFILE 路径为空或包含非法分隔符（逗号或控制字符），已 fail-closed。"
    );
  }
  const seccompProfilePath = path.resolve(rawSeccomp);
  if (/[,\r\n\0]/.test(seccompProfilePath)) {
    throw new Error(
      "SANDBOX_SECCOMP_INVALID: 解析后的 seccomp 路径包含非法分隔符，已 fail-closed。"
    );
  }

  const cpus = (overrides?.cpus ?? process.env.SANDBOX_DOCKER_CPUS ?? DEFAULT_SANDBOX_DOCKER_CPUS).trim();
  const cpusNum = Number(cpus);
  if (!SAFE_CPUS_RE.test(cpus) || !Number.isFinite(cpusNum) || cpusNum <= 0 || cpusNum > 4) {
    throw new Error(
      `SANDBOX_DOCKER_CONFIG_INVALID: SANDBOX_DOCKER_CPUS="${cpus}" 超出安全范围 (0 < cpus <= 4)。`
    );
  }

  const memory = (
    overrides?.memory ??
    process.env.SANDBOX_DOCKER_MEMORY ??
    DEFAULT_SANDBOX_DOCKER_MEMORY
  ).trim();
  if (!SAFE_MEMORY_RE.test(memory)) {
    throw new Error(
      `SANDBOX_DOCKER_CONFIG_INVALID: SANDBOX_DOCKER_MEMORY="${memory}" 格式非法。`
    );
  }

  const rawPids =
    overrides?.pidsLimit ??
    process.env.SANDBOX_DOCKER_PIDS_LIMIT ??
    DEFAULT_SANDBOX_DOCKER_PIDS_LIMIT;
  const pidsLimit = Number(rawPids);
  if (!Number.isInteger(pidsLimit) || pidsLimit < 8 || pidsLimit > 256) {
    throw new Error(
      `SANDBOX_DOCKER_CONFIG_INVALID: SANDBOX_DOCKER_PIDS_LIMIT="${String(rawPids)}" 必须为 8..256 的整数。`
    );
  }

  return {
    dockerBin,
    image,
    seccompProfilePath,
    cpus,
    memory,
    pidsLimit,
  };
}

export function validateSeccompProfileFile(seccompProfilePath: string): void {
  if (!seccompProfilePath || /[,\r\n\0]/.test(seccompProfilePath)) {
    throw new Error("SANDBOX_SECCOMP_INVALID: seccomp profile 路径非法。");
  }
  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(seccompProfilePath);
  } catch (err) {
    throw new Error(
      `SANDBOX_DOCKER_UNAVAILABLE: seccomp 配置文件不可读取 (${seccompProfilePath}): ${
        err instanceof Error ? err.message : String(err)
      }`
    );
  }
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new Error(
      `SANDBOX_SECCOMP_INVALID: seccomp 配置文件必须为普通文件（禁止符号链接）: ${seccompProfilePath}`
    );
  }
  let parsed: any;
  try {
    parsed = JSON.parse(fs.readFileSync(seccompProfilePath, "utf-8"));
  } catch (err) {
    throw new Error(
      `SANDBOX_SECCOMP_INVALID: seccomp 配置文件 JSON 解析失败: ${
        err instanceof Error ? err.message : String(err)
      }`
    );
  }
  if (
    !parsed ||
    typeof parsed !== "object" ||
    parsed.defaultAction !== "SCMP_ACT_ERRNO" ||
    !Array.isArray(parsed.syscalls) ||
    parsed.syscalls.length === 0
  ) {
    throw new Error(
      "SANDBOX_SECCOMP_INVALID: seccomp 配置必须采用 SCMP_ACT_ERRNO 默认拒绝白名单模型且包含有效 syscalls 规则。"
    );
  }
}

export interface DockerRunArgsInput {
  containerName: string;
  image: string;
  seccompProfilePath: string;
  cpus: string;
  memory: string;
  pidsLimit: number;
  validateSeccompExists?: boolean;
}

export function buildDockerRunArgs(input: DockerRunArgsInput): string[] {
  if (!SAFE_CONTAINER_NAME_RE.test(input.containerName)) {
    throw new Error(
      `SANDBOX_DOCKER_CONFIG_INVALID: 容器名称 "${input.containerName}" 非法。`
    );
  }
  if (!SAFE_DOCKER_IMAGE_RE.test(input.image)) {
    throw new Error(`SANDBOX_DOCKER_CONFIG_INVALID: 镜像名称 "${input.image}" 非法。`);
  }
  if (!input.seccompProfilePath || /[,\r\n\0]/.test(input.seccompProfilePath)) {
    throw new Error("SANDBOX_SECCOMP_INVALID: seccomp 路径包含非法字符（fail-closed）。");
  }
  if (input.validateSeccompExists !== false) {
    validateSeccompProfileFile(input.seccompProfilePath);
  }
  const cpusNum = Number(input.cpus);
  if (!SAFE_CPUS_RE.test(input.cpus) || !Number.isFinite(cpusNum) || cpusNum <= 0 || cpusNum > 4) {
    throw new Error(`SANDBOX_DOCKER_CONFIG_INVALID: cpus="${input.cpus}" 非法。`);
  }
  if (!SAFE_MEMORY_RE.test(input.memory)) {
    throw new Error(`SANDBOX_DOCKER_CONFIG_INVALID: memory="${input.memory}" 非法。`);
  }
  if (!Number.isInteger(input.pidsLimit) || input.pidsLimit < 8 || input.pidsLimit > 256) {
    throw new Error(`SANDBOX_DOCKER_CONFIG_INVALID: pidsLimit=${input.pidsLimit} 非法。`);
  }

  return [
    "run",
    "--rm",
    "--init",
    "-i",
    "--name",
    input.containerName,
    "--label",
    "uai.sandbox.managed=true",
    "--read-only",
    "--network=none",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
    "--security-opt",
    `seccomp=${input.seccompProfilePath}`,
    "--user=65532:65532",
    `--cpus=${input.cpus}`,
    `--memory=${input.memory}`,
    `--memory-swap=${input.memory}`,
    `--pids-limit=${String(input.pidsLimit)}`,
    "--ulimit",
    "nofile=64:64",
    "--ulimit",
    "fsize=0:0",
    input.image,
  ];
}

const SAFE_DOCKER_CLIENT_ENV_KEYS = [
  "PATH",
  "HOME",
  "TMPDIR",
  "TEMP",
  "TMP",
  "DOCKER_HOST",
  "DOCKER_CONTEXT",
  "DOCKER_CONFIG",
  "DOCKER_TLS_VERIFY",
  "DOCKER_CERT_PATH",
  "XDG_RUNTIME_DIR",
];

export function buildDockerClientEnv(): NodeJS.ProcessEnv {
  const env: Record<string, string> = Object.create(null);
  for (const key of SAFE_DOCKER_CLIENT_ENV_KEYS) {
    const val = process.env[key];
    if (typeof val === "string" && val.length > 0) {
      env[key] = val;
    }
  }
  return env as NodeJS.ProcessEnv;
}

export interface DockerProbeResult {
  ok: boolean;
  error?: string;
  imageId?: string;
  config?: DockerSandboxConfig;
}

export function probeDockerSandbox(overrides?: DockerSandboxConfigOverrides): DockerProbeResult {
  let cfg: DockerSandboxConfig;
  try {
    cfg = getDockerSandboxConfig(overrides);
    validateSeccompProfileFile(cfg.seccompProfilePath);
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }

  const clientEnv = buildDockerClientEnv();

  let versionProbe: ReturnType<typeof spawnSync>;
  try {
    versionProbe = spawnSync(cfg.dockerBin, ["--version"], {
      env: clientEnv,
      timeout: 1500,
      encoding: "utf-8",
    });
  } catch (err) {
    return {
      ok: false,
      error: `SANDBOX_DOCKER_UNAVAILABLE: Docker CLI (${cfg.dockerBin}) 无法执行（fail-closed）：${
        err instanceof Error ? err.message : String(err)
      }`,
      config: cfg,
    };
  }

  if (versionProbe.error || versionProbe.status !== 0) {
    return {
      ok: false,
      error: `SANDBOX_DOCKER_UNAVAILABLE: 未检测到可用 Docker CLI (${cfg.dockerBin})，已按安全策略拒绝执行（fail-closed）：${
        versionProbe.error?.message || String(versionProbe.stderr || "").trim() || `exit=${versionProbe.status}`
      }`,
      config: cfg,
    };
  }

  let inspectProbe: ReturnType<typeof spawnSync>;
  try {
    inspectProbe = spawnSync(
      cfg.dockerBin,
      ["image", "inspect", cfg.image, "--format", "{{.Id}}"],
      {
        env: clientEnv,
        timeout: 2000,
        encoding: "utf-8",
      }
    );
  } catch (err) {
    return {
      ok: false,
      error: `SANDBOX_DOCKER_UNAVAILABLE: 无法探测 Docker daemon 或沙箱镜像 ${cfg.image}（fail-closed）：${
        err instanceof Error ? err.message : String(err)
      }`,
      config: cfg,
    };
  }

  const imageId = String(inspectProbe.stdout || "").trim();
  if (inspectProbe.error || inspectProbe.status !== 0 || !imageId) {
    const detail =
      inspectProbe.error?.message ||
      String(inspectProbe.stderr || "").trim() ||
      `exit=${inspectProbe.status}`;
    return {
      ok: false,
      error: `SANDBOX_DOCKER_UNAVAILABLE: Docker daemon 不可达或本地缺少受控沙箱镜像 "${cfg.image}"，已拒绝执行（fail-closed）：${detail}`,
      config: cfg,
    };
  }

  return {
    ok: true,
    imageId,
    config: cfg,
  };
}

export interface DockerContainerCleanupResult {
  ok: boolean;
  containerName: string;
  attempts: number;
  removedByDaemon: boolean;
  stillExists: boolean;
  error?: string;
}

export interface DockerContainerCleanupOptions {
  maxAttempts?: number;
  totalTimeoutMs?: number;
  perAttemptTimeoutMs?: number;
  retryDelayMs?: number;
  lateCreationRecheckMs?: number;
}

interface BoundedDockerCmdResult {
  status: number | null;
  timedOut: boolean;
  stdout: string;
  stderr: string;
  error?: string;
}

function isDockerNoSuchContainerOutput(stderr: string, stdout = ""): boolean {
  return /(?:no such container|could not find|not found|no such object)/i.test(
    `${stderr}\n${stdout}`
  );
}

function isDockerRemovalInProgressOutput(stderr: string): boolean {
  return /(?:removal of container .* is already in progress|already in progress|is being removed)/i.test(
    stderr
  );
}

function sleepMs(ms: number): Promise<void> {
  if (ms <= 0) return Promise.resolve();
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function runDockerCommandBounded(
  dockerBin: string,
  args: string[],
  timeoutMs: number
): Promise<BoundedDockerCmdResult> {
  return await new Promise<BoundedDockerCmdResult>((resolve) => {
    let settled = false;
    let proc: ChildProcess | undefined;
    let stdoutBytes = 0;
    let stderrBytes = 0;
    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];

    const finish = (res: BoundedDockerCmdResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(res);
    };

    const timer = setTimeout(() => {
      if (proc?.pid) {
        terminateProcessGroup(proc.pid, process.platform !== "win32" ? proc.pid : null, "SIGKILL");
      } else {
        try {
          proc?.kill("SIGKILL");
        } catch {}
      }
      finish({
        status: null,
        timedOut: true,
        stdout: Buffer.concat(stdoutChunks).toString("utf-8"),
        stderr: Buffer.concat(stderrChunks).toString("utf-8"),
        error: `Docker 清理命令 (${args[0] || "cmd"}) 超时（>${timeoutMs}ms）`,
      });
    }, Math.max(50, timeoutMs));

    try {
      proc = spawn(dockerBin, args, {
        env: buildDockerClientEnv(),
        stdio: ["ignore", "pipe", "pipe"],
        detached: process.platform !== "win32",
      });
      proc.stdout?.on("data", (chunk: Buffer) => {
        if (stdoutBytes >= 4096) return;
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        stdoutBytes += buf.byteLength;
        stdoutChunks.push(buf);
      });
      proc.stderr?.on("data", (chunk: Buffer) => {
        if (stderrBytes >= 4096) return;
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        stderrBytes += buf.byteLength;
        stderrChunks.push(buf);
      });
      proc.once("close", (code) => {
        finish({
          status: code,
          timedOut: false,
          stdout: Buffer.concat(stdoutChunks).toString("utf-8"),
          stderr: Buffer.concat(stderrChunks).toString("utf-8"),
        });
      });
      proc.once("error", (err) => {
        finish({
          status: null,
          timedOut: false,
          stdout: Buffer.concat(stdoutChunks).toString("utf-8"),
          stderr: Buffer.concat(stderrChunks).toString("utf-8"),
          error: err.message,
        });
      });
    } catch (err) {
      finish({
        status: null,
        timedOut: false,
        stdout: "",
        stderr: "",
        error: err instanceof Error ? err.message : String(err),
      });
    }
  });
}

/**
 * Ensures a managed sandbox container is genuinely absent from Docker daemon.
 * Never relies on `--rm` alone: verifies with `docker container inspect`, runs bounded
 * `docker rm -f` retries on active/exited/removing containers, and optionally re-probes
 * after an early CLI kill to catch daemon-side container creation races.
 */
export async function ensureDockerContainerRemoved(
  dockerBin: string,
  containerName?: string,
  options?: DockerContainerCleanupOptions
): Promise<DockerContainerCleanupResult> {
  if (!dockerBin || !containerName || !SAFE_CONTAINER_NAME_RE.test(containerName)) {
    return {
      ok: false,
      containerName: containerName || "",
      attempts: 0,
      removedByDaemon: false,
      stillExists: false,
      error: "SANDBOX_CONTAINER_CLEANUP_FAILED: Docker CLI 或容器名称非法。",
    };
  }

  const maxAttempts = Math.max(1, options?.maxAttempts ?? 5);
  const totalTimeoutMs = Math.max(200, options?.totalTimeoutMs ?? 2500);
  const perAttemptTimeoutMs = Math.max(120, options?.perAttemptTimeoutMs ?? 700);
  const retryDelayMs = Math.max(20, options?.retryDelayMs ?? 70);
  const lateCreationRecheckMs = Math.max(0, options?.lateCreationRecheckMs ?? 0);

  const deadline = Date.now() + totalTimeoutMs;
  let attempts = 0;
  let recheckedAfterMissing = false;
  let lastError = "";
  let lastSeenPresent = false;

  while (attempts < maxAttempts && Date.now() < deadline) {
    attempts += 1;
    const remaining = Math.max(50, deadline - Date.now());
    const inspectTimeout = Math.min(perAttemptTimeoutMs, remaining);

    const inspectRes = await runDockerCommandBounded(
      dockerBin,
      ["container", "inspect", "--format", "{{.State.Status}}", containerName],
      inspectTimeout
    );

    const missingConfirmed =
      inspectRes.status !== null &&
      inspectRes.status !== 0 &&
      !inspectRes.timedOut &&
      !inspectRes.error &&
      isDockerNoSuchContainerOutput(inspectRes.stderr, inspectRes.stdout);

    if (missingConfirmed) {
      lastSeenPresent = false;
      if (
        lateCreationRecheckMs > 0 &&
        !recheckedAfterMissing &&
        attempts < maxAttempts &&
        deadline - Date.now() > 40
      ) {
        recheckedAfterMissing = true;
        await sleepMs(Math.min(lateCreationRecheckMs, Math.max(0, deadline - Date.now())));
        continue;
      }
      return {
        ok: true,
        containerName,
        attempts,
        removedByDaemon: true,
        stillExists: false,
      };
    }

    if (inspectRes.status === 0) {
      lastSeenPresent = true;
      const containerStatus = inspectRes.stdout.trim().toLowerCase();
      if (containerStatus === "removing") {
        lastError = `容器 ${containerName} 正在移除中 (status=removing)`;
        const waitLeft = deadline - Date.now();
        if (attempts < maxAttempts && waitLeft > 20) {
          await sleepMs(Math.min(retryDelayMs, waitLeft));
        }
        continue;
      }
    } else {
      lastSeenPresent = true;
      lastError =
        inspectRes.error ||
        inspectRes.stderr.trim() ||
        `docker container inspect 异常 (exit=${inspectRes.status})`;
    }

    const rmRemaining = deadline - Date.now();
    if (rmRemaining <= 40) break;

    const rmRes = await runDockerCommandBounded(
      dockerBin,
      ["rm", "-f", containerName],
      Math.min(perAttemptTimeoutMs, rmRemaining)
    );

    if (rmRes.status === 0) {
      lastError = "";
      continue;
    }

    if (
      rmRes.status !== null &&
      !rmRes.timedOut &&
      !rmRes.error &&
      isDockerNoSuchContainerOutput(rmRes.stderr, rmRes.stdout)
    ) {
      lastSeenPresent = false;
      lastError = "";
      if (
        lateCreationRecheckMs > 0 &&
        !recheckedAfterMissing &&
        attempts < maxAttempts &&
        deadline - Date.now() > 40
      ) {
        recheckedAfterMissing = true;
        await sleepMs(Math.min(lateCreationRecheckMs, Math.max(0, deadline - Date.now())));
      }
      continue;
    }

    lastSeenPresent = true;
    if (isDockerRemovalInProgressOutput(rmRes.stderr)) {
      lastError = `容器 ${containerName} 移除正在进行中`;
    } else {
      lastError =
        rmRes.error ||
        rmRes.stderr.trim() ||
        `docker rm -f 失败 (exit=${rmRes.status})`;
    }

    const afterRmRemaining = deadline - Date.now();
    if (attempts < maxAttempts && afterRmRemaining > 20) {
      await sleepMs(Math.min(retryDelayMs, afterRmRemaining));
    }
  }

  // Final bounded verification if deadline still allows or if last action was rm -f without re-inspect
  if (!lastError && deadline - Date.now() >= 50) {
    attempts += 1;
    const finalInspect = await runDockerCommandBounded(
      dockerBin,
      ["container", "inspect", "--format", "{{.State.Status}}", containerName],
      Math.min(perAttemptTimeoutMs, Math.max(50, deadline - Date.now()))
    );
    if (
      finalInspect.status !== null &&
      finalInspect.status !== 0 &&
      !finalInspect.timedOut &&
      !finalInspect.error &&
      isDockerNoSuchContainerOutput(finalInspect.stderr, finalInspect.stdout)
    ) {
      return {
        ok: true,
        containerName,
        attempts,
        removedByDaemon: true,
        stillExists: false,
      };
    }
    lastSeenPresent = true;
    lastError =
      finalInspect.error ||
      finalInspect.stderr.trim() ||
      (finalInspect.status === 0
        ? `容器仍存在 (status=${finalInspect.stdout.trim() || "unknown"})`
        : `docker container inspect 异常 (exit=${finalInspect.status})`);
  }

  return {
    ok: false,
    containerName,
    attempts,
    removedByDaemon: false,
    stillExists: lastSeenPresent,
    error: `SANDBOX_CONTAINER_CLEANUP_FAILED: 容器 ${containerName} 清理验证失败（尝试 ${attempts} 次）：${
      lastError || `超出清理总预算 (${totalTimeoutMs}ms)`
    }`,
  };
}

export function forceRemoveDockerContainer(dockerBin: string, containerName?: string): void {
  if (!dockerBin || !containerName || !SAFE_CONTAINER_NAME_RE.test(containerName)) return;
  try {
    spawnSync(dockerBin, ["rm", "-f", containerName], {
      env: buildDockerClientEnv(),
      timeout: 2500,
      stdio: "ignore",
    });
  } catch {
    // Best-effort sync cleanup
  }
}

export async function forceRemoveDockerContainerAsync(
  dockerBin: string,
  containerName?: string,
  timeoutMs = 1200
): Promise<DockerContainerCleanupResult> {
  return await ensureDockerContainerRemoved(dockerBin, containerName, {
    totalTimeoutMs: timeoutMs,
    perAttemptTimeoutMs: Math.min(700, Math.max(150, timeoutMs)),
    maxAttempts: 4,
    retryDelayMs: 60,
  });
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

export interface SandboxNodeArgsOptions {
  permissionFlag?: string | null;
  isProduction?: boolean;
  allowUnprivilegedDev?: boolean;
}

export function isSandboxPermissionAvailable(): boolean {
  return detectNodePermissionFlag() !== null;
}

export function buildSandboxNodeArgs(
  scriptPath: string,
  options?: SandboxNodeArgsOptions
): string[] {
  const permFlag =
    options && "permissionFlag" in options
      ? options.permissionFlag ?? null
      : detectNodePermissionFlag();
  const isProduction = options?.isProduction ?? process.env.NODE_ENV === "production";
  const allowUnprivilegedDev =
    options?.allowUnprivilegedDev ?? process.env.ALLOW_UNPRIVILEGED_SANDBOX_DEV === "1";

  const hardeningFlags = [
    "--disallow-code-generation-from-strings",
    "--max-old-space-size=128",
  ];

  if (permFlag) {
    // Node.js splits --allow-fs-read values on commas; fail closed on commas/control chars while allowing spaces.
    if (/[,\n\r\0]/.test(scriptPath)) {
      throw new Error(
        "SANDBOX_PATH_INVALID: 沙箱脚本路径包含非法分隔符（逗号或控制字符），已按安全策略拒绝执行（fail-closed）。"
      );
    }
    return [
      permFlag,
      `--allow-fs-read=${scriptPath}`,
      ...hardeningFlags,
      scriptPath,
    ];
  }

  // Fail-closed: never silently degrade to an unprivileged sandbox child process.
  if (isProduction || !allowUnprivilegedDev) {
    throw new Error(
      "SANDBOX_ISOLATION_UNAVAILABLE: 当前 Node.js 运行时不支持 --permission / --experimental-permission 权限隔离模式，已按安全策略拒绝执行（fail-closed）。"
    );
  }

  console.warn(
    "[sandbox-warning] ALLOW_UNPRIVILEGED_SANDBOX_DEV=1 已启用：当前非生产环境未检测到 Node 权限模式，仅保留代码生成禁令与 VM 隔离。"
  );
  return [...hardeningFlags, scriptPath];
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
 * 2. Sends SIGTERM to every active sandbox process group.
 * 3. Waits up to graceWaitMs for clean exit; force-kills (SIGKILL) any survivors.
 * 4. Removes any active Docker containers and cleans up every temporary directory safely.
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

    // Step 4: Force-remove any Docker containers associated with running entries
    const dockerEntries = entries.filter(
      (entry) => entry.runtime === "docker" && entry.dockerBin && entry.containerName
    );
    if (dockerEntries.length > 0) {
      const cleanupResults = await Promise.allSettled(
        dockerEntries.map((entry) =>
          ensureDockerContainerRemoved(entry.dockerBin!, entry.containerName, {
            totalTimeoutMs: 1400,
            perAttemptTimeoutMs: 550,
            maxAttempts: 4,
            retryDelayMs: 60,
            lateCreationRecheckMs: 80,
          })
        )
      );
      for (const r of cleanupResults) {
        if (r.status === "fulfilled" && !r.value.ok) {
          console.error("[sandbox-cleanup-error]", r.value.error);
        } else if (r.status === "rejected") {
          console.error("[sandbox-cleanup-error]", r.reason);
        }
      }
    }

    // Step 5: Abort controllers, deregister entries, and remove temp dirs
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

configureSandboxShutdownHooks();

function buildNodePermissionRunnerScript(code: string): string {
  const serializedUserCode = JSON.stringify(code);
  return `
"use strict";
const __vm = require("node:vm");
const { isPromise: __isPromise } = require("node:util").types;
const __stdoutWrite = process.stdout.write.bind(process.stdout);
const __stderrWrite = process.stderr.write.bind(process.stderr);
const __hostPromiseThen = Promise.prototype.then;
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

const __sandboxEnv = Object.create(null);

const __ctx = __vm.createContext(__sandboxEnv, {
  name: "universal-ai-sandbox",
  codeGeneration: { strings: false, wasm: false },
});

const __vmBootstrap = __vm.runInContext(\`
  "use strict";
  (function() {
    const _defineProperty = Object.defineProperty;
    const _freeze = Object.freeze;
    const _getProto = Object.getPrototypeOf;
    const _objToString = Object.prototype.toString;
    const _jsonStringify = JSON.stringify;
    const _arrPush = Array.prototype.push;
    const _arrMap = Array.prototype.map;
    const _arrJoin = Array.prototype.join;
    const _str = String;
    const _logs = [];

    const _formatOne = (a) => {
      if (a === undefined) return "undefined";
      if (a === null) return "null";
      if (typeof a === "string") return a;
      try {
        const s = _jsonStringify(a, null, 2);
        return s === undefined ? _str(a) : s;
      } catch {
        try { return _objToString.call(a); } catch { return "[Unserializable]"; }
      }
    };

    const _pushLog = (prefix, args) => {
      if (_logs.length >= 80) return;
      let formatted = "";
      try {
        formatted = _arrJoin.call(_arrMap.call(args, _formatOne), " ");
      } catch {
        formatted = "[Log serialization error]";
      }
      _arrPush.call(_logs, prefix + formatted);
    };

    const _console = _freeze({
      log: function() { _pushLog("", arguments); },
      info: function() { _pushLog("[INFO] ", arguments); },
      warn: function() { _pushLog("[WARN] ", arguments); },
      error: function() { _pushLog("[ERROR] ", arguments); },
    });

    _defineProperty(globalThis, "console", {
      value: _console,
      writable: false,
      configurable: false,
      enumerable: true,
    });
    _defineProperty(globalThis, "globalThis", {
      value: globalThis,
      writable: false,
      configurable: false,
      enumerable: false,
    });

    const _nativeFunctionProto = Function.prototype;
    const _blockedFn = function() {
      throw new Error("Dynamic code generation via Function constructor is disabled in sandbox.");
    };
    try {
      _defineProperty(_blockedFn, "prototype", {
        value: _nativeFunctionProto,
        writable: false,
        configurable: false,
        enumerable: false,
      });
    } catch {}
    _freeze(_blockedFn);

    try {
      const _asyncFnProto = _getProto(async function() {});
      if (_asyncFnProto) {
        _defineProperty(_asyncFnProto, "constructor", { value: _blockedFn, writable: false, configurable: false });
        _freeze(_asyncFnProto);
      }
      const _genFnProto = _getProto(function*() {});
      if (_genFnProto) {
        _defineProperty(_genFnProto, "constructor", { value: _blockedFn, writable: false, configurable: false });
        _freeze(_genFnProto);
      }
      const _asyncGenFnProto = _getProto(async function*() {});
      if (_asyncGenFnProto) {
        _defineProperty(_asyncGenFnProto, "constructor", { value: _blockedFn, writable: false, configurable: false });
        _freeze(_asyncGenFnProto);
      }
      _defineProperty(_nativeFunctionProto, "constructor", { value: _blockedFn, writable: false, configurable: false });
    } catch {}

    _defineProperty(globalThis, "Function", { value: _blockedFn, writable: false, configurable: false });

    try { _freeze(Object.prototype); } catch {}
    try { _freeze(Array.prototype); } catch {}
    try { _freeze(String.prototype); } catch {}
    try { _freeze(Number.prototype); } catch {}
    try { _freeze(Boolean.prototype); } catch {}
    try { _freeze(_nativeFunctionProto); } catch {}
    try { _freeze(Promise.prototype); } catch {}
    try { _freeze(Promise); } catch {}
    try { _freeze(RegExp.prototype); } catch {}
    try { _freeze(Date.prototype); } catch {}
    try { _freeze(Map.prototype); } catch {}
    try { _freeze(Set.prototype); } catch {}
    try { _freeze(JSON); } catch {}

    const _serializeValue = (res) => {
      if (res === undefined) return "";
      try {
        return typeof res === "string" ? res : (_jsonStringify(res, null, 2) ?? _str(res));
      } catch {
        try { return _str(res); } catch { return "[Unserializable]"; }
      }
    };

    const _extractError = (err) => {
      try {
        return err && err.message ? _str(err.message) : _str(err);
      } catch {
        return "Unknown sandbox error";
      }
    };

    return _freeze({
      serializeSuccess: (res) => _jsonStringify({
        success: true,
        stdout: _logs,
        returnValue: _serializeValue(res),
      }),
      serializeError: (err) => _jsonStringify({
        success: false,
        stdout: _logs,
        error: _extractError(err),
      }),
    });
  })()
\`, __ctx);

const __userCode = ${serializedUserCode};
const __wrappedScript = "(async function() {\\n" + __userCode + "\\n})()";

const __writeEnvelope = (ok, valOrErr) => {
  try {
    const raw = ok ? __vmBootstrap.serializeSuccess(valOrErr) : __vmBootstrap.serializeError(valOrErr);
    if (typeof raw === "string") {
      __stdoutWrite(raw);
      return;
    }
  } catch (serializeErr) {
    const fallbackMsg = serializeErr && serializeErr.message ? String(serializeErr.message) : String(serializeErr);
    __stdoutWrite(JSON.stringify({ success: false, stdout: [], error: fallbackMsg }));
    return;
  }
  __stdoutWrite(JSON.stringify({ success: false, stdout: [], error: "沙箱序列化输出无效。" }));
};

let __userScript;
try {
  __userScript = new __vm.Script(__wrappedScript, { filename: "sandbox-user.js" });
} catch (err) {
  const errMsg = err && err.message ? String(err.message) : String(err);
  if (err && err.name === "SyntaxError" && typeof err.stack === "string") {
    __stderrWrite(err.stack + "\\n");
    __defer(() => {
      __stdoutWrite(JSON.stringify({ success: false, stdout: [], error: errMsg }));
    });
  } else {
    __stdoutWrite(JSON.stringify({ success: false, stdout: [], error: errMsg }));
  }
}

if (__userScript) {
  let __vmResult;
  try {
    __vmResult = __userScript.runInContext(__ctx, { timeout: ${EXECUTION_TIMEOUT_MS}, breakOnSigint: true });
    if (__isPromise(__vmResult)) {
      __hostPromiseThen.call(
        __vmResult,
        (res) => __writeEnvelope(true, res),
        (err) => __writeEnvelope(false, err)
      );
    } else {
      __writeEnvelope(true, __vmResult);
    }
  } catch (err) {
    __writeEnvelope(false, err);
  }
}
`;
}

async function runMonitoredSandboxChild(params: {
  runtime: SandboxRuntime;
  execFile: string;
  execArgs: string[];
  execEnv: NodeJS.ProcessEnv;
  stdinPayload?: string;
  tempDir: string;
  containerName?: string;
  dockerBin?: string;
  start: number;
  signal?: AbortSignal;
}): Promise<SandboxExecutionResult> {
  const { runtime, execFile, execArgs, execEnv, stdinPayload, tempDir, containerName, dockerBin, start, signal } =
    params;

  return await new Promise<SandboxExecutionResult>((resolve) => {
    let resolved = false;
    let cleaned = false;
    let childClosed = false;
    let containerForceRemoveNeeded = false;
    let startupSawContainerOutput = false;
    let escalateTimer: NodeJS.Timeout | undefined;
    let executionTimer: NodeJS.Timeout | undefined;

    const sandboxId = crypto.randomUUID();
    const internalController = new AbortController();

    const child = spawn(execFile, execArgs, {
      stdio: [stdinPayload !== undefined ? "pipe" : "ignore", "pipe", "pipe"],
      env: execEnv,
      detached: process.platform !== "win32",
    });

    const pid = child.pid ?? 0;
    const pgid = process.platform !== "win32" && pid > 0 ? pid : null;

    if (!pid) {
      if (runtime === "docker" && dockerBin && containerName) {
        void ensureDockerContainerRemoved(dockerBin, containerName, {
          totalTimeoutMs: 1200,
          perAttemptTimeoutMs: 500,
          maxAttempts: 3,
          lateCreationRecheckMs: 80,
        })
          .then((cleanupRes) => {
            if (!cleanupRes.ok) {
              console.error("[sandbox-cleanup-error]", cleanupRes.error);
            }
          })
          .finally(() => {
            removeTempDirSyncSafe(tempDir);
            resolve({
              success: false,
              stdout: [],
              returnValue: "",
              durationMs: Date.now() - start,
              error: "沙箱子进程启动失败（未分配有效 PID）。",
            });
          });
        return;
      }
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
      runtime,
      child,
      pid,
      pgid,
      tempDir,
      containerName,
      dockerBin,
      controller: internalController,
      startedAt: start,
      terminated: false,
    };
    activeSandboxes.set(sandboxId, entry);

    if (stdinPayload !== undefined && child.stdin) {
      child.stdin.on("error", () => {
        // Ignore EPIPE when container exits early
      });
      child.stdin.end(stdinPayload, "utf-8");
    }

    const forceTerminateEntry = (sig: "SIGTERM" | "SIGKILL") => {
      if (runtime === "docker") {
        containerForceRemoveNeeded = true;
      }
      if (!childClosed || isProcessOrGroupAlive(entry.pid, entry.pgid)) {
        entry.terminated = true;
        terminateProcessGroup(entry.pid, entry.pgid, sig);
      }
    };

    const terminateAndWaitForExit = async (
      escalateFromSigterm: boolean,
      graceMs = 120
    ): Promise<void> => {
      if (childClosed && !isProcessOrGroupAlive(entry.pid, entry.pgid)) {
        return;
      }

      if (escalateFromSigterm) {
        forceTerminateEntry("SIGTERM");
        if (!childClosed || isProcessOrGroupAlive(entry.pid, entry.pgid)) {
          escalateTimer = setTimeout(() => {
            if (!childClosed || isProcessOrGroupAlive(entry.pid, entry.pgid)) {
              forceTerminateEntry("SIGKILL");
            }
          }, graceMs);
          try {
            await waitForChildExit(entry, graceMs + 30);
          } finally {
            if (escalateTimer) {
              clearTimeout(escalateTimer);
              escalateTimer = undefined;
            }
          }
        }
      }

      if (!childClosed || isProcessOrGroupAlive(entry.pid, entry.pgid)) {
        forceTerminateEntry("SIGKILL");
        await waitForChildExit(entry, 150);
      }
    };

    type ResolveCleanupPolicy = {
      escalateFromSigterm?: boolean;
      forceKilled?: boolean;
      urgentAbort?: boolean;
    };

    const cleanupResources = async (
      policy: ResolveCleanupPolicy
    ): Promise<DockerContainerCleanupResult | null> => {
      if (cleaned) return null;
      cleaned = true;

      if (executionTimer) {
        clearTimeout(executionTimer);
        executionTimer = undefined;
      }

      if (signal) {
        signal.removeEventListener("abort", onExternalAbort);
      }
      internalController.signal.removeEventListener("abort", onInternalAbort);

      try {
        if (policy.escalateFromSigterm || policy.forceKilled) {
          try {
            child.stdout?.destroy();
          } catch {}
          try {
            child.stderr?.destroy();
          } catch {}
          await terminateAndWaitForExit(Boolean(policy.escalateFromSigterm), 120);
        } else if (!childClosed || isProcessOrGroupAlive(entry.pid, entry.pgid)) {
          await terminateAndWaitForExit(false, 0);
        }

        if (runtime === "docker" && dockerBin && containerName) {
          const isAbnormalTermination =
            Boolean(policy.escalateFromSigterm) ||
            Boolean(policy.forceKilled) ||
            containerForceRemoveNeeded;
          const lateCreationRecheckMs =
            isAbnormalTermination && !startupSawContainerOutput
              ? policy.urgentAbort
                ? 90
                : 120
              : 0;
          const cleanupResult = await ensureDockerContainerRemoved(dockerBin, containerName, {
            maxAttempts: policy.urgentAbort ? 4 : 5,
            totalTimeoutMs: policy.urgentAbort ? 900 : 2500,
            perAttemptTimeoutMs: policy.urgentAbort ? 350 : 700,
            retryDelayMs: policy.urgentAbort ? 50 : 75,
            lateCreationRecheckMs,
          });
          if (!cleanupResult.ok) {
            console.error("[sandbox-cleanup-error]", cleanupResult.error);
          }
          return cleanupResult;
        }
        return null;
      } finally {
        if (escalateTimer) {
          clearTimeout(escalateTimer);
          escalateTimer = undefined;
        }
        activeSandboxes.delete(sandboxId);
        removeTempDirSyncSafe(tempDir);
      }
    };

    const safeResolve = (
      res: SandboxExecutionResult,
      policy: ResolveCleanupPolicy = {}
    ) => {
      if (resolved) return;
      resolved = true;
      void cleanupResources(policy)
        .then((cleanupResult) => {
          if (cleanupResult && !cleanupResult.ok) {
            const cleanupErr = cleanupResult.error || `容器 ${containerName || ""} 清理失败。`;
            resolve({
              ...res,
              success: false,
              durationMs: Date.now() - start,
              error: res.error ? `${res.error} | ${cleanupErr}` : cleanupErr,
            });
            return;
          }
          resolve(res);
        })
        .catch((cleanupErr) => {
          const msg =
            cleanupErr instanceof Error ? cleanupErr.message : String(cleanupErr);
          resolve({
            ...res,
            success: false,
            durationMs: Date.now() - start,
            error: res.error ? `${res.error} | ${msg}` : msg,
          });
        });
    };

    const onExternalAbort = () => {
      internalController.abort();
    };
    if (signal) {
      signal.addEventListener("abort", onExternalAbort, { once: true });
    }

    const onInternalAbort = () => {
      forceTerminateEntry("SIGKILL");
      safeResolve(
        {
          success: false,
          stdout: [],
          returnValue: "",
          durationMs: Date.now() - start,
          error: shuttingDown
            ? "服务正在关闭，沙箱进程已终止。"
            : "沙箱任务已被用户主动取消强杀。",
        },
        { forceKilled: true, urgentAbort: true }
      );
    };
    internalController.signal.addEventListener("abort", onInternalAbort, { once: true });

    if (shuttingDown || signal?.aborted) {
      forceTerminateEntry("SIGKILL");
      safeResolve(
        {
          success: false,
          stdout: [],
          returnValue: "",
          durationMs: Date.now() - start,
          error: shuttingDown
            ? "服务正在关闭，沙箱进程已终止。"
            : "沙箱任务已被用户主动取消强杀。",
        },
        { forceKilled: true, urgentAbort: true }
      );
      return;
    }

    const stdoutChunks: Buffer[] = [];
    let stdoutBytes = 0;
    const stderrChunks: Buffer[] = [];
    let stderrBytes = 0;

    child.stdout?.on("data", (chunk: Buffer) => {
      startupSawContainerOutput = true;
      if (resolved) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      stdoutBytes += buf.byteLength;
      if (stdoutBytes > MAX_STDOUT_BYTES) {
        child.stdout?.destroy();
        child.stderr?.destroy();
        forceTerminateEntry("SIGKILL");
        safeResolve(
          {
            success: false,
            stdout: [],
            returnValue: "",
            durationMs: Date.now() - start,
            error: `沙箱标准输出 (stdout) 超出最大缓冲区限制（${MAX_STDOUT_BYTES} 字节），已安全终止。`,
          },
          { forceKilled: true }
        );
        return;
      }
      stdoutChunks.push(buf);
    });

    child.stderr?.on("data", (chunk: Buffer) => {
      startupSawContainerOutput = true;
      if (resolved) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      stderrBytes += buf.byteLength;
      if (stderrBytes > MAX_STDERR_BYTES) {
        child.stdout?.destroy();
        child.stderr?.destroy();
        forceTerminateEntry("SIGKILL");
        safeResolve(
          {
            success: false,
            stdout: [],
            returnValue: "",
            durationMs: Date.now() - start,
            error: `沙箱标准错误 (stderr) 超出最大缓冲区限制（${MAX_STDERR_BYTES} 字节），已安全终止。`,
          },
          { forceKilled: true }
        );
        return;
      }
      stderrChunks.push(buf);
    });

    executionTimer = setTimeout(() => {
      safeResolve(
        {
          success: false,
          stdout: [],
          returnValue: "",
          durationMs: Date.now() - start,
          error: `脚本执行超时（超过 ${EXECUTION_TIMEOUT_MS}ms）。`,
        },
        { escalateFromSigterm: true, forceKilled: true }
      );
    }, EXECUTION_TIMEOUT_MS);

    child.on("close", (codeSign) => {
      childClosed = true;
      if (escalateTimer) {
        clearTimeout(escalateTimer);
        escalateTimer = undefined;
      }
      removeTempDirSyncSafe(tempDir);

      const durationMs = Date.now() - start;
      const stdoutData = Buffer.concat(stdoutChunks).toString("utf-8");
      const stderrData = Buffer.concat(stderrChunks).toString("utf-8");

      if (codeSign !== 0 && !stdoutData) {
        safeResolve(
          {
            success: false,
            stdout: [],
            returnValue: "",
            durationMs,
            error: stderrData.trim().slice(0, 1000) || `沙箱进程异常退出（退出码：${codeSign}）。`,
          },
          { forceKilled: runtime === "docker" }
        );
        return;
      }

      if (codeSign === 0 && !stdoutData.trim()) {
        safeResolve(
          {
            success: false,
            stdout: [],
            returnValue: "",
            durationMs,
            error:
              stderrData.trim().slice(0, 1000) ||
              "沙箱脚本未返回结果（可能存在永不完成的异步 Promise），已安全退出。",
          },
          { forceKilled: runtime === "docker" }
        );
        return;
      }

      try {
        const parsed = JSON.parse(stdoutData.trim());
        const returnValue = String(parsed.returnValue ?? "").slice(0, MAX_OUTPUT_CHARS);
        safeResolve(
          {
            success: Boolean(parsed.success),
            stdout: Array.isArray(parsed.stdout) ? parsed.stdout.map(String) : [],
            returnValue,
            durationMs,
            error: parsed.error ? String(parsed.error) : undefined,
          },
          { forceKilled: false }
        );
      } catch {
        safeResolve(
          {
            success: false,
            stdout: [],
            returnValue: "",
            durationMs,
            error: stderrData.trim().slice(0, 1000) || "沙箱返回了无法解析的响应数据。",
          },
          { forceKilled: runtime === "docker" }
        );
      }
    });

    child.on("error", (err) => {
      childClosed = true;
      if (escalateTimer) {
        clearTimeout(escalateTimer);
        escalateTimer = undefined;
      }
      safeResolve(
        {
          success: false,
          stdout: [],
          returnValue: "",
          durationMs: Date.now() - start,
          error: err.message,
        },
        { forceKilled: runtime === "docker" }
      );
    });
  });
}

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

  let runtime: SandboxRuntime;
  try {
    runtime = resolveSandboxRuntime();
  } catch (err) {
    return {
      success: false,
      stdout: [],
      returnValue: "",
      durationMs: Date.now() - start,
      error: err instanceof Error ? err.message : String(err),
    };
  }

  if (runtime === "docker") {
    let cfg: DockerSandboxConfig;
    try {
      cfg = getDockerSandboxConfig();
      await fs.promises.stat(cfg.seccompProfilePath);
    } catch (err) {
      return {
        success: false,
        stdout: [],
        returnValue: "",
        durationMs: Date.now() - start,
        error:
          err instanceof Error && err.message.startsWith("SANDBOX_")
            ? err.message
            : `SANDBOX_DOCKER_UNAVAILABLE: seccomp 配置不可用（fail-closed）：${
                err instanceof Error ? err.message : String(err)
              }`,
      };
    }

    if (shuttingDown || signal?.aborted) {
      return {
        success: false,
        stdout: [],
        returnValue: "",
        durationMs: Date.now() - start,
        error: shuttingDown
          ? "服务正在关闭，未启动容器沙箱。"
          : "任务在准备阶段已被取消，未启动容器沙箱。",
      };
    }

    const probe = probeDockerSandbox(cfg);
    if (!probe.ok || !probe.config) {
      return {
        success: false,
        stdout: [],
        returnValue: "",
        durationMs: Date.now() - start,
        error:
          probe.error ||
          "SANDBOX_DOCKER_UNAVAILABLE: Docker 容器隔离不可用，已按安全策略拒绝执行（fail-closed）。",
      };
    }

    if (shuttingDown || signal?.aborted) {
      return {
        success: false,
        stdout: [],
        returnValue: "",
        durationMs: Date.now() - start,
        error: shuttingDown
          ? "服务正在关闭，未启动容器沙箱。"
          : "任务在启动前已被取消，未启动容器沙箱。",
      };
    }

    const containerName = `uai-sbx-${crypto.randomBytes(10).toString("hex")}`;
    let dockerArgs: string[];
    try {
      dockerArgs = buildDockerRunArgs({
        containerName,
        image: probe.config.image,
        seccompProfilePath: probe.config.seccompProfilePath,
        cpus: probe.config.cpus,
        memory: probe.config.memory,
        pidsLimit: probe.config.pidsLimit,
      });
    } catch (err) {
      return {
        success: false,
        stdout: [],
        returnValue: "",
        durationMs: Date.now() - start,
        error: err instanceof Error ? err.message : String(err),
      };
    }

    const stdinPayload = JSON.stringify({
      code,
      timeoutMs: EXECUTION_TIMEOUT_MS,
    });

    return await runMonitoredSandboxChild({
      runtime: "docker",
      execFile: probe.config.dockerBin,
      execArgs: dockerArgs,
      execEnv: buildDockerClientEnv(),
      stdinPayload,
      tempDir: "",
      containerName,
      dockerBin: probe.config.dockerBin,
      start,
      signal,
    });
  }

  // Layer 1 local dev runtime: Node.js --permission + --disallow-code-generation-from-strings + node:vm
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
  const runnerContent = buildNodePermissionRunnerScript(code);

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

    let nodeArgs: string[];
    try {
      nodeArgs = buildSandboxNodeArgs(scriptPath);
    } catch (isoErr) {
      removeTempDirSyncSafe(tempDir);
      return {
        success: false,
        stdout: [],
        returnValue: "",
        durationMs: Date.now() - start,
        error: isoErr instanceof Error ? isoErr.message : String(isoErr),
      };
    }

    return await runMonitoredSandboxChild({
      runtime: "node_permission",
      execFile: process.execPath,
      execArgs: nodeArgs,
      execEnv: Object.create(null),
      tempDir,
      start,
      signal,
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
