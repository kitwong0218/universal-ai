import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  MAX_STDERR_BYTES,
  MAX_STDOUT_BYTES,
  buildDockerClientEnv,
  buildDockerRunArgs,
  executeInSandbox,
  getActiveSandboxCount,
  getDockerSandboxConfig,
  probeDockerSandbox,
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

function listManagedDockerContainers(cfg: ReturnType<typeof getDockerSandboxConfig>): {
  ok: boolean;
  names: string[];
  raw: string;
} {
  const res = spawnSync(
    cfg.dockerBin,
    ["ps", "-a", "--filter", "label=uai.sandbox.managed=true", "--format", "{{.Names}}"],
    { env: buildDockerClientEnv(), encoding: "utf-8", timeout: 4000 }
  );
  const raw = String(res.stdout || "").trim();
  const names = raw ? raw.split(/\r?\n/).map((s) => s.trim()).filter(Boolean) : [];
  return { ok: res.status === 0, names, raw };
}

function runDirectContainerNodeProbe(inlineScript: string, timeoutMs = 8000): {
  status: number | null;
  signal: string | null;
  stdout: string;
  stderr: string;
} {
  const cfg = getDockerSandboxConfig();
  const containerName = `uai-probe-${crypto.randomBytes(6).toString("hex")}`;
  const baseArgs = buildDockerRunArgs({
    containerName,
    image: cfg.image,
    seccompProfilePath: cfg.seccompProfilePath,
    cpus: cfg.cpus,
    memory: cfg.memory,
    pidsLimit: cfg.pidsLimit,
  });
  // Keep every exact production security flag from buildDockerRunArgs(), replacing only trailing [image]
  // with an explicit Node entrypoint (without --permission) to test Layer 2 kernel/seccomp/cgroup bounds directly.
  const withoutImage = baseArgs.slice(0, -1);
  const probeArgs = [...withoutImage, "--entrypoint", "/usr/local/bin/node", cfg.image, "-e", inlineScript];

  try {
    const res = spawnSync(cfg.dockerBin, probeArgs, {
      env: buildDockerClientEnv(),
      encoding: "utf-8",
      timeout: timeoutMs,
    });
    return {
      status: res.status,
      signal: res.signal,
      stdout: String(res.stdout || ""),
      stderr: String(res.stderr || ""),
    };
  } finally {
    try {
      spawnSync(cfg.dockerBin, ["rm", "-f", containerName], {
        env: buildDockerClientEnv(),
        stdio: "ignore",
        timeout: 2000,
      });
    } catch {}
  }
}

async function main() {
  console.log("=== Phase 2 Real Docker / cgroups v2 / seccomp Container Attack & Isolation Tests ===");
  process.env.SANDBOX_RUNTIME = "docker";
  const cfg = getDockerSandboxConfig();

  // 0. Pre-flight verification of real Docker daemon + cgroups v2 + local image (NO fake skip!)
  console.log("\n--- 0. Real Docker Daemon, cgroups v2 & Image Pre-Flight ---");
  const probe = probeDockerSandbox();
  check(
    "0.1 Docker daemon reachable, seccomp valid & sandbox image present locally",
    probe.ok === true && Boolean(probe.imageId),
    probe.ok ? `image=${cfg.image} id=${probe.imageId}` : probe.error
  );

  const infoProc = spawnSync(
    cfg.dockerBin,
    ["info", "--format", "{{json .}}"],
    { env: buildDockerClientEnv(), encoding: "utf-8", timeout: 5000 }
  );
  let dockerInfo: any = {};
  try {
    dockerInfo = JSON.parse(infoProc.stdout || "{}");
  } catch {
    dockerInfo = {};
  }
  const cgroupV2Host =
    String(dockerInfo?.CgroupVersion || "") === "2" ||
    fs.existsSync("/sys/fs/cgroup/cgroup.controllers");
  check(
    "0.2 Host Linux kernel runs cgroups v2 and Docker reports seccomp support",
    infoProc.status === 0 &&
      cgroupV2Host &&
      Array.isArray(dockerInfo?.SecurityOptions) &&
      dockerInfo.SecurityOptions.some((s: string) => s.includes("seccomp")),
    `CgroupDriver=${dockerInfo?.CgroupDriver} CgroupVersion=${dockerInfo?.CgroupVersion} SecurityOptions=${JSON.stringify(
      dockerInfo?.SecurityOptions
    )}`
  );

  if (!probe.ok) {
    console.error("FATAL: Real Docker sandbox tests require a running Docker daemon & built image.");
    process.exit(1);
  }

  // 1. Real executeInSandbox over Docker container
  console.log("\n--- 1. executeInSandbox Container Execution & JS Layer-1 Parity ---");
  const normalRes = await executeInSandbox(`
    console.log("container-log", 123);
    const x = await Promise.resolve(21);
    return { answer: x * 2 };
  `);
  let normalParsed: any = null;
  try {
    normalParsed = JSON.parse(normalRes.returnValue);
  } catch {
    normalParsed = null;
  }
  check(
    "1.1 executeInSandbox executes inside Docker container with async/await & pure-data console",
    normalRes.success === true &&
      normalParsed?.answer === 42 &&
      normalRes.stdout.length === 1 &&
      normalRes.stdout[0] === "container-log 123" &&
      getActiveSandboxCount() === 0,
    JSON.stringify(normalRes)
  );

  const jsEscape = await executeInSandbox(`return console.log.constructor("return typeof process")();`);
  check(
    "1.2 Layer 1 VM + --permission blocks Function constructor escape inside container",
    jsEscape.success === false &&
      String(jsEscape.error || "").includes("Dynamic code generation") &&
      getActiveSandboxCount() === 0,
    jsEscape.error
  );

  // 2. Fail-closed verification (no fallback to host when Docker/image/seccomp unavailable)
  console.log("\n--- 2. Fail-Closed Guarantees ---");
  const badImgProc = spawnSync(
    process.execPath,
    [
      "--import",
      "tsx",
      "--input-type=module",
      "-e",
      `import { executeInSandbox } from ${JSON.stringify(
        path.resolve("server/tools/sandbox.ts")
      )}; console.log(JSON.stringify(await executeInSandbox("return 1;")));`,
    ],
    {
      env: {
        ...process.env,
        NODE_ENV: "production",
        SANDBOX_RUNTIME: "docker",
        SANDBOX_DOCKER_IMAGE: "universal-ai-nonexistent-image:0.0.0",
      },
      encoding: "utf-8",
      timeout: 8000,
    }
  );
  const badImgRes = JSON.parse(badImgProc.stdout.trim().split("\n").pop() || "{}");
  check(
    "2.1 Missing Docker image in production fails closed (SANDBOX_DOCKER_UNAVAILABLE, zero host fallback)",
    badImgRes?.success === false &&
      String(badImgRes?.error || "").includes("SANDBOX_DOCKER_UNAVAILABLE"),
    badImgRes?.error
  );

  // 3. Layer 2 Kernel & OS Attack Probes (bypassing --permission intentionally to verify OS boundary)
  console.log("\n--- 3. Layer 2 Kernel, Read-Only Rootfs, Network, Seccomp & cgroups v2 Attack Tests ---");

  // 3.1 Non-root UID/GID, NoNewPrivs, Seccomp Mode 2, CapEff=0
  const statusProbe = runDirectContainerNodeProbe(`
    const fs = require("node:fs");
    const status = fs.readFileSync("/proc/self/status", "utf8");
    const line = (k) => (status.split("\\n").find((l) => l.startsWith(k + ":")) || "").trim();
    console.log(JSON.stringify({
      uid: process.getuid(),
      gid: process.getgid(),
      uidLine: line("Uid"),
      noNewPrivs: line("NoNewPrivs"),
      seccomp: line("Seccomp"),
      capEff: line("CapEff"),
      envKeys: Object.keys(process.env),
    }));
  `);
  const statusData = JSON.parse(statusProbe.stdout.trim().split("\n").pop() || "{}");
  check(
    "3.1 Non-root (65532:65532), NoNewPrivs=1, Seccomp=2, CapEff=0, zero host secret env vars",
    statusProbe.status === 0 &&
      statusData.uid === 65532 &&
      statusData.gid === 65532 &&
      String(statusData.noNewPrivs || "").endsWith("1") &&
      String(statusData.seccomp || "").endsWith("2") &&
      String(statusData.capEff || "").endsWith("0000000000000000") &&
      !statusData.envKeys.includes("GEMINI_API_KEY") &&
      !statusData.envKeys.includes("SESSION_SECRET"),
    JSON.stringify(statusData)
  );

  // 3.2 Read-only root filesystem attack
  const roProbe = runDirectContainerNodeProbe(`
    const fs = require("node:fs");
    const targets = ["/tmp/uai-ro-pwn.txt", "/opt/sandbox/runner.cjs", "/etc/uai-pwn.conf"];
    const results = {};
    for (const t of targets) {
      try {
        fs.writeFileSync(t, "pwned");
        results[t] = { ok: true };
      } catch (e) {
        results[t] = { ok: false, code: e.code };
      }
    }
    console.log(JSON.stringify(results));
  `);
  const roData = JSON.parse(roProbe.stdout.trim().split("\n").pop() || "{}");
  check(
    "3.2 --read-only blocks writes to /tmp, /opt/sandbox/runner.cjs, and /etc (EROFS/EACCES)",
    roProbe.status === 0 &&
      roData["/tmp/uai-ro-pwn.txt"]?.ok === false &&
      roData["/opt/sandbox/runner.cjs"]?.ok === false &&
      roData["/etc/uai-pwn.conf"]?.ok === false,
    JSON.stringify(roData)
  );

  // 3.3 Network egress isolation (--network=none + seccomp socket deny)
  const netProbe = runDirectContainerNodeProbe(`
    const fs = require("node:fs");
    const os = require("node:os");
    const net = require("node:net");
    const dgram = require("node:dgram");
    (async () => {
      let ifaces = [];
      let ifaceErr = "";
      try {
        ifaces = Object.keys(os.networkInterfaces());
      } catch (e) {
        ifaceErr = (e && (e.code || e.info?.code || e.message)) || "ERROR";
      }
      let procNetDevs = [];
      try {
        const raw = fs.readFileSync("/proc/net/dev", "utf8");
        procNetDevs = raw
          .split("\\n")
          .slice(2)
          .map((line) => line.split(":")[0].trim())
          .filter(Boolean);
      } catch {}
      let tcpErr = "";
      await new Promise((r) => {
        try {
          const s = net.connect(3000, "127.0.0.1", () => { tcpErr = "CONNECTED"; s.destroy(); r(); });
          s.on("error", (e) => { tcpErr = e.code || e.message; r(); });
        } catch (e) {
          tcpErr = e.code || e.message;
          r();
        }
      });
      let udpErr = "";
      await new Promise((r) => {
        try {
          const u = dgram.createSocket("udp4");
          u.on("error", (e) => {
            udpErr = e.code || e.message;
            try { u.close(); } catch {}
            r();
          });
          u.send(Buffer.from("probe"), 53, "1.1.1.1", (e) => {
            if (!udpErr) udpErr = e ? (e.code || e.message) : "SENT";
            try { u.close(); } catch {}
            r();
          });
        } catch (e) {
          udpErr = e.code || e.message;
          r();
        }
      });
      let fetchErr = "";
      try {
        await fetch("http://169.254.169.254/latest/meta-data/", {
          signal: AbortSignal.timeout(2000),
        });
        fetchErr = "FETCHED";
      } catch (e) {
        fetchErr = (e && (e.code || e.cause?.code || e.message)) || "ERROR";
      }
      console.log(JSON.stringify({ ifaces, ifaceErr, procNetDevs, tcpErr, udpErr, fetchErr }));
    })();
  `);
  const netData = JSON.parse(netProbe.stdout.trim().split("\n").pop() || "{}");
  const noExtIfaces =
    Array.isArray(netData.ifaces) &&
    !netData.ifaces.some((i: string) => i.startsWith("eth") || i.startsWith("ens")) &&
    Array.isArray(netData.procNetDevs) &&
    !netData.procNetDevs.some((i: string) => i.startsWith("eth") || i.startsWith("ens"));
  check(
    "3.3 --network=none & seccomp socket block prevent interface netlink, loopback/external TCP, UDP, and metadata fetch",
    netProbe.status === 0 &&
      noExtIfaces &&
      (Boolean(netData.ifaceErr) || netData.ifaces.length <= 1) &&
      Boolean(netData.tcpErr) &&
      netData.tcpErr !== "CONNECTED" &&
      Boolean(netData.udpErr) &&
      netData.udpErr !== "SENT" &&
      Boolean(netData.fetchErr) &&
      netData.fetchErr !== "FETCHED",
    JSON.stringify(netData)
  );

  // 3.4 Seccomp privilege/namespace syscall enforcement (unshare / AF_INET server socket)
  const seccompProbe = runDirectContainerNodeProbe(`
    const cp = require("node:child_process");
    const net = require("node:net");
    let listenErr = "";
    try {
      const srv = net.createServer();
      srv.listen(0, "127.0.0.1");
      srv.on("error", (e) => { listenErr = e.code || e.message; srv.close(); });
    } catch (e) {
      listenErr = e.code || e.message;
    }
    const unshare = cp.spawnSync("/usr/bin/unshare", ["-U", "true"], { stdio: "ignore" });
    setTimeout(() => {
      console.log(JSON.stringify({
        listenErr,
        unshareSpawnErr: unshare.error ? (unshare.error.code || unshare.error.message) : "",
        unshareStatus: unshare.status,
      }));
    }, 50);
  `);
  const seccompData = JSON.parse(seccompProbe.stdout.trim().split("\n").pop() || "{}");
  check(
    "3.4 Seccomp blocks AF_INET sockets and unshare(CLONE_NEWUSER) inside container",
    seccompProbe.status === 0 &&
      Boolean(seccompData.listenErr) &&
      !seccompData.unshareSpawnErr &&
      seccompData.unshareStatus !== 0 &&
      seccompData.unshareStatus !== null,
    JSON.stringify(seccompData)
  );

  // 3.5 Real cgroups v2 limits readable inside container (memory.max, pids.max, cpu.max)
  const cgroupProbe = runDirectContainerNodeProbe(`
    const fs = require("node:fs");
    const path = require("node:path");
    const rawCg = fs.readFileSync("/proc/self/cgroup", "utf8").trim();
    const rel = rawCg.split(":").pop() || "/";
    const dirs = ["/sys/fs/cgroup", path.join("/sys/fs/cgroup", rel)];
    const readCg = (file) => {
      for (const d of dirs) {
        try { return fs.readFileSync(path.join(d, file), "utf8").trim(); } catch {}
      }
      return null;
    };
    console.log(JSON.stringify({
      procCgroup: rawCg,
      memoryMax: readCg("memory.max"),
      memorySwapMax: readCg("memory.swap.max"),
      pidsMax: readCg("pids.max"),
      cpuMax: readCg("cpu.max"),
    }));
  `);
  const cgroupData = JSON.parse(cgroupProbe.stdout.trim().split("\n").pop() || "{}");
  check(
    "3.5 cgroups v2 enforces memory.max=134217728 (128MiB), memory.swap.max=0 (if present), pids.max=32, cpu.max=50000 100000",
    cgroupProbe.status === 0 &&
      cgroupData.memoryMax === "134217728" &&
      (cgroupData.memorySwapMax === null || cgroupData.memorySwapMax === "0") &&
      cgroupData.pidsMax === "32" &&
      cgroupData.cpuMax === "50000 100000",
    JSON.stringify(cgroupData)
  );

  // 3.6 Real native memory OOM attack killed by cgroups v2 memory.max without harming host
  const oomAttack = runDirectContainerNodeProbe(
    `
    const bufs = [];
    for (let i = 0; i < 64; i++) {
      bufs.push(Buffer.alloc(8 * 1024 * 1024, i & 0xff));
    }
    console.log("SURVIVED");
    `,
    10000
  );
  check(
    "3.6 Native 512MB Buffer bomb is OOM-killed by cgroups v2 memory.max=128m",
    oomAttack.status !== 0 && !oomAttack.stdout.includes("SURVIVED"),
    `status=${oomAttack.status} sig=${oomAttack.signal} stderr=${oomAttack.stderr.slice(0, 120)}`
  );

  // 3.7 Real PID bomb stopped by cgroups v2 pids.max=32 (use lightweight /bin/sleep to isolate pids.max from memory.max OOM)
  const pidBombAttack = runDirectContainerNodeProbe(
    `
    const cp = require("node:child_process");
    const children = [];
    let spawnErr = "";
    try {
      for (let i = 0; i < 64; i++) {
        const c = cp.spawn("/bin/sleep", ["5"], { stdio: "ignore" });
        c.on("error", (e) => { if (!spawnErr) spawnErr = e.code || e.message; });
        children.push(c);
      }
    } catch (e) {
      spawnErr = e.code || e.message;
    }
    setTimeout(() => {
      for (const c of children) { try { c.kill("SIGKILL"); } catch {} }
      console.log(JSON.stringify({ spawned: children.filter((c) => Boolean(c.pid)).length, spawnErr }));
      process.exit(0);
    }, 300);
    `,
    8000
  );
  const pidBombData = JSON.parse(pidBombAttack.stdout.trim().split("\n").pop() || "{}");
  check(
    "3.7 Process fork bomb stopped below 32 live PIDs by cgroups v2 pids.max=32",
    pidBombAttack.status === 0 &&
      typeof pidBombData.spawned === "number" &&
      pidBombData.spawned > 0 &&
      pidBombData.spawned < 32 &&
      Boolean(pidBombData.spawnErr),
    JSON.stringify(pidBombData)
  );

  // 4. Concurrency, Timeout, AbortSignal & Zero Leaked Containers
  console.log("\n--- 4. Concurrency, Timeout, AbortSignal & Container Leak Verification ---");
  const abortCtrl = new AbortController();
  const tStart = Date.now();
  setTimeout(() => abortCtrl.abort(), 150);
  const cancelRes = await executeInSandbox("while (true) {}", abortCtrl.signal);
  const cancelElapsed = Date.now() - tStart;
  const leakAfterCancel = listManagedDockerContainers(cfg);
  check(
    "4.1 AbortSignal terminates running Docker container under 1500ms & clears active registry",
    cancelRes.success === false &&
      cancelElapsed < 1500 &&
      getActiveSandboxCount() === 0 &&
      leakAfterCancel.ok &&
      leakAfterCancel.names.length === 0,
    `elapsed=${cancelElapsed}ms err=${cancelRes.error} leaked=${leakAfterCancel.names.join(",") || "none"}`
  );

  const timeoutRes = await executeInSandbox("while (true) {}");
  const leakAfterTimeout = listManagedDockerContainers(cfg);
  const stdoutFlood = await executeInSandbox(`return "A".repeat(${MAX_STDOUT_BYTES + 4096});`);
  const leakAfterStdout = listManagedDockerContainers(cfg);
  const stderrFlood = await executeInSandbox(`const bad = "${"Z".repeat(MAX_STDERR_BYTES + 3000)}`);
  const leakAfterStderr = listManagedDockerContainers(cfg);
  const batchRes = await Promise.all([
    executeInSandbox("return 10 + 1;"),
    executeInSandbox("return 20 + 2;"),
    executeInSandbox("return 30 + 3;"),
    executeInSandbox("return await Promise.resolve(44);"),
  ]);
  const leakAfterBatch = listManagedDockerContainers(cfg);
  check(
    "4.2 Timeout, stdout/stderr overflow & 4-container concurrent batch behave cleanly",
    timeoutRes.success === false &&
      Boolean(timeoutRes.error?.includes("超时")) &&
      stdoutFlood.success === false &&
      Boolean(stdoutFlood.error?.includes("stdout")) &&
      stderrFlood.success === false &&
      Boolean(stderrFlood.error?.includes("stderr")) &&
      Boolean(stderrFlood.error?.includes(String(MAX_STDERR_BYTES))) &&
      batchRes.every((r) => r.success) &&
      batchRes.map((r) => r.returnValue).join(",") === "11,22,33,44" &&
      getActiveSandboxCount() === 0,
    `timeout=${timeoutRes.success} (${timeoutRes.error || ""}) stdout=${stdoutFlood.success} (${stdoutFlood.error || ""}) stderr=${stderrFlood.success} (${stderrFlood.error || ""}) batch=${batchRes
      .map((r) => r.returnValue)
      .join(",")}`
  );

  const normalExitRes = await executeInSandbox(`return 6 * 7;`);
  const leakAfterNormal = listManagedDockerContainers(cfg);
  check(
    "4.2a Normal container exit verifies zero leaked uai.sandbox.managed containers",
    normalExitRes.success === true &&
      normalExitRes.returnValue === "42" &&
      getActiveSandboxCount() === 0 &&
      leakAfterNormal.ok &&
      leakAfterNormal.names.length === 0,
    `leaked=${leakAfterNormal.names.join(",") || "none"}`
  );

  check(
    "4.2b Timeout path leaves zero uai.sandbox.managed containers immediately after resolve",
    leakAfterTimeout.ok && leakAfterTimeout.names.length === 0,
    `leaked=${leakAfterTimeout.names.join(",") || "none"}`
  );

  check(
    "4.2c Stdout overflow path leaves zero uai.sandbox.managed containers immediately after resolve",
    leakAfterStdout.ok && leakAfterStdout.names.length === 0,
    `leaked=${leakAfterStdout.names.join(",") || "none"}`
  );

  check(
    "4.2d Stderr overflow path leaves zero uai.sandbox.managed containers immediately after resolve",
    leakAfterStderr.ok && leakAfterStderr.names.length === 0,
    `leaked=${leakAfterStderr.names.join(",") || "none"}`
  );

  const abnormalRes = await executeInSandbox(`throw new Error("boom-exit");`);
  const leakAfterAbnormal = listManagedDockerContainers(cfg);
  check(
    "4.2e Abnormal error & concurrent batch exit leave zero uai.sandbox.managed containers",
    abnormalRes.success === false &&
      leakAfterAbnormal.ok &&
      leakAfterAbnormal.names.length === 0 &&
      leakAfterBatch.ok &&
      leakAfterBatch.names.length === 0,
    `abnormalLeaked=${leakAfterAbnormal.names.join(",") || "none"} batchLeaked=${
      leakAfterBatch.names.join(",") || "none"
    }`
  );

  // Rapid early-startup AbortSignal race against real Docker daemon + mixed concurrent cancel batch
  const rapidRaceResults = await Promise.all(
    [25, 70, 130].map((delayMs) => {
      const ac = new AbortController();
      setTimeout(() => ac.abort(), delayMs);
      return executeInSandbox("while (true) {}", ac.signal);
    })
  );
  // Wait briefly beyond any daemon create/start lag to catch any delayed orphan container creation
  await new Promise((r) => setTimeout(r, 250));
  const leakAfterRapidRace = listManagedDockerContainers(cfg);

  const mixAc = new AbortController();
  setTimeout(() => mixAc.abort(), 90);
  const mixedBatch = await Promise.all([
    executeInSandbox("return 'mix-1';"),
    executeInSandbox("while (true) {}", mixAc.signal),
    executeInSandbox("throw new Error('mix-err');"),
    executeInSandbox("return await Promise.resolve('mix-4');"),
  ]);
  const leakAfterMixed = listManagedDockerContainers(cfg);
  check(
    "4.2f Real Docker rapid early-abort race (25/70/130ms) & mixed concurrent exits leak zero containers",
    rapidRaceResults.every((r) => r.success === false) &&
      mixedBatch[0]?.success === true &&
      mixedBatch[1]?.success === false &&
      mixedBatch[2]?.success === false &&
      mixedBatch[3]?.success === true &&
      getActiveSandboxCount() === 0 &&
      leakAfterRapidRace.ok &&
      leakAfterRapidRace.names.length === 0 &&
      leakAfterMixed.ok &&
      leakAfterMixed.names.length === 0,
    `raceLeaked=${leakAfterRapidRace.names.join(",") || "none"} mixedLeaked=${
      leakAfterMixed.names.join(",") || "none"
    }`
  );

  const leakedContainers = spawnSync(
    cfg.dockerBin,
    ["ps", "-a", "--filter", "label=uai.sandbox.managed=true", "--format", "{{.Names}}"],
    { env: buildDockerClientEnv(), encoding: "utf-8", timeout: 4000 }
  );
  const remaining = String(leakedContainers.stdout || "").trim();
  check(
    "4.3 Zero leaked uai.sandbox.managed containers after all tests",
    leakedContainers.status === 0 && remaining === "",
    remaining || "none"
  );

  console.log(`\n=== Docker Sandbox Isolation Summary: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) process.exit(1);
}

main().catch((err) => {
  console.error("FATAL:", err);
  process.exit(1);
});
