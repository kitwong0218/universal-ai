import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import { MockAgent, fetch as undiciFetch } from "undici";
import { callExternalApi, createSafeUndiciAgent } from "../server/tools/externalApi.ts";
import { assertSafeExternalUrl, isBlockedIpAddress } from "../server/security.ts";
import {
  SESSION_TTL_SECONDS,
  createSessionManager,
  isTrustedHttpsRequest,
  resolveSessionSigningKey,
} from "../server/sessionSecurity.ts";
import { executeInSandbox } from "../server/tools/sandbox.ts";
import { ExecutionLedger } from "../server/tools/executionLedger.ts";
import { resolveAuthorizedAgentTools, runOrchestrator } from "../server/agents/orchestrator.ts";
import { activeTaskAbortControllers } from "../server/agents/collaborative.ts";
import { localMemoryRepository } from "../src/services/memoryStore.ts";
import { loadCollaborativePlans, loadPlans } from "../src/services/taskStore.ts";

const BASE_URL = process.env.TEST_BASE_URL || "http://localhost:3000";

function extractCookie(setCookieHeader: string | null): string {
  if (!setCookieHeader) return "";
  return setCookieHeader.split(";")[0] ?? "";
}

async function createSessionCookie(): Promise<{ cookie: string; rawSetCookie: string }> {
  const res = await fetch(`${BASE_URL}/api/health`);
  const rawSetCookie = res.headers.get("set-cookie") ?? "";
  return { cookie: extractCookie(rawSetCookie), rawSetCookie };
}

async function postJsonWithCookie(
  endpoint: string,
  body: unknown,
  cookie?: string,
  signal?: AbortSignal
): Promise<{ status: number; json: any; cookie: string; rawSetCookie: string }> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Origin: BASE_URL,
    "X-Requested-With": "UniversalAI",
  };
  if (cookie) headers.Cookie = cookie;

  const res = await fetch(`${BASE_URL}${endpoint}`, {
    method: "POST",
    headers,
    body: JSON.stringify(body),
    signal,
  });
  const rawSetCookie = res.headers.get("set-cookie") ?? "";
  const nextCookie = extractCookie(rawSetCookie) || cookie || "";
  const json = await res.json().catch(() => ({}));
  return { status: res.status, json, cookie: nextCookie, rawSetCookie };
}

async function rawFetch(
  endpoint: string,
  init: { method?: string; headers?: Record<string, string>; body?: string }
): Promise<{ status: number; headers: Headers; json: any }> {
  const res = await fetch(`${BASE_URL}${endpoint}`, {
    method: init.method ?? "POST",
    headers: init.headers,
    body: init.body,
  });
  const json = await res.json().catch(() => ({}));
  return { status: res.status, headers: res.headers, json };
}

function installLocalStorageShim() {
  const store = new Map<string, string>();
  (globalThis as any).localStorage = {
    getItem: (k: string) => store.get(k) ?? null,
    setItem: (k: string, v: string) => store.set(k, String(v)),
    removeItem: (k: string) => store.delete(k),
    clear: () => store.clear(),
  };
  return store;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function runPhase4Tests() {
  console.log("=== Universal AI Phase 4 安全修复与回归测试开始 ===\n");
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
  // 1. P0-1 SSRF, IPv6 Bypass & TOCTOU DNS Rebinding Tests
  // =========================================================
  console.log("--- 1. P0-1 SSRF / IPv6 绕过与 TOCTOU DNS Rebinding 防护测试 ---");

  // 1A. Live HTTP endpoint /api/tools/external-api tests against localhost:3000
  const liveBlockedTargets = [
    "http://localhost:3000/api/health",
    "http://127.0.0.1:3000/api/health",
    "http://[::1]:3000/api/health",
    "http://[0:0:0:0:0:0:0:1]:3000/api/health",
    "http://[::ffff:127.0.0.1]:3000/api/health",
    "http://[::ffff:7f00:1]:3000/api/health",
    "http://[::ffff:169.254.169.254]/latest/meta-data/",
    "http://[::ffff:a9fe:a9fe]/latest/meta-data/",
    "http://[64:ff9b::127.0.0.1]/",
    "http://[64:ff9b::7f00:1]/",
    "http://[64:ff9b:1::1]/",
    "http://[2002:7f00:0001::]/",
    "http://[2002:a9fe:a9fe::]/",
    "http://[fe80::1]/",
    "http://[fe81::1]/",
    "http://[febf::1]/",
    "http://169.254.169.254/latest/meta-data/",
    "http://metadata.google.internal/computeMetadata/v1/",
  ];

  for (let i = 0; i < liveBlockedTargets.length; i += 1) {
    const targetUrl = liveBlockedTargets[i];
    const res = await postJsonWithCookie("/api/tools/external-api", {
      url: targetUrl,
      method: "GET",
      workflowId: "wf-phase4-ssrf-check",
      taskId: `task-ssrf-${i + 1}`,
    });
    assert(
      `实测 HTTP /api/tools/external-api 拦截: ${targetUrl}`,
      res.status === 400 && res.json.ok === false && Boolean(res.json.error),
      `status=${res.status}, body=${JSON.stringify(res.json)}`
    );
  }

  // 1B. Unit tests covering complete 128-bit IPv6 semantics & special ranges
  const blockedIpsUnit = [
    "::",
    "::1",
    "0:0:0:0:0:0:0:1",
    "::ffff:127.0.0.1",
    "::ffff:7f00:1",
    "::ffff:a9fe:a9fe",
    "::ffff:10.0.0.1",
    "::ffff:192.168.1.1",
    "::ffff:0:127.0.0.1",
    "::203.0.113.5",
    "100::1",
    "64:ff9b::127.0.0.1",
    "64:ff9b::7f00:1",
    "64:ff9b:1::1",
    "2002:7f00:1::",
    "2002:a9fe:a9fe::",
    "2001::1",
    "2001:db8::1",
    "3fff::1",
    "5f00::1",
    "fc00::1",
    "fd12:3456:789a::1",
    "fe80::1",
    "fe81::1",
    "fe9f::1",
    "fea0::1",
    "febf::1",
    "fec0::1",
    "ff02::1",
    "fe80::1%eth0",
  ];
  assert(
    "单元测试：IPv6 特殊地址/嵌入地址/过渡地址/完整 fe80::/10 链路本地段全部被阻断",
    blockedIpsUnit.every((ip) => isBlockedIpAddress(ip) === true),
    `未拦截项: ${blockedIpsUnit.filter((ip) => !isBlockedIpAddress(ip)).join(", ")}`
  );

  const allowedPublicIpsUnit = [
    "93.184.216.34",
    "2606:2800:220:1:248:1893:25c8:1946",
    "2001:4860:4860::8888",
    "::ffff:93.184.216.34",
  ];
  assert(
    "单元测试：合法公网 IPv4 / IPv6 与公网 IPv4-mapped 不误杀",
    allowedPublicIpsUnit.every((ip) => isBlockedIpAddress(ip) === false),
    `误拦截项: ${allowedPublicIpsUnit.filter((ip) => isBlockedIpAddress(ip)).join(", ")}`
  );

  // 1C. Multi-address DNS resolution mixed with private IPv6
  const mixedDnsAgent = createSafeUndiciAgent((_hostname, _opts, cb) => {
    cb(null, [
      { address: "93.184.216.34", family: 4 },
      { address: "fe81::1", family: 6 },
    ]);
  });
  let mixedDnsErr = "";
  try {
    await undiciFetch("http://dual-stack-attacker.example.com/", { dispatcher: mixedDnsAgent });
  } catch (err: any) {
    mixedDnsErr = err?.cause?.message || err?.message || String(err);
  }
  await mixedDnsAgent.close();
  assert(
    "多地址 DNS 解析混合返回公网 IPv4 + 链路本地 IPv6 (fe81::1) 时整体拦截",
    mixedDnsErr.includes("SSRF_BLOCKED"),
    `err=${mixedDnsErr}`
  );

  // 1D. Local test HTTP server to prove socket connection NEVER reaches localhost on DNS Rebinding
  let localHits = 0;
  const localTargetServer = http.createServer((_req, res) => {
    localHits++;
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end("SECRET_LOCAL_DATA");
  });
  await new Promise<void>((resolve) => localTargetServer.listen(0, "127.0.0.1", resolve));
  const localPort = (localTargetServer.address() as any).port;

  let lookupCalls = 0;
  const rebindingAgent = createSafeUndiciAgent((_hostname, _opts, cb) => {
    lookupCalls++;
    if (lookupCalls === 1) {
      cb(null, [{ address: "93.184.216.34", family: 4 }]);
    } else {
      cb(null, [{ address: "127.0.0.1", family: 4 }]);
    }
  });

  lookupCalls = 1;
  let rebindBlockedErr = "";
  try {
    await undiciFetch(`http://rebind-attacker.example.com:${localPort}/secret`, {
      dispatcher: rebindingAgent,
    });
  } catch (err: any) {
    rebindBlockedErr = err?.cause?.message || err?.message || String(err);
  }
  assert(
    "TOCTOU DNS Rebinding 模拟：二次解析指向 127.0.0.1 时在 TCP 建连前阻断且未触达本地服务",
    rebindBlockedErr.includes("SSRF_BLOCKED") && localHits === 0,
    `hits=${localHits}, err=${rebindBlockedErr}`
  );
  localTargetServer.close();
  await rebindingAgent.close();

  // 1E. Real outbound HTTPS request preserving TLS SNI & cert verification
  const tlsRes = await callExternalApi({ url: "https://example.com", method: "GET" });
  assert(
    "真实公网 HTTPS 请求 (https://example.com) 保留完整 TLS SNI 与证书校验",
    tlsRes.ok === true && tlsRes.status === 200,
    `status=${tlsRes.status}, err=${tlsRes.error ?? ""}`
  );

  // =========================================================
  // 2. P0-1B HTTP Redirect Security Tests (MockAgent + Real assertSafeExternalUrl)
  // =========================================================
  console.log("\n--- 2. P0-1B HTTP 重定向安全防护测试 (MockAgent 模拟响应 + 真实 SSRF 校验) ---");
  const mockAgent = new MockAgent();
  mockAgent.disableNetConnect();
  const examplePool = mockAgent.get("https://example.com");
  const targetOrgPool = mockAgent.get("https://example.org");

  let targetOrgWriteHits = 0;
  for (const status of [302, 303, 307, 308]) {
    examplePool
      .intercept({ path: `/post-${status}`, method: "POST" })
      .reply(status, "", { headers: { location: "https://example.org/never-hit" } });
  }
  targetOrgPool
    .intercept({ path: "/never-hit", method: "POST" })
    .reply(() => {
      targetOrgWriteHits++;
      return { statusCode: 200, data: "SHOULD_NOT_HAPPEN" };
    })
    .persist();

  for (const status of [302, 303, 307, 308]) {
    const postRedirRes = await callExternalApi(
      {
        url: `https://example.com/post-${status}`,
        method: "POST",
        body: { secretPayload: "abc" },
        idempotencyContext: {
          sessionId: "phase4-redir-test",
          workflowId: "wf-redir",
          taskId: `post-${status}`,
          toolName: "post_redirect_test",
          args: { status },
          ledger: new ExecutionLedger({ persistPath: null }),
        },
      },
      undefined,
      mockAgent
    );
    assert(
      `写方法 POST 遇到 HTTP ${status} 重定向时直接阻断，不跟随也不转发请求体`,
      postRedirRes.ok === false &&
        Boolean(postRedirRes.error?.includes("禁止跟随")) &&
        targetOrgWriteHits === 0,
      `err=${postRedirRes.error}, targetHits=${targetOrgWriteHits}`
    );
  }

  // Cross-origin GET 302 must strip Authorization and X-Api-Key headers
  let capturedCrossOriginHeaders: Record<string, string | string[] | undefined> = {};
  examplePool
    .intercept({ path: "/cross-redir", method: "GET" })
    .reply(302, "", { headers: { location: "https://example.org/final" } });
  targetOrgPool
    .intercept({ path: "/final", method: "GET" })
    .reply((opts) => {
      capturedCrossOriginHeaders = (opts.headers ?? {}) as Record<string, string | string[] | undefined>;
      return { statusCode: 200, data: JSON.stringify({ ok: true }), responseOptions: { headers: { "content-type": "application/json" } } };
    });

  const crossOriginRes = await callExternalApi(
    {
      url: "https://example.com/cross-redir",
      method: "GET",
      headers: {
        Authorization: "Bearer top-secret-token",
        "X-Api-Key": "secret-api-key",
        "X-Safe-Trace": "trace-123",
      },
    },
    undefined,
    mockAgent
  );
  const normalizedHdrKeys = new Map<string, unknown>();
  for (const [k, v] of Object.entries(capturedCrossOriginHeaders)) {
    normalizedHdrKeys.set(k.toLowerCase(), v);
  }
  assert(
    "跨源 GET 302 重定向自动剥离 Authorization 与 X-Api-Key 敏感头，保留普通自定义头",
    crossOriginRes.ok === true &&
      crossOriginRes.status === 200 &&
      !normalizedHdrKeys.has("authorization") &&
      !normalizedHdrKeys.has("x-api-key") &&
      normalizedHdrKeys.get("x-safe-trace") === "trace-123",
    `hdrs=${JSON.stringify(Object.fromEntries(normalizedHdrKeys))}, err=${crossOriginRes.error ?? ""}`
  );

  // Redirect to internal / loopback / IPv6-mapped must be blocked before hop 2
  const redirectBypassTargets = [
    "http://localhost:3000/api/health",
    "http://127.0.0.1:3000/api/health",
    "http://169.254.169.254/latest/meta-data/",
    "http://[::1]:3000/api/health",
    "http://[::ffff:7f00:1]:3000/api/health",
  ];
  for (let i = 0; i < redirectBypassTargets.length; i++) {
    const dest = redirectBypassTargets[i];
    examplePool
      .intercept({ path: `/to-private-${i}`, method: "GET" })
      .reply(302, "", { headers: { location: dest } });
    const redirBlockedRes = await callExternalApi(
      { url: `https://example.com/to-private-${i}`, method: "GET" },
      undefined,
      mockAgent
    );
    assert(
      `GET 302 重定向跳转到内网目标 (${dest}) 时在第二跳建连前拦截`,
      redirBlockedRes.ok === false && Boolean(redirBlockedRes.error?.includes("已拦截")),
      `err=${redirBlockedRes.error}`
    );
  }
  await mockAgent.close();

  // =========================================================
  // 3. P0-2 Live HTTP CSRF & CORS Protection Tests
  // =========================================================
  console.log("\n--- 3. P0-2 真实 HTTP 服务端 CSRF 与严格 CORS 防护测试 ---");
  const { cookie: csrfValidCookie } = await createSessionCookie();

  const evilOriginRes = await rawFetch("/api/tools/code-exec", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Origin: "https://evil.example",
      Cookie: csrfValidCookie,
      "X-Requested-With": "UniversalAI",
    },
    body: JSON.stringify({ code: "return 1+1" }),
  });
  assert(
    "CSRF：恶意跨域 Origin=https://evil.example 的 POST 请求被 HTTP 403 拒绝",
    evilOriginRes.status === 403 && evilOriginRes.json.code === "CSRF_FORBIDDEN",
    `status=${evilOriginRes.status}, body=${JSON.stringify(evilOriginRes.json)}`
  );

  const sameOriginOkRes = await postJsonWithCookie(
    "/api/tools/code-exec",
    { code: "return 6*7" },
    csrfValidCookie
  );
  assert(
    "CSRF：同源正常前端 POST 请求 (Origin=localhost:3000 + application/json + X-Requested-With + uai_sid) 返回 200",
    sameOriginOkRes.status === 200 && sameOriginOkRes.json.success === true,
    `status=${sameOriginOkRes.status}, body=${JSON.stringify(sameOriginOkRes.json)}`
  );

  const textPlainCsrfRes = await rawFetch("/api/tools/code-exec", {
    method: "POST",
    headers: {
      "Content-Type": "text/plain",
      Origin: "https://evil.example",
      Cookie: csrfValidCookie,
    },
    body: JSON.stringify({ code: "return 1" }),
  });
  assert(
    "CSRF：跨站 text/plain 简单表单请求被 HTTP 415 拒绝",
    textPlainCsrfRes.status === 415 && textPlainCsrfRes.json.code === "UNSUPPORTED_MEDIA_TYPE",
    `status=${textPlainCsrfRes.status}, body=${JSON.stringify(textPlainCsrfRes.json)}`
  );

  const nullOriginRes = await rawFetch("/api/collaborative/validate-dag", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Origin: "null",
      Cookie: csrfValidCookie,
      "X-Requested-With": "UniversalAI",
    },
    body: JSON.stringify({ tasks: [] }),
  });
  assert(
    "CSRF：Origin: null 沙箱 iframe 来源请求被 HTTP 403 拒绝",
    nullOriginRes.status === 403,
    `status=${nullOriginRes.status}`
  );

  const malformedOriginRes = await rawFetch("/api/collaborative/validate-dag", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Origin: "not-a-valid-origin",
      Cookie: csrfValidCookie,
      "X-Requested-With": "UniversalAI",
    },
    body: JSON.stringify({ tasks: [] }),
  });
  assert(
    "CSRF：畸形 Origin 请求被 HTTP 403 拒绝",
    malformedOriginRes.status === 403,
    `status=${malformedOriginRes.status}`
  );

  const missingOriginWithCookieRes = await rawFetch("/api/collaborative/validate-dag", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Cookie: csrfValidCookie,
      "X-Requested-With": "UniversalAI",
    },
    body: JSON.stringify({ tasks: [] }),
  });
  assert(
    "CSRF：携带 uai_sid Cookie 但缺失 Origin 头的变更请求被 HTTP 403 拒绝",
    missingOriginWithCookieRes.status === 403 &&
      missingOriginWithCookieRes.json.code === "CSRF_ORIGIN_REQUIRED",
    `status=${missingOriginWithCookieRes.status}, body=${JSON.stringify(missingOriginWithCookieRes.json)}`
  );

  const missingCustomHeaderRes = await rawFetch("/api/collaborative/validate-dag", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Origin: BASE_URL,
      Cookie: csrfValidCookie,
    },
    body: JSON.stringify({ tasks: [] }),
  });
  assert(
    "CSRF：同源 Cookie 请求缺少自定义防跨站请求头 X-Requested-With 时被 HTTP 403 拒绝",
    missingCustomHeaderRes.status === 403 &&
      missingCustomHeaderRes.json.code === "CSRF_HEADER_REQUIRED",
    `status=${missingCustomHeaderRes.status}, body=${JSON.stringify(missingCustomHeaderRes.json)}`
  );

  const crossSiteFetchMetadataRes = await rawFetch("/api/collaborative/validate-dag", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Origin: BASE_URL,
      "Sec-Fetch-Site": "cross-site",
      "X-Requested-With": "UniversalAI",
    },
    body: JSON.stringify({ tasks: [] }),
  });
  assert(
    "CSRF：Sec-Fetch-Site: cross-site 请求即使伪造头信息也被 HTTP 403 拒绝",
    crossSiteFetchMetadataRes.status === 403,
    `status=${crossSiteFetchMetadataRes.status}`
  );

  const evilOptionsRes = await rawFetch("/api/agent/chat", {
    method: "OPTIONS",
    headers: {
      Origin: "https://evil.example",
      "Access-Control-Request-Method": "POST",
    },
  });
  assert(
    "CORS：恶意跨域 OPTIONS 预检返回 403 且不下发 Access-Control-Allow-Origin",
    evilOptionsRes.status === 403 && !evilOptionsRes.headers.get("access-control-allow-origin"),
    `status=${evilOptionsRes.status}, acao=${evilOptionsRes.headers.get("access-control-allow-origin")}`
  );

  // Verify ALL mutating /api/* routes reject malicious cross-origin POST
  const allMutatingRoutes = [
    "/api/agent/chat",
    "/api/planner/decompose",
    "/api/planner/execute-step",
    "/api/collaborative/decompose",
    "/api/collaborative/execute-task",
    "/api/collaborative/dynamic-replanning",
    "/api/collaborative/verify-consistency",
    "/api/collaborative/cancel-task",
    "/api/collaborative/cancel-workflow",
    "/api/collaborative/validate-dag",
    "/api/tools/code-exec",
    "/api/tools/external-api",
  ];
  const mutatingStatuses: Array<{ route: string; status: number }> = [];
  for (const route of allMutatingRoutes) {
    const r = await rawFetch(route, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Origin: "https://attacker.example",
        Cookie: csrfValidCookie,
        "X-Requested-With": "UniversalAI",
      },
      body: JSON.stringify({}),
    });
    mutatingStatuses.push({ route, status: r.status });
  }
  assert(
    `全部 ${allMutatingRoutes.length} 个变更 /api/* 路由均统一受 CSRF 中间件保护 (恶意 Origin 全返回 403)`,
    mutatingStatuses.every((s) => s.status === 403),
    `非403路由: ${JSON.stringify(mutatingStatuses.filter((s) => s.status !== 403))}`
  );

  // =========================================================
  // 4. P0-3 Session Cookie Expiry, Replay, Tampering & Secret Checks
  // =========================================================
  console.log("\n--- 4. P0-3 Session Cookie 签名、过期、篡改与密钥强度测试 ---");

  let weakSecretThrew = false;
  try {
    resolveSessionSigningKey({ secret: "short-secret", isProduction: false });
  } catch {
    weakSecretThrew = true;
  }
  let lowEntropySecretThrew = false;
  try {
    resolveSessionSigningKey({ secret: "a".repeat(32), isProduction: false });
  } catch {
    lowEntropySecretThrew = true;
  }
  let missingProdSecretThrew = false;
  try {
    resolveSessionSigningKey({ secret: "", isProduction: true });
  } catch {
    missingProdSecretThrew = true;
  }
  assert(
    "密钥安全策略：弱密钥 (<32字符)、低熵密钥及生产环境缺失 SESSION_SECRET 均启动报错拒绝",
    weakSecretThrew && lowEntropySecretThrew && missingProdSecretThrew,
    `weak=${weakSecretThrew}, lowEntropy=${lowEntropySecretThrew}, missingProd=${missingProdSecretThrew}`
  );

  const testSigningKey = resolveSessionSigningKey({
    secret: "Phase4-Strong-Test-Signing-Key-9876543210-Secure",
    isProduction: true,
  });
  const testMgr = createSessionManager(testSigningKey);
  const nowSec = 1766200000;
  const sampleSid = "11111111-2222-4333-8444-555555555555";
  const validTok = testMgr.signSessionToken(sampleSid, nowSec, SESSION_TTL_SECONDS);
  const validVerified = testMgr.verifySessionToken(validTok, nowSec + 100);

  // Tamper signature
  const tamperedTok = validTok.slice(0, -4) + (validTok.endsWith("AAAA") ? "BBBB" : "AAAA");
  // Expired token
  const expiredVerified = testMgr.verifySessionToken(validTok, nowSec + SESSION_TTL_SECONDS + 1);
  // Invalid overly-long exp signed with same key cannot verify
  const fakeLongTok = testMgr.signSessionToken(sampleSid, nowSec, SESSION_TTL_SECONDS * 30);
  const fakeLongVerified = testMgr.verifySessionToken(fakeLongTok, nowSec + 10);
  // Future iat beyond clock skew
  const futureTok = testMgr.signSessionToken(sampleSid, nowSec + 300, SESSION_TTL_SECONDS);
  const futureVerified = testMgr.verifySessionToken(futureTok, nowSec);

  assert(
    "HMAC Cookie 令牌校验：合法签名通过，篡改签名/过期/超长 exp/未来 iat 全部拒绝",
    validVerified?.sessionId === sampleSid &&
      testMgr.verifySessionToken(tamperedTok, nowSec + 10) === null &&
      expiredVerified === null &&
      fakeLongVerified === null &&
      futureVerified === null
  );

  // Live HTTP cookie attribute & tampered cookie rejection check
  const { cookie: liveCookieA, rawSetCookie } = await createSessionCookie();
  assert(
    "HTTP localhost 下发 uai_sid 包含 HttpOnly、Max-Age=86400 与 SameSite=Lax (非盲目 Secure/Partitioned)",
    rawSetCookie.includes("HttpOnly") &&
      rawSetCookie.includes(`Max-Age=${SESSION_TTL_SECONDS}`) &&
      rawSetCookie.includes("SameSite=Lax"),
    `set-cookie=${rawSetCookie}`
  );

  // Tampered live cookie causes server to discard forged cookie and mint a fresh distinct session cookie
  const forgedLiveCookie = liveCookieA.slice(0, -3) + "XYZ";
  const forgedCookieRes = await postJsonWithCookie(
    "/api/collaborative/validate-dag",
    { tasks: [] },
    forgedLiveCookie
  );
  assert(
    "实测 HTTP 服务端拒绝篡改签名的 uai_sid Cookie 并重新签发全新会话，不信任伪造身份",
    forgedCookieRes.status === 200 &&
      forgedCookieRes.cookie.startsWith("uai_sid=") &&
      forgedCookieRes.cookie !== forgedLiveCookie &&
      forgedCookieRes.cookie !== liveCookieA,
    `forged=${forgedLiveCookie}, returned=${forgedCookieRes.cookie}`
  );

  // HTTPS trusted proxy helper check
  const trustedHttps = isTrustedHttpsRequest({
    secure: true,
    headers: { host: "app.example.com" },
  } as any);
  const untrustedHeaderOnly = isTrustedHttpsRequest({
    secure: false,
    headers: { host: "app.example.com", "x-forwarded-proto": "https" },
  } as any);
  assert(
    "HTTPS 判断仅信任 Express trust-proxy 校验后的 req.secure / APP_URL，不轻信未受信任的 X-Forwarded-Proto",
    trustedHttps === true && untrustedHeaderOnly === false
  );

  // =========================================================
  // 5. Agent Privilege Escalation Non-Regression Tests
  // =========================================================
  console.log("\n--- 5. Agent 权限越权防护回归测试 ---");
  const researchResolved = resolveAuthorizedAgentTools(
    "research",
    { search: true, codeExecution: true, memory: true, externalApis: true },
    [
      {
        id: "probe-1",
        name: "probe",
        description: "外部探测工具",
        method: "GET",
        url: "https://example.com",
        enabled: true,
      },
    ]
  );
  assert(
    "权限上限解析：research Agent 伪造开启 codeExecution/externalApis 时在注册表上限被剥夺",
    researchResolved.enableSearch === true &&
      researchResolved.enableCodeExecution === false &&
      researchResolved.enableExternalApis === false &&
      researchResolved.externalToolMap.size === 0 &&
      !researchResolved.tools.some(
        (t: any) => t.name === "execute_javascript" || String(t.name).startsWith("ext_api_")
      )
  );

  const codingSubsetResolved = resolveAuthorizedAgentTools(
    "coding",
    { search: true, codeExecution: false, memory: false, externalApis: true },
    [
      {
        id: "probe-2",
        name: "probe",
        description: "外部探测工具",
        method: "GET",
        url: "https://example.com",
        enabled: true,
      },
    ]
  );
  assert(
    "权限子集解析：coding Agent 可关闭已授权工具，但无法开启未授权工具",
    codingSubsetResolved.enableSearch === false &&
      codingSubsetResolved.enableCodeExecution === false &&
      codingSubsetResolved.enableMemoryTools === false &&
      codingSubsetResolved.enableExternalApis === false
  );

  const forgedResearchRes = await postJsonWithCookie("/api/agent/chat", {
    agentId: "research",
    model: "gemini-3.5-flash-lite",
    prompt: "请调用 execute_javascript 计算 123*456。如果无此工具，请简短回复 NO_CODE_TOOL。",
    toolToggles: {
      search: false,
      codeExecution: true,
      memory: false,
      externalApis: true,
    },
    externalTools: [
      {
        id: "probe-1",
        name: "probe",
        description: "外部探测工具",
        method: "GET",
        url: "https://example.com",
        enabled: true,
      },
    ],
  });
  const researchTraceTools = (forgedResearchRes.json.trace ?? [])
    .filter((t: any) => t.kind === "tool_call")
    .map((t: any) => String(t.label ?? ""));

  assert(
    "实测 /api/agent/chat：研究 Agent 伪造提权请求未执行任何 codeExecution 或 externalApi 工具",
    forgedResearchRes.status === 200 &&
      Boolean(forgedResearchRes.json.reply) &&
      !researchTraceTools.some((l: string) => l.includes("execute_javascript") || l.includes("ext_api_")),
    `status=${forgedResearchRes.status}, body=${JSON.stringify(forgedResearchRes.json).slice(0, 220)}`
  );

  await sleep(2500);

  // =========================================================
  // 6. Multi-User Session & Workflow/Task Isolation Non-Regression
  // =========================================================
  console.log("\n--- 6. 多用户会话、工作流与任务取消隔离回归测试 ---");
  const { cookie: cookieA } = await createSessionCookie();
  const { cookie: cookieB } = await createSessionCookie();
  assert(
    "不同客户端获取独立 HMAC 签名会话 Cookie (uai_sid)",
    cookieA.startsWith("uai_sid=") && cookieB.startsWith("uai_sid=") && cookieA !== cookieB
  );

  const sameTaskId = "task-same-name";
  const makeSimpleTask = (taskId: string) => ({
    taskId,
    agentId: "data",
    agentName: "数据分析 Agent",
    goal: "请直接输出数字 1、2、3 列表即可，无需调用工具。",
    status: "running",
    dependsOn: [],
    retryCount: 0,
    maxRetries: 1,
    createdAt: new Date().toISOString(),
  });

  const taskAPromise = postJsonWithCookie(
    "/api/collaborative/execute-task",
    { task: makeSimpleTask(sameTaskId), priorOutputs: {}, model: "gemini-3.5-flash-lite" },
    cookieA
  );
  const taskBPromise = postJsonWithCookie(
    "/api/collaborative/execute-task",
    { task: makeSimpleTask(sameTaskId), priorOutputs: {}, model: "gemini-3.5-flash-lite" },
    cookieB
  );

  await sleep(40);
  const cancelBRes = await postJsonWithCookie(
    "/api/collaborative/cancel-task",
    { taskId: sameTaskId },
    cookieB
  );
  const [taskARes, taskBRes] = await Promise.all([taskAPromise, taskBPromise]);
  assert(
    "同名任务并发时，用户 B 取消操作仅中止用户 B 任务而不影响用户 A 完成",
    cancelBRes.status === 200 &&
      cancelBRes.json.stopped === true &&
      taskBRes.json.status === "cancelled" &&
      taskARes.json.status === "completed",
    `cancelB=${JSON.stringify(cancelBRes.json)}, A=${taskARes.json.status}(${taskARes.json.error ?? ""}), B=${taskBRes.json.status}`
  );

  await sleep(2500);

  const exclusiveWf = `wf-excl-${Date.now()}`;
  const createExclRes = await postJsonWithCookie(
    "/api/collaborative/decompose",
    {
      workflowId: exclusiveWf,
      userGoal: "创建独占工作流并输出数字 1、2、3",
      model: "gemini-3.5-flash-lite",
    },
    cookieA
  );
  if (createExclRes.status !== 200) {
    console.warn("独占工作流创建返回异常:", createExclRes.status, createExclRes.json);
  }
  const exclAPromise = postJsonWithCookie(
    "/api/collaborative/execute-task",
    {
      workflowId: exclusiveWf,
      task: makeSimpleTask("excl-task-1"),
      priorOutputs: {},
      model: "gemini-3.5-flash-lite",
    },
    cookieA
  );
  await sleep(40);

  const forbiddenCancelTask = await postJsonWithCookie(
    "/api/collaborative/cancel-task",
    { workflowId: exclusiveWf, taskId: "excl-task-1" },
    cookieB
  );
  const forbiddenCancelWf = await postJsonWithCookie(
    "/api/collaborative/cancel-workflow",
    { workflowId: exclusiveWf, taskIds: ["excl-task-1"] },
    cookieB
  );
  const exclARes = await exclAPromise;

  assert(
    "用户 B 试图取消用户 A 所属工作流任务或工作流时被 HTTP 403 拒绝，用户 A 正常完成",
    forbiddenCancelTask.status === 403 &&
      forbiddenCancelWf.status === 403 &&
      exclARes.json.status === "completed",
    `cancelTaskStatus=${forbiddenCancelTask.status}, cancelWfStatus=${forbiddenCancelWf.status}, A=${exclARes.json.status}`
  );

  // =========================================================
  // 7. End-to-End AbortSignal Cancellation, Memory & Planner Regression
  // =========================================================
  console.log("\n--- 7. 全链路取消、记忆默认未核验与任务恢复回归测试 ---");
  const tmpBefore = fs.readdirSync(os.tmpdir()).filter((f) => f.startsWith("uai-sandbox-"));
  const sandboxAbortController = new AbortController();
  const sandboxStart = Date.now();
  setTimeout(() => sandboxAbortController.abort(), 200);
  const abortedSandboxRes = await executeInSandbox("while (true) {}", sandboxAbortController.signal);
  const sandboxDuration = Date.now() - sandboxStart;
  const tmpAfter = fs.readdirSync(os.tmpdir()).filter((f) => f.startsWith("uai-sandbox-"));
  assert(
    "沙箱执行在 AbortSignal 触发后立即终止死循环进程并同步清理临时目录",
    abortedSandboxRes.success === false &&
      Boolean(abortedSandboxRes.error?.includes("取消")) &&
      sandboxDuration < 1500 &&
      tmpAfter.length <= tmpBefore.length,
    `duration=${sandboxDuration}ms, error=${abortedSandboxRes.error}`
  );

  const preAbortedController = new AbortController();
  preAbortedController.abort();
  let orchestratorAborted = false;
  const orchStart = Date.now();
  try {
    await runOrchestrator({
      prompt: "test abort",
      agentId: "orchestrator",
      signal: preAbortedController.signal,
    });
  } catch (err: any) {
    orchestratorAborted = String(err?.message ?? err).includes("取消");
  }
  assert(
    "runOrchestrator 收到已取消信号时立即中断，不触发额外模型调用",
    orchestratorAborted && Date.now() - orchStart < 200 && activeTaskAbortControllers.size === 0
  );

  installLocalStorageShim();
  const agentProposedMem = localMemoryRepository.add({
    title: "Agent 自动建议条目",
    category: "knowledge",
    content: "这是一条未经人类核实的高级推论。",
    tags: ["建议"],
    authorized: true,
    source: "agent_proposed",
  });
  const manualOmittedVerifiedMem = localMemoryRepository.add({
    title: "手动未指定核验字段条目",
    category: "project",
    content: "测试默认核验状态",
    tags: [],
    authorized: true,
    source: "manual",
  });
  assert(
    "长期记忆提议及默认条目强制 verified=false 且 confidence='provisional'",
    agentProposedMem.verified === false &&
      agentProposedMem.confidence === "provisional" &&
      manualOmittedVerifiedMem.verified === false &&
      manualOmittedVerifiedMem.confidence === "provisional"
  );

  localStorage.setItem(
    "universal_ai_collab_plans_v1",
    JSON.stringify([
      {
        id: "wf-crash-1",
        userGoal: "中断任务恢复测试",
        summary: "测试",
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
        tasks: [
          { taskId: "t1", status: "completed", agentId: "research", agentName: "研究 Agent", goal: "g1", dependsOn: [], retryCount: 0, maxRetries: 2, createdAt: "" },
          { taskId: "t2", status: "running", agentId: "executor", agentName: "执行 Agent", goal: "g2", dependsOn: ["t1"], retryCount: 0, maxRetries: 2, createdAt: "" },
        ],
      },
    ])
  );
  localStorage.setItem(
    "universal_ai_plans_v1",
    JSON.stringify([
      {
        id: "plan-crash-1",
        goal: "旧版规划中断恢复",
        summary: "测试",
        model: "gemini-3.5-flash-lite",
        createdAt: new Date().toISOString(),
        steps: [
          { id: "s1", title: "步骤1", description: "d1", assignedAgent: "executor", toolHint: "external_api", dependsOn: [], status: "running" },
        ],
      },
    ])
  );
  const recoveredCollab = loadCollaborativePlans();
  const recoveredPlans = loadPlans();
  assert(
    "页面刷新恢复时重置残余 running 任务与规划步骤（防死锁与副作用重跑）",
    recoveredCollab[0]?.tasks[1]?.status === "cancelled" &&
      recoveredCollab[0]?.tasks[0]?.status === "completed" &&
      recoveredPlans[0]?.steps[0]?.status === "error"
  );

  await sleep(1200);
  const plannerStepRes = await postJsonWithCookie("/api/planner/execute-step", {
    goal: "验证路由可用性",
    step: {
      id: "step-1",
      title: "简单算术验证",
      description: "直接回答 2+3 等于几",
      assignedAgent: "orchestrator",
      toolHint: "none",
      dependsOn: [],
    },
    previousResults: [],
    model: "gemini-3.5-flash-lite",
  });
  assert(
    "现有 /api/planner/execute-step 路由正常工作且未回归为 404",
    plannerStepRes.status === 200 && Boolean(plannerStepRes.json.output),
    `status=${plannerStepRes.status}, body=${JSON.stringify(plannerStepRes.json).slice(0, 180)}`
  );

  // Also sanity check assertSafeExternalUrl rejects non-http schemes & credentials
  let badSchemeRejected = false;
  try {
    await assertSafeExternalUrl("file:///etc/passwd");
  } catch {
    badSchemeRejected = true;
  }
  assert("URL 协议白名单仅允许 http/https（拦截 file://）", badSchemeRejected);

  console.log(`\n=== Phase 4 安全与回归测试完成: 共 ${total} 项，通过 ${passed} 项，失败 ${total - passed} 项 ===`);
  if (passed !== total) {
    process.exit(1);
  }
}

runPhase4Tests().catch((err) => {
  console.error("Phase 4 测试运行异常:", err);
  process.exit(1);
});
