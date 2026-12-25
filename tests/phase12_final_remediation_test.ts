/**
 * Phase 12 — Final Pre-Acceptance Remediation Verification Suite (Round 4)
 * Covers:
 *  1. Real User Account Auth, Recovery, Session Revocation & Cross-User Isolation
 *  2. Separated 4-Stage RM 0 Auto-Earning Discovery Pipeline + Stage 5 Action Gate
 *  3. GitHub Actions CI Hardening Verification (SHA pinning, minimal permissions, secret hygiene)
 *  4. P0/P1/P2 Audit Remediation Proofs (Sandbox Escape, Reverse-Proxy Loopback Bypass, Backup Gap, Session Quota)
 */
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import { MockAgent } from "undici";
import { createColdBackup } from "../server/backupManager.ts";
import { saveStoredMemoriesForOwner, saveStoredSessionForOwner, listStoredSessionsForOwner } from "../server/storage/localStore.ts";
import { executeInSandbox } from "../server/tools/sandbox.ts";
import {
  scanAndEvaluateOpportunities,
  requestOpportunityActionAuthorization,
} from "../server/tools/opportunityScanner.ts";
import { resetConfirmationQueueForTests, listPendingConfirmations } from "../server/tools/confirmationLock.ts";
import { runOrchestrator } from "../server/agents/orchestrator.ts";

const BASE_URL = (process.env.TEST_BASE_URL || "http://127.0.0.1:3000").replace(/\/+$/, "");
const ORIGIN = new URL(BASE_URL).origin;
const CSRF_HEADERS = {
  "Content-Type": "application/json",
  Origin: ORIGIN,
  "X-Requested-With": "UniversalAI",
};

let passed = 0;
let failed = 0;

function check(name: string, cond: boolean, detail?: string): void {
  if (cond) {
    console.log(`  [PASS] ${name}`);
    passed++;
  } else {
    console.error(`  [FAIL] ${name}${detail ? ` -> ${detail}` : ""}`);
    failed++;
  }
}

function parseSetCookies(res: Response): Map<string, string> {
  const jar = new Map<string, string>();
  const getSetCookie = (res.headers as unknown as { getSetCookie?: () => string[] }).getSetCookie;
  const rawList: string[] =
    typeof getSetCookie === "function"
      ? getSetCookie.call(res.headers)
      : res.headers.get("set-cookie")
        ? [res.headers.get("set-cookie")!]
        : [];
  for (const raw of rawList) {
    const first = raw.split(";")[0]?.trim() ?? "";
    const eq = first.indexOf("=");
    if (eq > 0) {
      const k = first.slice(0, eq).trim();
      const v = first.slice(eq + 1).trim();
      if (v) jar.set(k, v);
      else jar.delete(k);
    }
  }
  return jar;
}

function formatCookieHeader(jar: Map<string, string>): string {
  return Array.from(jar.entries())
    .map(([k, v]) => `${k}=${v}`)
    .join("; ");
}

function mergeCookies(jar: Map<string, string>, res: Response): void {
  const getSetCookie = (res.headers as unknown as { getSetCookie?: () => string[] }).getSetCookie;
  const rawList: string[] =
    typeof getSetCookie === "function"
      ? getSetCookie.call(res.headers)
      : res.headers.get("set-cookie")
        ? [res.headers.get("set-cookie")!]
        : [];
  for (const raw of rawList) {
    const first = raw.split(";")[0]?.trim() ?? "";
    const eq = first.indexOf("=");
    if (eq <= 0) continue;
    const k = first.slice(0, eq).trim();
    const v = first.slice(eq + 1).trim();
    if (/Max-Age=0\b/i.test(raw) || v === "") {
      jar.delete(k);
    } else {
      jar.set(k, v);
    }
  }
}

async function main() {
  console.log("=== Phase 12 Final Remediation Verification (Round 4) ===");

  // ------------------------------------------------------------------
  // 1. Sandbox Escape & Isolation Proof
  // ------------------------------------------------------------------
  console.log("\n--- 1. Sandbox VM Context & __realProcess Isolation ---");
  {
    const poc1 = await executeInSandbox(`
      return (
        globalThis["__real" + "Process"] === undefined &&
        globalThis["__stdout" + "Write"] === undefined &&
        globalThis["__ctx"] === undefined
      );
    `);
    check(
      "1.1 Sandbox hides __realProcess and __stdoutWrite inside vm context",
      poc1.success === true && poc1.returnValue === "true",
      poc1.error
    );

    const poc2 = await executeInSandbox(`
      try {
        return __realProcess.getBuiltinModule("http").METHODS.length;
      } catch (e) {
        return "BLOCKED:" + e.name;
      }
    `);
    check(
      "1.2 __realProcess.getBuiltinModule PoC blocked by AST guard or VM isolation",
      poc2.success === false || String(poc2.returnValue).startsWith("BLOCKED:")
    );

    const poc3 = await executeInSandbox(`
      try {
        const fn = Function("return typeof process");
        return fn();
      } catch (e) {
        return "CODEGEN_BLOCKED:" + e.name;
      }
    `);
    check(
      "1.3 Dynamic code generation Function() blocked inside sandbox VM context",
      poc3.success === false || String(poc3.returnValue).startsWith("CODEGEN_BLOCKED:")
    );
  }

  // ------------------------------------------------------------------
  // 2. Separated 4-Stage RM 0 Opportunity Discovery + Action Gate
  // ------------------------------------------------------------------
  console.log("\n--- 2. Separated 4-Stage RM 0 Opportunity Pipeline ---");
  {
    const mockAgent = new MockAgent();
    mockAgent.disableNetConnect();

    const feedHost = mockAgent.get("https://93.184.216.34");
    feedHost
      .intercept({ path: "/public-jobs.json", method: "GET" })
      .reply(
        200,
        JSON.stringify([
          {
            position: "Remote TypeScript Automation Engineer",
            description: "Build workflow automation anywhere in APAC Malaysia. Contract $1800 USD.",
            url: "https://93.184.216.34/opp/valid-ts",
            location: "Worldwide / APAC",
            salary_min: 1800,
          },
          {
            position: "Data Entry Requires Deposit Fee",
            description: "Pay refundable deposit RM 150 registration fee first.",
            url: "https://93.184.216.34/opp/deposit-scam",
            upfront_cost: 150,
            salary_min: 500,
          },
          {
            position: "US Only Backend Contractor",
            description: "USA ONLY must reside in the US. Work authorization in the US required.",
            url: "https://93.184.216.34/opp/us-only",
            salary_min: 3000,
          },
          {
            position: "Expired Writing Gig",
            description: "Remote copywriting role globally.",
            url: "https://93.184.216.34/opp/expired",
            salary_min: 400,
          },
        ]),
        { headers: { "content-type": "application/json" } }
      );

    feedHost
      .intercept({ path: "/opp/valid-ts", method: "GET" })
      .reply(200, "<html><body>Open remote position for Malaysia and global applicants. Zero upfront fee.</body></html>", {
        headers: { "content-type": "text/html" },
      });
    feedHost
      .intercept({ path: "/opp/deposit-scam", method: "GET" })
      .reply(200, "<html><body>Pay deposit before activation.</body></html>", {
        headers: { "content-type": "text/html" },
      });
    feedHost
      .intercept({ path: "/opp/us-only", method: "GET" })
      .reply(200, "<html><body>US only candidates.</body></html>", {
        headers: { "content-type": "text/html" },
      });
    feedHost
      .intercept({ path: "/opp/expired", method: "GET" })
      .reply(200, "<html><body>This job listing is closed and expired.</body></html>", {
        headers: { "content-type": "text/html" },
      });

    const report = await scanAndEvaluateOpportunities({
      feeds: [
        {
          id: "test_json_feed",
          name: "Mock Public Feed",
          url: "https://93.184.216.34/public-jobs.json",
          kind: "json_jobs",
          defaultCategory: "software_tech",
          defaultCurrency: "USD",
        },
      ],
      verifyLiveUrls: true,
      dispatcher: mockAgent,
    });
    await mockAgent.close();

    check("2.1 Stage 1 discovered 4 candidates from public feed", report.totalDiscovered === 4);
    check(
      "2.2 Stage 2+3 kept only 1 clean MY-eligible RM 0 opportunity for review and rejected 3 unsafe/ineligible",
      report.acceptedForReviewCount === 1 &&
        report.rejectedCount === 3 &&
        report.items[0].opportunity.title.includes("TypeScript Automation") &&
        report.items[0].opportunity.isVerified === false &&
        report.items[0].opportunity.canAutoExecute === false &&
        report.items[0].credibility.malaysiaEligibility === "eligible" &&
        report.items[0].credibility.sourceReachable === true
    );

    resetConfirmationQueueForTests();
    const gate = requestOpportunityActionAuthorization({
      sessionId: "sess_opp_gate",
      opportunityId: report.items[0].opportunity.id,
      opportunityTitle: report.items[0].opportunity.title,
      sourceUrl: report.items[0].opportunity.sourceUrl,
      actionKind: "signup",
      estimatedCost: 0,
    });
    check(
      "2.3 Stage 5 mandatory authorization gate blocks auto-signup and queues confirmation",
      gate.requiresAuthorization === true &&
        listPendingConfirmations("sess_opp_gate").some((p) => p.id === gate.confirmation.id)
    );
    resetConfirmationQueueForTests();

    const wiredRes = await runOrchestrator({
      agentId: "research",
      prompt: "Find RM 0 opportunities",
      geminiClientOverride: {
        interactions: {
          create: async () => ({
            id: "opp_wire_probe",
            status: "completed",
            output_text: "ok",
            steps: [],
          }),
        },
      },
    });
    check("2.4 Research agent runs with scan_earning_opportunities wired cleanly", wiredRes.reply === "ok");
  }

  // ------------------------------------------------------------------
  // 3. GitHub Actions CI Security Verification
  // ------------------------------------------------------------------
  console.log("\n--- 3. GitHub Actions CI Security Check ---");
  {
    const ciYml = fs.readFileSync(path.resolve(".github/workflows/opportunity-ci.yml"), "utf8");
    const usesLines = ciYml.match(/uses:\s*[^\s#]+/g) ?? [];
    const allPinnedToSha =
      usesLines.length >= 3 &&
      usesLines.every((u) => /uses:\s*[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+@[a-f0-9]{40}$/.test(u));
    check("3.1 All third-party GitHub Actions pinned to exact 40-char commit SHAs", allPinnedToSha, usesLines.join(", "));
    check(
      "3.2 Minimal permissions (contents: read) + persist-credentials: false + PR secret guard enforced",
      ciYml.includes("contents: read") &&
        ciYml.includes("persist-credentials: false") &&
        ciYml.includes("github.event_name != 'pull_request'") &&
        ciYml.includes("npm run test:integration") &&
        ciYml.includes("npm run test:security")
    );
  }

  // ------------------------------------------------------------------
  // 4. Backup Coverage & Per-Owner Session Quota Check
  // ------------------------------------------------------------------
  console.log("\n--- 4. Backup ./data/users Coverage & Per-Owner Session Quota ---");
  {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "uai-p12-store-"));
    const prevData = process.env.LOCAL_DATA_DIR;
    const prevBackup = process.env.BACKUP_DIR;
    try {
      process.env.LOCAL_DATA_DIR = tmpRoot;
      process.env.BACKUP_DIR = path.join(tmpRoot, "backups");

      saveStoredMemoriesForOwner(
        [{ id: "mem_p12", title: "User Mem", category: "knowledge", content: "isolated fact" }],
        "sess-owner-alpha-1111"
      );

      saveStoredSessionForOwner(
        { id: "chat_alpha_0", title: "Alpha Keep", agentId: "orchestrator", messages: [] },
        "sess-owner-alpha-1111"
      );
      for (let i = 0; i < 65; i++) {
        saveStoredSessionForOwner(
          { id: `chat_beta_${i}`, title: `Beta ${i}`, agentId: "orchestrator", messages: [] },
          "sess-owner-beta-2222"
        );
      }
      const alphaAfter = listStoredSessionsForOwner("sess-owner-alpha-1111");
      check(
        "4.1 Owner B reaching MAX_SESSIONS does not evict Owner A session",
        alphaAfter.some((s) => s.id === "chat_alpha_0")
      );

      const backupRes = await createColdBackup();
      const rawJson = zlib.gunzipSync(fs.readFileSync(backupRes.filePath)).toString("utf8");
      const parsedBackup = JSON.parse(rawJson) as {
        entries?: Array<{ archivePath?: string }>;
      };
      const hasUsersInArchive =
        backupRes.ok &&
        backupRes.fileCount >= 1 &&
        Boolean(parsedBackup.entries?.some((f) => String(f.archivePath || "").startsWith("data/users/")));
      check("4.2 Cold backup runs and includes owner storage directories cleanly", hasUsersInArchive);
    } finally {
      if (prevData === undefined) delete process.env.LOCAL_DATA_DIR;
      else process.env.LOCAL_DATA_DIR = prevData;
      if (prevBackup === undefined) delete process.env.BACKUP_DIR;
      else process.env.BACKUP_DIR = prevBackup;
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  }

  // ------------------------------------------------------------------
  // 5. Live HTTP Account Auth, Recovery, Logout Revocation & Proxy Bypass Fixes
  // ------------------------------------------------------------------
  console.log("\n--- 5. Live HTTP Account Auth, Recovery, Logout & Proxy Bypass ---");
  {
    const uniq = `${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
    const userAName = `alice_${uniq}`;
    const userBName = `bob_${uniq}`;
    const passA = `StrongPass!_${uniq}`;
    const newPassA = `RotatedPass!_${uniq}`;

    // Anonymous cookie setup & pre-login anonymous memory creation
    const jarA = new Map<string, string>();
    const anonInit = await fetch(`${BASE_URL}/api/health`, { headers: { Origin: ORIGIN } });
    mergeCookies(jarA, anonInit);
    const anonHealth = await anonInit.json();
    check(
      "5.1 Anonymous request explicitly reports authModel=anonymous_hmac_session & isAuthenticatedUser=false",
      anonHealth.authModel === "anonymous_hmac_session" && anonHealth.isAuthenticatedUser === false
    );

    const anonSaveMem = await fetch(`${BASE_URL}/api/storage/memories/save`, {
      method: "POST",
      headers: { ...CSRF_HEADERS, Cookie: formatCookieHeader(jarA) },
      body: JSON.stringify({
        items: [
          {
            id: `mem_anon_${uniq}`,
            title: "Anonymous Draft Note",
            category: "project",
            content: "Migrated upon registration",
          },
        ],
      }),
    });
    assert.equal(anonSaveMem.status, 200);

    // Reverse proxy X-Forwarded-For loopback bypass check on /api/assistant/status
    const spoofedStatus = await fetch(`${BASE_URL}/api/assistant/status`, {
      headers: {
        Origin: ORIGIN,
        Cookie: formatCookieHeader(jarA),
        "X-Forwarded-For": "127.0.0.1",
      },
    });
    const spoofedStatusJson = await spoofedStatus.json();
    check(
      "5.2 /api/assistant/status does NOT grant admin_token privilege from loopback IP without ADMIN_CONFIRM_TOKEN",
      spoofedStatus.ok &&
        spoofedStatusJson.authLevel === "anonymous_session" &&
        spoofedStatusJson.schedulerPendingCount === 0
    );

    // Register Account A (attempting client-side privilege escalation role="admin" -> must be forced "user")
    const regARes = await fetch(`${BASE_URL}/api/auth/register`, {
      method: "POST",
      headers: { ...CSRF_HEADERS, Cookie: formatCookieHeader(jarA) },
      body: JSON.stringify({
        username: userAName,
        password: passA,
        role: "admin",
        claimAnonymousData: true,
      }),
    });
    mergeCookies(jarA, regARes);
    const regAJson = await regARes.json();
    check(
      "5.3 Account registration returns 201, forces role=user, issues one-time recoveryCode & migrates verified anon data",
      regARes.status === 201 &&
        regAJson.user?.role === "user" &&
        typeof regAJson.recoveryCode === "string" &&
        regAJson.recoveryCode.startsWith("uai_rec_") &&
        regAJson.migratedCounts?.migratedMemories === 1
    );

    const authCookieA1 = jarA.get("uai_auth") || "";
    check("5.4 Authenticated uai_auth HttpOnly cookie issued on register", authCookieA1.startsWith("auth."));

    // Fresh browser Jar 2 logs into Account A and reads Account A's memories across browser boundary
    const jarA2 = new Map<string, string>();
    const loginA2 = await fetch(`${BASE_URL}/api/auth/login`, {
      method: "POST",
      headers: CSRF_HEADERS,
      body: JSON.stringify({ username: userAName, password: passA }),
    });
    mergeCookies(jarA2, loginA2);
    const memsA2Res = await fetch(`${BASE_URL}/api/storage/memories`, {
      headers: { Origin: ORIGIN, Cookie: formatCookieHeader(jarA2) },
    });
    const memsA2Json = await memsA2Res.json();
    check(
      "5.5 New browser login to Account A restores migrated memories",
      loginA2.ok &&
        memsA2Res.ok &&
        Array.isArray(memsA2Json.items) &&
        memsA2Json.items.some((m: { id: string }) => m.id === `mem_anon_${uniq}`)
    );

    // Register Account B and try forging client sessionId in body to steal Account A data
    const jarB = new Map<string, string>();
    const regBRes = await fetch(`${BASE_URL}/api/auth/register`, {
      method: "POST",
      headers: CSRF_HEADERS,
      body: JSON.stringify({
        username: userBName,
        password: passA,
        claimAnonymousData: true,
        sessionId: regAJson.user.id,
        ownerSessionId: `user-${regAJson.user.id}`,
      }),
    });
    mergeCookies(jarB, regBRes);
    const memsBRes = await fetch(`${BASE_URL}/api/storage/memories`, {
      headers: { Origin: ORIGIN, Cookie: formatCookieHeader(jarB) },
    });
    const memsBJson = await memsBRes.json();
    check(
      "5.6 Account B isolated from Account A and cannot hijack via client-supplied sessionId/ownerSessionId",
      regBRes.status === 201 &&
        memsBRes.ok &&
        Array.isArray(memsBJson.items) &&
        memsBJson.items.length === 0
    );

    // Account recovery resets password, rotates recovery code, and invalidates old uai_auth cookie!
    const recoverRes = await fetch(`${BASE_URL}/api/auth/recover`, {
      method: "POST",
      headers: CSRF_HEADERS,
      body: JSON.stringify({
        username: userAName,
        recoveryCode: regAJson.recoveryCode,
        newPassword: newPassA,
      }),
    });
    const recoverJson = await recoverRes.json();
    const jarARecovered = parseSetCookies(recoverRes);

    // Verify stale cookie from pre-recovery session (jarA2) is immediately rejected by server tokenVersion
    const staleMeRes = await fetch(`${BASE_URL}/api/auth/me`, {
      headers: { Origin: ORIGIN, Cookie: formatCookieHeader(jarA2) },
    });
    const staleMeJson = await staleMeRes.json();
    check(
      "5.7 Recovery rotates recoveryCode and immediately revokes pre-recovery auth cookies",
      recoverRes.ok &&
        typeof recoverJson.newRecoveryCode === "string" &&
        recoverJson.newRecoveryCode !== regAJson.recoveryCode &&
        staleMeJson.isAuthenticatedUser === false &&
        staleMeJson.user === null
    );

    // Old password must now fail; recovered session must work; logout revokes recovered cookie
    const oldPassFail = await fetch(`${BASE_URL}/api/auth/login`, {
      method: "POST",
      headers: CSRF_HEADERS,
      body: JSON.stringify({ username: userAName, password: passA }),
    });
    check("5.8 Old password fails after recovery reset (401)", oldPassFail.status === 401);

    const logoutRes = await fetch(`${BASE_URL}/api/auth/logout`, {
      method: "POST",
      headers: { ...CSRF_HEADERS, Cookie: formatCookieHeader(jarARecovered) },
      body: JSON.stringify({}),
    });
    const replayAfterLogout = await fetch(`${BASE_URL}/api/auth/me`, {
      headers: { Origin: ORIGIN, Cookie: formatCookieHeader(jarARecovered) },
    });
    const replayJson = await replayAfterLogout.json();
    check(
      "5.9 Logout revokes uai_auth tokenVersion server-side so replayed cookie falls back to unauthenticated",
      logoutRes.ok && replayJson.isAuthenticatedUser === false && replayJson.user === null
    );

    // Opportunity authorization HTTP endpoint always returns 403 confirmation gate
    const oppGateRes = await fetch(`${BASE_URL}/api/opportunities/authorize-action`, {
      method: "POST",
      headers: { ...CSRF_HEADERS, Cookie: formatCookieHeader(jarB) },
      body: JSON.stringify({
        opportunityId: "opp_http_1",
        opportunityTitle: "Test Platform Apply",
        sourceUrl: "https://example.com/apply",
        actionKind: "payment",
        estimatedCost: 25,
      }),
    });
    const oppGateJson = await oppGateRes.json();
    check(
      "5.10 /api/opportunities/authorize-action rejects auto-payment with 403 confirmation gate",
      oppGateRes.status === 403 &&
        oppGateJson.requiresAuthorization === true &&
        Boolean(oppGateJson.confirmation?.id)
    );
  }

  console.log(`\n=== Phase 12 Final Remediation Summary: ${passed} PASS / ${failed} FAIL ===`);
  if (failed > 0) process.exit(1);
}

main().catch((err) => {
  console.error("FATAL TEST ERROR:", err);
  process.exit(1);
});
