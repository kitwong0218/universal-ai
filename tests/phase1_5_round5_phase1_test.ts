import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { MockAgent } from "undici";
import {
  ExecutionLedger,
  computeLedgerEnvelopeMac,
  generateIdempotencyKey,
  resolveLedgerKeyring,
  validateIdempotencyScopeField,
} from "../server/tools/executionLedger.ts";
import { callExternalApi } from "../server/tools/externalApi.ts";

let passed = 0;
let failed = 0;

function check(label: string, condition: boolean, detail?: string): void {
  if (condition) {
    passed += 1;
    console.log(`  [PASS] ${label}${detail ? ` (${detail})` : ""}`);
  } else {
    failed += 1;
    console.error(`  [FAIL] ${label}${detail ? ` (${detail})` : ""}`);
  }
}

const BASE_URL = process.env.TEST_BASE_URL || "http://127.0.0.1:3000";

async function getSignedSessionCookie(): Promise<string> {
  const res = await fetch(`${BASE_URL}/api/health`);
  const setCookies = res.headers.getSetCookie?.() ?? [];
  return setCookies.map((c) => c.split(";")[0]).join("; ");
}

async function apiPost(cookie: string, route: string, body: unknown) {
  const res = await fetch(`${BASE_URL}${route}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Origin: BASE_URL,
      "X-Requested-With": "UniversalAI",
      ...(cookie ? { Cookie: cookie } : {}),
    },
    body: JSON.stringify(body),
  });
  let data: any = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  return { status: res.status, data };
}

async function main() {
  console.log("=== Phase 1.5 Round 5 (Phase 1): Key Separation & Strict Idempotency Scope Tests ===");
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "uai-r5-p1-"));

  try {
    const secretSession = crypto.randomBytes(32).toString("hex");
    const secretLedger = crypto.randomBytes(32).toString("hex");
    const secretWriteAuth = crypto.randomBytes(32).toString("hex");

    // ---------------------------------------------------------
    // 1. Execution Ledger Strict Key Separation (Negative Tests)
    // ---------------------------------------------------------
    console.log("\n--- 1. Execution Ledger Key Separation (Fail-Closed) ---");

    // 1.1 Production: LEDGER_HMAC_SECRET === SESSION_SECRET must fail-closed with 0 outbound writes
    {
      const ledgerPath = path.join(tempDir, "reuse-prod.json");
      const reusedProd = new ExecutionLedger({
        persistPath: ledgerPath,
        hmacSecret: secretSession,
        sessionSecret: secretSession,
        isProduction: true,
      });
      let hits = 0;
      const mock = new MockAgent();
      mock.disableNetConnect();
      mock.get("https://93.184.216.34").intercept({ path: "/k1", method: "POST" }).reply(() => {
        hits += 1;
        return { statusCode: 200, data: "should-not-hit" };
      });
      const res = await callExternalApi(
        {
          url: "https://93.184.216.34/k1",
          method: "POST",
          sideEffect: "write",
          body: { x: 1 },
          idempotencyContext: {
            sessionId: "sess-key-prod",
            workflowId: "wf-key-prod",
            taskId: "task-key-prod",
            toolName: "ext_write",
            ledger: reusedProd,
          },
        },
        undefined,
        mock
      );
      await mock.close();
      check(
        "1.1 Prod: LEDGER_HMAC_SECRET === SESSION_SECRET fails closed (key_invalid, 0 outbound writes)",
        reusedProd.getHealthStatus().state === "key_invalid" &&
          String(reusedProd.getHealthStatus().error).includes("LEDGER_KEY_REUSE_FORBIDDEN") &&
          res.status === 503 &&
          hits === 0,
        `state=${reusedProd.getHealthStatus().state} status=${res.status} hits=${hits}`
      );
    }

    // 1.2 Non-production: LEDGER_HMAC_SECRET === SESSION_SECRET must ALSO fail-closed (never warn-only)
    {
      const res = resolveLedgerKeyring({
        hmacSecret: secretSession,
        sessionSecret: secretSession,
        isProduction: false,
      });
      check(
        "1.2 Non-prod: LEDGER_HMAC_SECRET === SESSION_SECRET also fails closed (not warning-only)",
        res.ok === false && res.state === "key_invalid" && res.error.includes("LEDGER_KEY_REUSE_FORBIDDEN"),
        res.ok ? "unexpectedly allowed" : `state=${res.state}`
      );
    }

    // 1.3 LEDGER_HMAC_SECRET === WRITE_AUTH_HMAC_SECRET must fail-closed
    {
      const res = resolveLedgerKeyring({
        hmacSecret: secretWriteAuth,
        sessionSecret: secretSession,
        writeAuthSecret: secretWriteAuth,
        isProduction: true,
      });
      check(
        "1.3 LEDGER_HMAC_SECRET === WRITE_AUTH_HMAC_SECRET fails closed (key_invalid)",
        res.ok === false && res.state === "key_invalid" && res.error.includes("WRITE_AUTH_HMAC_SECRET"),
        res.ok ? "unexpectedly allowed" : `state=${res.state}`
      );
    }

    // 1.4 Previous rotation keyring containing SESSION_SECRET must fail-closed
    {
      const res = resolveLedgerKeyring({
        hmacSecret: secretLedger,
        hmacKeyId: "k2",
        previousHmacSecrets: { k1: secretSession },
        sessionSecret: secretSession,
        isProduction: true,
      });
      check(
        "1.4 Previous rotation secret === SESSION_SECRET fails closed (key_invalid)",
        res.ok === false && res.state === "key_invalid" && res.error.includes("LEDGER_HMAC_PREVIOUS_SECRETS[k1]"),
        res.ok ? "unexpectedly allowed" : `state=${res.state}`
      );
    }

    // 1.5 Previous rotation keyring containing WRITE_AUTH_HMAC_SECRET must fail-closed
    {
      const res = resolveLedgerKeyring({
        hmacSecret: secretLedger,
        hmacKeyId: "k2",
        previousHmacSecrets: `k1:${secretWriteAuth}`,
        sessionSecret: secretSession,
        writeAuthSecret: secretWriteAuth,
        isProduction: true,
      });
      check(
        "1.5 Previous rotation secret === WRITE_AUTH_HMAC_SECRET fails closed (key_invalid)",
        res.ok === false && res.state === "key_invalid" && res.error.includes("WRITE_AUTH_HMAC_SECRET"),
        res.ok ? "unexpectedly allowed" : `state=${res.state}`
      );
    }

    // 1.6 Three distinct strong secrets pass validation
    {
      const res = resolveLedgerKeyring({
        hmacSecret: secretLedger,
        hmacKeyId: "k2",
        sessionSecret: secretSession,
        writeAuthSecret: secretWriteAuth,
        isProduction: true,
      });
      check(
        "1.6 Distinct strong LEDGER/SESSION/WRITE_AUTH secrets pass cleanly",
        res.ok === true && res.keyring.activeKeyId === "k2"
      );
    }

    // ---------------------------------------------------------
    // 2. Mandatory Idempotency Scope & Zero Placeholder Fallbacks
    // ---------------------------------------------------------
    console.log("\n--- 2. Strict Idempotency Context (Zero Fallbacks) ---");

    const invalidCases: Array<{
      label: string;
      ctx: { sessionId: any; workflowId: any; taskId: any; toolName: any };
    }> = [
      { label: "empty sessionId", ctx: { sessionId: "", workflowId: "wf-1", taskId: "task-1", toolName: "ext_op" } },
      { label: "whitespace workflowId", ctx: { sessionId: "sess-1", workflowId: "   ", taskId: "task-1", toolName: "ext_op" } },
      { label: "missing taskId", ctx: { sessionId: "sess-1", workflowId: "wf-1", taskId: undefined, toolName: "ext_op" } },
      { label: "missing toolName", ctx: { sessionId: "sess-1", workflowId: "wf-1", taskId: "task-1", toolName: null } },
      { label: "placeholder default-session", ctx: { sessionId: "default-session", workflowId: "wf-1", taskId: "task-1", toolName: "ext_op" } },
      { label: "placeholder default workflowId", ctx: { sessionId: "sess-1", workflowId: "default", taskId: "task-1", toolName: "ext_op" } },
      { label: "placeholder default-task", ctx: { sessionId: "sess-1", workflowId: "wf-1", taskId: "default-task", toolName: "ext_op" } },
      { label: "placeholder direct-tool", ctx: { sessionId: "sess-1", workflowId: "direct-tool", taskId: "task-1", toolName: "ext_op" } },
      { label: "placeholder manual-call", ctx: { sessionId: "sess-1", workflowId: "wf-1", taskId: "manual-call", toolName: "ext_op" } },
      { label: "uppercase DEFAULT-TASK", ctx: { sessionId: "sess-1", workflowId: "wf-1", taskId: "DEFAULT-TASK", toolName: "ext_op" } },
      { label: "leading/trailing spaces", ctx: { sessionId: " sess-1 ", workflowId: "wf-1", taskId: "task-1", toolName: "ext_op" } },
      { label: "control character newline", ctx: { sessionId: "sess-1", workflowId: "wf-1\n", taskId: "task-1", toolName: "ext_op" } },
      { label: "invalid shell punctuation", ctx: { sessionId: "sess-1", workflowId: "wf;rm", taskId: "task-1", toolName: "ext_op" } },
    ];

    {
      let invalidHits = 0;
      const mock = new MockAgent();
      mock.disableNetConnect();
      mock.get("https://93.184.216.34").intercept({ path: "/scope", method: "POST" }).reply(() => {
        invalidHits += 1;
        return { statusCode: 200, data: "should-not-hit" };
      }).persist();
      const l = new ExecutionLedger({ persistPath: null });
      let allRejected = true;
      const failedLabels: string[] = [];
      for (const tc of invalidCases) {
        const res = await callExternalApi(
          {
            url: "https://93.184.216.34/scope",
            method: "POST",
            sideEffect: "write",
            body: { ok: 1 },
            idempotencyContext: {
              sessionId: tc.ctx.sessionId,
              workflowId: tc.ctx.workflowId,
              taskId: tc.ctx.taskId,
              toolName: tc.ctx.toolName,
              ledger: l,
            },
          },
          undefined,
          mock
        );
        if (!(res.ok === false && res.status === 400 && res.statusText === "IDEMPOTENCY_CONTEXT_INVALID")) {
          allRejected = false;
          failedLabels.push(`${tc.label}->${res.status}:${res.statusText}`);
        }
      }
      await mock.close();
      check(
        `2.1 All ${invalidCases.length} missing/blank/placeholder/malformed scope cases rejected pre-network (400, 0 writes)`,
        allRejected && invalidHits === 0,
        `hits=${invalidHits} failed=[${failedLabels.join(",")}]`
      );
    }

    // 2.2 generateIdempotencyKey throws on placeholder values instead of substituting defaults
    {
      let threwAll = true;
      for (const bad of [
        { sessionId: "", workflowId: "wf-1", taskId: "task-1", toolName: "ext_op" },
        { sessionId: "default-session", workflowId: "wf-1", taskId: "task-1", toolName: "ext_op" },
        { sessionId: "sess-1", workflowId: "default", taskId: "task-1", toolName: "ext_op" },
        { sessionId: "sess-1", workflowId: "wf-1", taskId: "default-task", toolName: "ext_op" },
      ]) {
        try {
          generateIdempotencyKey({ ...bad, method: "POST", url: "https://93.184.216.34/x", args: null });
          threwAll = false;
        } catch {
          // Expected
        }
      }
      check("2.2 generateIdempotencyKey throws on empty/placeholder scope fields (zero fallback)", threwAll);
    }

    // 2.3 Validly-signed v2 ledger file containing placeholder sessionId/workflowId/taskId fails closed
    {
      const badScopePath = path.join(tempDir, "bad-scope-signed.json");
      const now = Date.now();
      const records = [
        {
          idempotencyKey: "a".repeat(64),
          sessionId: "default-session",
          workflowId: "default",
          taskId: "default-task",
          toolName: "ext_op",
          sideEffect: "write",
          method: "POST",
          url: "https://93.184.216.34/signed-bad",
          status: "failed",
          executionAttempt: 1,
          createdAt: now,
          updatedAt: now,
          expiresAt: now + 60_000,
        },
      ];
      const mac = computeLedgerEnvelopeMac(secretLedger, {
        schemaVersion: 2,
        keyId: "k1",
        updatedAt: now,
        recordCount: 1,
        records,
      });
      fs.writeFileSync(
        badScopePath,
        JSON.stringify({
          schemaVersion: 2,
          keyId: "k1",
          updatedAt: now,
          recordCount: 1,
          records,
          integrityMac: mac,
        })
      );
      const loaded = new ExecutionLedger({
        persistPath: badScopePath,
        hmacSecret: secretLedger,
        hmacKeyId: "k1",
        sessionSecret: secretSession,
        isProduction: true,
      });
      const slot = loaded.acquireWriteSlot({
        sessionId: "sess-real-1",
        workflowId: "wf-real-1",
        taskId: "task-real-1",
        toolName: "ext_op",
        method: "POST",
        url: "https://93.184.216.34/signed-bad",
        args: null,
      });
      check(
        "2.3 Validly-signed v2 ledger record with placeholder scope fails closed (corrupt, LEDGER_RECORD_SCOPE_INVALID)",
        slot.action === "blocked_ledger_unavailable" &&
          loaded.getHealthStatus().state === "corrupt" &&
          String(loaded.getHealthStatus().error).includes("LEDGER_RECORD_SCOPE_INVALID"),
        `state=${loaded.getHealthStatus().state}`
      );
    }

    // ---------------------------------------------------------
    // 3. Cross-Session / Cross-Workflow / Cross-Task / Delimiter Collision Tests
    // ---------------------------------------------------------
    console.log("\n--- 3. Cross-Scope & Delimiter Boundary Collision Tests ---");
    {
      const base = { method: "POST", url: "https://93.184.216.34/pay", args: { amount: 100 } };
      const kBase = generateIdempotencyKey({ ...base, sessionId: "sess-A", workflowId: "wf-1", taskId: "task-1", toolName: "tool-1" });
      const kDiffSession = generateIdempotencyKey({ ...base, sessionId: "sess-B", workflowId: "wf-1", taskId: "task-1", toolName: "tool-1" });
      const kDiffWorkflow = generateIdempotencyKey({ ...base, sessionId: "sess-A", workflowId: "wf-2", taskId: "task-1", toolName: "tool-1" });
      const kDiffTask = generateIdempotencyKey({ ...base, sessionId: "sess-A", workflowId: "wf-1", taskId: "task-2", toolName: "tool-1" });
      const kDiffTool = generateIdempotencyKey({ ...base, sessionId: "sess-A", workflowId: "wf-1", taskId: "task-1", toolName: "tool-2" });
      const allKeys = new Set([kBase, kDiffSession, kDiffWorkflow, kDiffTask, kDiffTool]);
      check(
        "3.1 Distinct keys across sessionId, workflowId, taskId, and toolName",
        allKeys.size === 5,
        `unique=${allKeys.size}/5`
      );

      // Delimiter boundary collision resistance
      const kColon1 = generateIdempotencyKey({ ...base, sessionId: "s:a", workflowId: "b", taskId: "task-1", toolName: "tool-1" });
      const kColon2 = generateIdempotencyKey({ ...base, sessionId: "s", workflowId: "a:b", taskId: "task-1", toolName: "tool-1" });
      const kSlash1 = generateIdempotencyKey({ ...base, sessionId: "sess-A", workflowId: "w/1", taskId: "2", toolName: "tool-1" });
      const kSlash2 = generateIdempotencyKey({ ...base, sessionId: "sess-A", workflowId: "w", taskId: "1/2", toolName: "tool-1" });
      check(
        "3.2 Delimiter boundary pairs (colon & slash) never collide",
        kColon1 !== kColon2 && kSlash1 !== kSlash2
      );

      // Live ledger execution isolation across two sessions with identical workflowId+taskId
      const isoLedger = new ExecutionLedger({
        persistPath: path.join(tempDir, "iso-ledger.json"),
        hmacSecret: secretLedger,
        sessionSecret: secretSession,
        isProduction: true,
      });
      let isoHits = 0;
      const mock = new MockAgent();
      mock.disableNetConnect();
      mock.get("https://93.184.216.34").intercept({ path: "/iso", method: "POST" }).reply(() => {
        isoHits += 1;
        return { statusCode: 200, data: JSON.stringify({ hit: isoHits }) };
      }).persist();
      const rA = await callExternalApi(
        {
          url: "https://93.184.216.34/iso",
          method: "POST",
          sideEffect: "write",
          body: { n: 1 },
          idempotencyContext: { sessionId: "sess-user-A", workflowId: "wf-shared-name", taskId: "task-shared-name", toolName: "ext_iso", ledger: isoLedger },
        },
        undefined,
        mock
      );
      const rB = await callExternalApi(
        {
          url: "https://93.184.216.34/iso",
          method: "POST",
          sideEffect: "write",
          body: { n: 1 },
          idempotencyContext: { sessionId: "sess-user-B", workflowId: "wf-shared-name", taskId: "task-shared-name", toolName: "ext_iso", ledger: isoLedger },
        },
        undefined,
        mock
      );
      const rAReplay = await callExternalApi(
        {
          url: "https://93.184.216.34/iso",
          method: "POST",
          sideEffect: "write",
          body: { n: 1 },
          idempotencyContext: { sessionId: "sess-user-A", workflowId: "wf-shared-name", taskId: "task-shared-name", toolName: "ext_iso", ledger: isoLedger },
        },
        undefined,
        mock
      );
      await mock.close();
      check(
        "3.3 Two sessions using identical workflowId+taskId execute independently and replay only own cache",
        rA.ok && rB.ok && rAReplay.replayedFromCache === true && isoHits === 2 && rA.idempotencyKey !== rB.idempotencyKey,
        `hits=${isoHits} rAReplay=${rAReplay.replayedFromCache}`
      );
    }

    // ---------------------------------------------------------
    // 4. Live HTTP /api/tools/external-api Strict ID Contract
    // ---------------------------------------------------------
    console.log("\n--- 4. Live HTTP /api/tools/external-api Strict workflowId/taskId ---");
    let serverReachable = false;
    try {
      const h = await fetch(`${BASE_URL}/api/health`);
      serverReachable = h.ok;
    } catch {
      serverReachable = false;
    }

    if (!serverReachable) {
      check("4.0 Live server reachable at TEST_BASE_URL", false, `unreachable: ${BASE_URL}`);
    } else {
      const cookie = await getSignedSessionCookie();
      const badWfCases = [undefined, "", "   ", "direct-tool", "default", "wf\nbad", "a".repeat(65)];
      const badWfResults = [];
      for (const wf of badWfCases) {
        const res = await apiPost(cookie, "/api/tools/external-api", {
          url: "http://127.0.0.1:3000/api/health",
          method: "POST",
          body: { test: 1 },
          ...(wf !== undefined ? { workflowId: wf } : {}),
          taskId: "task-valid-1",
        });
        badWfResults.push({ wf: String(wf).slice(0, 16), status: res.status, code: res.data?.code });
      }
      check(
        "4.1 POST /api/tools/external-api rejects missing/blank/direct-tool/default/invalid workflowId with HTTP 400",
        badWfResults.every((r) => r.status === 400 && r.code === "INVALID_WORKFLOW_ID"),
        JSON.stringify(badWfResults)
      );

      const badTaskCases = [undefined, "", "   ", "manual-call", "default-task", "task bad", "b".repeat(65)];
      const badTaskResults = [];
      for (const tid of badTaskCases) {
        const res = await apiPost(cookie, "/api/tools/external-api", {
          url: "http://127.0.0.1:3000/api/health",
          method: "POST",
          body: { test: 1 },
          workflowId: "wf-valid-1",
          ...(tid !== undefined ? { taskId: tid } : {}),
        });
        badTaskResults.push({ tid: String(tid).slice(0, 16), status: res.status, code: res.data?.code });
      }
      check(
        "4.2 POST /api/tools/external-api rejects missing/blank/manual-call/default-task/invalid taskId with HTTP 400",
        badTaskResults.every((r) => r.status === 400 && r.code === "INVALID_TASK_ID"),
        JSON.stringify(badTaskResults)
      );

      const badGet = await apiPost(cookie, "/api/tools/external-api", {
        url: "http://127.0.0.1:3000/api/health",
        method: "GET",
      });
      check(
        "4.3 GET via /api/tools/external-api without workflowId/taskId also returns HTTP 400",
        badGet.status === 400 && badGet.data?.code === "INVALID_WORKFLOW_ID",
        `status=${badGet.status} code=${badGet.data?.code}`
      );

      // End-to-end ID consistency across issue -> approve -> mismatch reject -> consume -> replay
      const wfId = `wf-r5-${crypto.randomBytes(4).toString("hex")}`;
      const taskId = `task-r5-${crypto.randomBytes(4).toString("hex")}`;
      const issued = await apiPost(cookie, "/api/tools/external-api", {
        url: "http://127.0.0.1:3000/api/health",
        method: "POST",
        body: { op: "verify" },
        workflowId: wfId,
        taskId,
      });
      const auth = issued.data?.authorization;
      check(
        "4.4 Pending grant preserves exact workflowId, taskId, and idempotencyKey",
        issued.status === 403 &&
          auth?.workflowId === wfId &&
          auth?.taskId === taskId &&
          typeof auth?.idempotencyKey === "string" &&
          auth.idempotencyKey.length === 64,
        `status=${issued.status} wf=${auth?.workflowId} task=${auth?.taskId}`
      );

      if (auth?.id) {
        const approved = await apiPost(cookie, "/api/tools/external-api/authorize", {
          authorizationId: auth.id,
          decision: "confirm",
        });
        const wrongWf = await apiPost(cookie, "/api/tools/external-api", {
          url: "http://127.0.0.1:3000/api/health",
          method: "POST",
          body: { op: "verify" },
          workflowId: `${wfId}-other`,
          taskId,
          authorizationId: auth.id,
        });
        const wrongTask = await apiPost(cookie, "/api/tools/external-api", {
          url: "http://127.0.0.1:3000/api/health",
          method: "POST",
          body: { op: "verify" },
          workflowId: wfId,
          taskId: `${taskId}-other`,
          authorizationId: auth.id,
        });
        const consumed = await apiPost(cookie, "/api/tools/external-api", {
          url: "http://127.0.0.1:3000/api/health",
          method: "POST",
          body: { op: "verify" },
          workflowId: wfId,
          taskId,
          authorizationId: auth.id,
        });
        const replayed = await apiPost(cookie, "/api/tools/external-api", {
          url: "http://127.0.0.1:3000/api/health",
          method: "POST",
          body: { op: "verify" },
          workflowId: wfId,
          taskId,
          authorizationId: auth.id,
        });
        check(
          "4.5 Mismatched workflowId/taskId blocked (403); exact IDs bind ledgerKey & replay returns 409",
          approved.status === 200 &&
            wrongWf.status === 403 &&
            wrongWf.data?.code === "WRITE_AUTHORIZATION_MISMATCH" &&
            wrongTask.status === 403 &&
            wrongTask.data?.code === "WRITE_AUTHORIZATION_MISMATCH" &&
            consumed.status === 400 &&
            consumed.data?.idempotencyKey === auth.idempotencyKey &&
            replayed.status === 409 &&
            replayed.data?.code === "WRITE_AUTHORIZATION_REUSED",
          `wrongWf=${wrongWf.status} wrongTask=${wrongTask.status} consume=${consumed.status} keyMatch=${consumed.data?.idempotencyKey === auth.idempotencyKey} replay=${replayed.status}`
        );
      }
    }

    // Confirm helper export works cleanly for direct unit checks
    check(
      "4.6 validateIdempotencyScopeField accepts safe UUID/prefixed IDs",
      validateIdempotencyScopeField("workflowId", "tools-wf-1234abcd5678ef90", 64).ok &&
        validateIdempotencyScopeField("taskId", "tools-task-1234abcd5678ef90", 64).ok
    );
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }

  console.log(`\n=== Phase 1.5 Round 5 (Phase 1) Summary: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) process.exit(1);
}

main().catch((err) => {
  console.error("FATAL:", err);
  process.exit(1);
});
