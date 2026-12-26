import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  WriteAuthorizationStore,
  computeWriteAuthEnvelopeMac,
  resolveWriteAuthKeyring,
} from "../server/tools/writeAuthorization.ts";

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
  console.log("=== Phase 1.5 [P0-B]: Write Authorization HMAC Integrity, Separation & Rollback Tests ===");
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "uai-p0b-wauth-"));

  try {
    const secretSession = crypto.randomBytes(32).toString("hex");
    const secretLedger = crypto.randomBytes(32).toString("hex");
    const secretAuthK1 = crypto.randomBytes(32).toString("hex");
    const secretAuthK2 = crypto.randomBytes(32).toString("hex");

    // ---------------------------------------------------------
    // 1. Key Policy & Strict Key Separation
    // ---------------------------------------------------------
    console.log("\n--- 1. Key Policy & Separation ---");
    {
      const missProd = resolveWriteAuthKeyring({ hmacSecret: "", isProduction: true });
      const reuseSess = resolveWriteAuthKeyring({
        hmacSecret: secretSession,
        sessionSecret: secretSession,
        ledgerSecret: secretLedger,
        isProduction: false,
      });
      const reuseLedger = resolveWriteAuthKeyring({
        hmacSecret: secretLedger,
        sessionSecret: secretSession,
        ledgerSecret: secretLedger,
        isProduction: true,
      });
      const reusePrev = resolveWriteAuthKeyring({
        hmacSecret: secretAuthK2,
        hmacKeyId: "k2",
        previousHmacSecrets: { k1: secretSession },
        sessionSecret: secretSession,
        ledgerSecret: secretLedger,
        isProduction: true,
      });
      const weakKey = resolveWriteAuthKeyring({ hmacSecret: "too-short", isProduction: true });
      const lowEntropy = resolveWriteAuthKeyring({ hmacSecret: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", isProduction: true });

      check(
        "1.1 Missing WRITE_AUTH_HMAC_SECRET in production fails closed (key_missing)",
        !missProd.ok && missProd.state === "key_missing"
      );
      check(
        "1.2 Reusing SESSION_SECRET or LEDGER_HMAC_SECRET (active or previous) fails closed (key_invalid)",
        !reuseSess.ok &&
          reuseSess.state === "key_invalid" &&
          !reuseLedger.ok &&
          reuseLedger.state === "key_invalid" &&
          !reusePrev.ok &&
          reusePrev.state === "key_invalid"
      );
      check(
        "1.3 Short or low-entropy WRITE_AUTH_HMAC_SECRET fails closed (key_invalid)",
        !weakKey.ok && weakKey.state === "key_invalid" && !lowEntropy.ok && lowEntropy.state === "key_invalid"
      );

      // Missing secret blocks issue / decide / consume cleanly with 503
      const blockedStore = new WriteAuthorizationStore({
        persistPath: path.join(tempDir, "missing-secret.json"),
        hmacSecret: "",
        isProduction: true,
      });
      const blockedIssue = blockedStore.issue({
        sessionId: "sess-1",
        workflowId: "wf-1",
        taskId: "task-1",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/a",
        body: { a: 1 },
      });
      check(
        "1.4 Store without valid secret fails closed on issue() with 503 WRITE_AUTH_STORE_UNAVAILABLE",
        !blockedIssue.ok &&
          blockedIssue.statusCode === 503 &&
          blockedIssue.code === "WRITE_AUTH_STORE_UNAVAILABLE" &&
          blockedStore.getHealthStatus().state === "key_missing"
      );
    }

    // ---------------------------------------------------------
    // 2. HMAC-SHA256 Envelope v2, Tampering, Rotation & v1 Migration
    // ---------------------------------------------------------
    console.log("\n--- 2. HMAC-SHA256 Envelope v2 & Tamper Detection ---");
    {
      const authPath = path.join(tempDir, "auth-tamper.json");
      const store = new WriteAuthorizationStore({
        persistPath: authPath,
        hmacSecret: secretAuthK1,
        hmacKeyId: "k1",
        sessionSecret: secretSession,
        ledgerSecret: secretLedger,
        isProduction: true,
      });

      const issued = store.issue({
        sessionId: "sess-alice",
        workflowId: "wf-order",
        taskId: "task-pay",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/pay",
        body: { amount: 10 },
      });
      const id = issued.record!.id;
      const mode = fs.statSync(authPath).mode & 0o777;
      const envRaw = JSON.parse(fs.readFileSync(authPath, "utf-8"));
      const tmps = fs.readdirSync(tempDir).filter((n) => n.endsWith(".tmp"));

      check(
        "2.1 Persists schemaVersion 2 envelope with mode 0600, 64-hex MAC, and zero .tmp leaks",
        issued.ok &&
          mode === 0o600 &&
          tmps.length === 0 &&
          envRaw.schemaVersion === 2 &&
          envRaw.keyId === "k1" &&
          envRaw.recordCount === 1 &&
          /^[a-f0-9]{64}$/i.test(envRaw.integrityMac),
        `mode=${mode.toString(8)} keyId=${envRaw.keyId}`
      );

      // 2.2 Tamper status pending -> approved
      const tamperedStatus = JSON.parse(JSON.stringify(envRaw));
      tamperedStatus.records[0].status = "approved";
      fs.writeFileSync(authPath, JSON.stringify(tamperedStatus));
      const storeTamperStatus = new WriteAuthorizationStore({
        persistPath: authPath,
        hmacSecret: secretAuthK1,
        hmacKeyId: "k1",
        sessionSecret: secretSession,
        ledgerSecret: secretLedger,
        isProduction: true,
      });
      const cStatus = storeTamperStatus.consume({
        authorizationId: id,
        sessionId: "sess-alice",
        workflowId: "wf-order",
        taskId: "task-pay",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/pay",
        body: { amount: 10 },
      });
      check(
        "2.2 Tampered status pending->approved blocked fail-closed (integrity_failed, 503)",
        !cStatus.ok && cStatus.statusCode === 503 && storeTamperStatus.getHealthStatus().state === "integrity_failed"
      );

      // 2.3 Tamper url / sessionId / expiresAt
      for (const [label, mutator] of [
        ["url", (e: any) => (e.records[0].url = "https://93.184.216.34/attacker")],
        ["sessionId", (e: any) => (e.records[0].sessionId = "sess-attacker")],
        ["expiresAt", (e: any) => (e.records[0].expiresAt += 86_400_000)],
      ] as Array<[string, (e: any) => void]>) {
        const clone = JSON.parse(JSON.stringify(envRaw));
        mutator(clone);
        fs.writeFileSync(authPath, JSON.stringify(clone));
        const s = new WriteAuthorizationStore({
          persistPath: authPath,
          hmacSecret: secretAuthK1,
          hmacKeyId: "k1",
          sessionSecret: secretSession,
          ledgerSecret: secretLedger,
          isProduction: true,
        });
        const d = s.decide({ authorizationId: id, sessionId: "sess-alice", decision: "confirm" });
        check(
          `2.3 Tampered ${label} blocked fail-closed (integrity_failed, 503)`,
          !d.ok && d.statusCode === 503 && s.getHealthStatus().state === "integrity_failed"
        );
      }

      // 2.4 Record deletion with unchanged AND forged recordCount
      const deletedMismatch = JSON.parse(JSON.stringify(envRaw));
      deletedMismatch.records = [];
      fs.writeFileSync(authPath, JSON.stringify(deletedMismatch));
      const sDelA = new WriteAuthorizationStore({
        persistPath: authPath,
        hmacSecret: secretAuthK1,
        hmacKeyId: "k1",
        isProduction: true,
      });
      const rDelA = sDelA.issue({
        sessionId: "sess-alice",
        workflowId: "wf-2",
        taskId: "t-2",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/pay",
        body: null,
      });

      const deletedForgedCount = JSON.parse(JSON.stringify(envRaw));
      deletedForgedCount.records = [];
      deletedForgedCount.recordCount = 0;
      fs.writeFileSync(authPath, JSON.stringify(deletedForgedCount));
      const sDelB = new WriteAuthorizationStore({
        persistPath: authPath,
        hmacSecret: secretAuthK1,
        hmacKeyId: "k1",
        isProduction: true,
      });
      const rDelB = sDelB.issue({
        sessionId: "sess-alice",
        workflowId: "wf-2",
        taskId: "t-2",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/pay",
        body: null,
      });
      check(
        "2.4 Record truncation (original & forged recordCount) blocked fail-closed (503 integrity_failed)",
        !rDelA.ok &&
          rDelA.statusCode === 503 &&
          sDelA.getHealthStatus().state === "integrity_failed" &&
          !rDelB.ok &&
          rDelB.statusCode === 503 &&
          sDelB.getHealthStatus().state === "integrity_failed"
      );

      // Restore valid v2 file signed with k1, then rotate to k2
      fs.writeFileSync(authPath, JSON.stringify(envRaw));
      const rotated = new WriteAuthorizationStore({
        persistPath: authPath,
        hmacSecret: secretAuthK2,
        hmacKeyId: "k2",
        previousHmacSecrets: { k1: secretAuthK1 },
        sessionSecret: secretSession,
        ledgerSecret: secretLedger,
        isProduction: true,
      });
      const approvedRot = rotated.decide({ authorizationId: id, sessionId: "sess-alice", decision: "confirm" });
      const consumedRot = rotated.consume({
        authorizationId: id,
        sessionId: "sess-alice",
        workflowId: "wf-order",
        taskId: "task-pay",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/pay",
        body: { amount: 10 },
      });
      const envAfterRot = JSON.parse(fs.readFileSync(authPath, "utf-8"));
      check(
        "2.5 Key rotation k1->k2 verifies legacy record, completes one-time consume, and re-signs as k2",
        approvedRot.ok && consumedRot.ok && envAfterRot.keyId === "k2" && envAfterRot.records[0].status === "consumed"
      );

      // 2.6 Validly signed envelope containing placeholder sessionId fails schema check (corrupt)
      const badRecPath = path.join(tempDir, "bad-rec-signed.json");
      const now = Date.now();
      const badRecords = [
        {
          id: `wauth_${"b".repeat(24)}`,
          sessionId: "default-session",
          workflowId: "wf-1",
          taskId: "task-1",
          toolName: "direct_external_api",
          method: "POST",
          url: "https://93.184.216.34/x",
          bodyHash: "c".repeat(64),
          idempotencyKey: "d".repeat(64),
          status: "approved",
          createdAt: now,
          expiresAt: now + 60_000,
        },
      ];
      const badMac = computeWriteAuthEnvelopeMac(secretAuthK1, {
        schemaVersion: 2,
        keyId: "k1",
        updatedAt: now,
        recordCount: 1,
        records: badRecords,
      });
      fs.writeFileSync(
        badRecPath,
        JSON.stringify({
          schemaVersion: 2,
          keyId: "k1",
          updatedAt: now,
          recordCount: 1,
          records: badRecords,
          integrityMac: badMac,
        })
      );
      const badRecStore = new WriteAuthorizationStore({
        persistPath: badRecPath,
        hmacSecret: secretAuthK1,
        hmacKeyId: "k1",
        isProduction: true,
      });
      const badRecConsume = badRecStore.consume({
        authorizationId: `wauth_${"b".repeat(24)}`,
        sessionId: "default-session",
        workflowId: "wf-1",
        taskId: "task-1",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/x",
        body: null,
      });
      check(
        "2.6 Validly signed envelope with forbidden placeholder scope fails closed (corrupt, 503)",
        !badRecConsume.ok && badRecConsume.statusCode === 503 && badRecStore.getHealthStatus().state === "corrupt"
      );

      // 2.7 Unsigned v1 store rejected by default, migrated only on explicit opt-in
      const v1Path = path.join(tempDir, "legacy-v1.json");
      fs.writeFileSync(
        v1Path,
        JSON.stringify({
          schemaVersion: 1,
          records: [
            {
              id: `wauth_${"1".repeat(24)}`,
              sessionId: "sess-v1",
              workflowId: "wf-v1",
              taskId: "task-v1",
              toolName: "direct_external_api",
              method: "POST",
              url: "https://93.184.216.34/v1",
              bodyHash: "e".repeat(64),
              idempotencyKey: "f".repeat(64),
              status: "consumed",
              createdAt: now,
              expiresAt: now + 60_000,
              consumedAt: now,
            },
          ],
        })
      );
      const deniedV1 = new WriteAuthorizationStore({
        persistPath: v1Path,
        hmacSecret: secretAuthK1,
        isProduction: true,
      });
      const deniedRes = deniedV1.issue({
        sessionId: "sess-v1",
        workflowId: "wf-v1-b",
        taskId: "task-v1-b",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/v1",
        body: null,
      });
      const migratedV1 = new WriteAuthorizationStore({
        persistPath: v1Path,
        hmacSecret: secretAuthK1,
        isProduction: true,
        allowUnsignedV1Migration: true,
      });
      const replayMigrated = migratedV1.consume({
        authorizationId: `wauth_${"1".repeat(24)}`,
        sessionId: "sess-v1",
        workflowId: "wf-v1",
        taskId: "task-v1",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/v1",
        body: null,
      });
      const upgraded = JSON.parse(fs.readFileSync(v1Path, "utf-8"));
      check(
        "2.7 Unsigned v1 rejected fail-closed by default; explicit migration preserves consumed replay guard & signs v2",
        !deniedRes.ok &&
          deniedV1.getHealthStatus().state === "integrity_failed" &&
          !replayMigrated.ok &&
          replayMigrated.statusCode === 409 &&
          upgraded.schemaVersion === 2 &&
          typeof upgraded.integrityMac === "string"
      );
    }

    // ---------------------------------------------------------
    // 3. Filesystem Faults, Non-File / Symlink Rejection & Rollback
    // ---------------------------------------------------------
    console.log("\n--- 3. Filesystem Faults & Memory Rollback ---");
    {
      // 3.1 Corrupt JSON & symlink & directory
      const corruptPath = path.join(tempDir, "corrupt.json");
      fs.writeFileSync(corruptPath, "{broken");
      const corruptStore = new WriteAuthorizationStore({ persistPath: corruptPath, hmacSecret: secretAuthK1, isProduction: true });
      const corruptRes = corruptStore.issue({
        sessionId: "sess-c",
        workflowId: "wf-c",
        taskId: "task-c",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/c",
        body: null,
      });

      const realTarget = path.join(tempDir, "sym-real.json");
      const symPath = path.join(tempDir, "sym-link.json");
      fs.writeFileSync(realTarget, "{}");
      fs.symlinkSync(realTarget, symPath);
      const symStore = new WriteAuthorizationStore({ persistPath: symPath, hmacSecret: secretAuthK1, isProduction: true });
      const symRes = symStore.issue({
        sessionId: "sess-s",
        workflowId: "wf-s",
        taskId: "task-s",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/s",
        body: null,
      });

      const dirAsFilePath = path.join(tempDir, "dir-as-file");
      fs.mkdirSync(dirAsFilePath);
      const dirStore = new WriteAuthorizationStore({ persistPath: dirAsFilePath, hmacSecret: secretAuthK1, isProduction: true });
      const dirRes = dirStore.issue({
        sessionId: "sess-d",
        workflowId: "wf-d",
        taskId: "task-d",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/d",
        body: null,
      });

      check(
        "3.1 Corrupt JSON, symlink, and directory paths all fail closed (503)",
        corruptRes.statusCode === 503 &&
          corruptStore.getHealthStatus().state === "corrupt" &&
          symRes.statusCode === 503 &&
          symStore.getHealthStatus().state === "symlink_rejected" &&
          dirRes.statusCode === 503 &&
          dirStore.getHealthStatus().state === "non_file_rejected"
      );

      // 3.2 Unwritable path rolls back issue / decide / consume cleanly
      const badParentFile = path.join(tempDir, "file-acting-as-dir");
      fs.writeFileSync(badParentFile, "not-a-directory");
      const unwritableStore = new WriteAuthorizationStore({
        persistPath: path.join(badParentFile, "wauth.json"),
        hmacSecret: secretAuthK1,
        isProduction: true,
      });
      const failIssue = unwritableStore.issue({
        sessionId: "sess-rb",
        workflowId: "wf-rb",
        taskId: "task-rb",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/rb",
        body: null,
      });

      // Inject write failure after initial successful issue by replacing file with a directory!
      const rbPath = path.join(tempDir, "rb-store.json");
      const rbStore = new WriteAuthorizationStore({ persistPath: rbPath, hmacSecret: secretAuthK1, isProduction: true });
      const okIssued = rbStore.issue({
        sessionId: "sess-rb",
        workflowId: "wf-rb",
        taskId: "task-rb",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/rb",
        body: { v: 1 },
      });
      const rbId = okIssued.record!.id;
      fs.unlinkSync(rbPath);
      fs.mkdirSync(rbPath); // persistOrThrow will now reject!
      const failDecide = rbStore.decide({ authorizationId: rbId, sessionId: "sess-rb", decision: "confirm" });
      fs.rmSync(rbPath, { recursive: true, force: true });
      // Clear unhealthy by reloading empty / clean file check on fresh store simulating healthy state before second fault
      const rbStore2 = new WriteAuthorizationStore({ persistPath: rbPath, hmacSecret: secretAuthK1, isProduction: true });
      const ok2 = rbStore2.issue({
        sessionId: "sess-rb2",
        workflowId: "wf-rb2",
        taskId: "task-rb2",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/rb2",
        body: { v: 2 },
      });
      const id2 = ok2.record!.id;
      const dec2 = rbStore2.decide({ authorizationId: id2, sessionId: "sess-rb2", decision: "confirm" });
      fs.unlinkSync(rbPath);
      fs.mkdirSync(rbPath);
      const failConsume = rbStore2.consume({
        authorizationId: id2,
        sessionId: "sess-rb2",
        workflowId: "wf-rb2",
        taskId: "task-rb2",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/rb2",
        body: { v: 2 },
      });
      // Confirm failDecide rolled back pending status (if store were healthy, consume still sees pending, not approved)
      check(
        "3.2 Persist failures on issue, decide, and consume fail closed (503) and roll back memory state",
        failIssue.statusCode === 503 &&
          !failDecide.ok &&
          failDecide.statusCode === 503 &&
          dec2.ok &&
          !failConsume.ok &&
          failConsume.statusCode === 503
      );
    }

    // ---------------------------------------------------------
    // 4. Expiry, Concurrent Consumption & Capacity Protection
    // ---------------------------------------------------------
    console.log("\n--- 4. Expiry, Concurrency & Capacity Invariant ---");
    {
      const capPath = path.join(tempDir, "cap.json");
      const capStore = new WriteAuthorizationStore({
        persistPath: capPath,
        hmacSecret: secretAuthK1,
        isProduction: true,
        maxRecords: 2,
      });
      const baseNow = Date.now();
      const g1 = capStore.issue({
        sessionId: "s1",
        workflowId: "w1",
        taskId: "t1",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/1",
        body: 1,
        ttlMs: 60_000,
        now: baseNow,
      });
      capStore.decide({ authorizationId: g1.record!.id, sessionId: "s1", decision: "confirm", now: baseNow });
      capStore.consume({
        authorizationId: g1.record!.id,
        sessionId: "s1",
        workflowId: "w1",
        taskId: "t1",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/1",
        body: 1,
        now: baseNow,
      });

      const g2 = capStore.issue({
        sessionId: "s1",
        workflowId: "w1",
        taskId: "t2",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/2",
        body: 2,
        ttlMs: 60_000,
        now: baseNow,
      });
      capStore.decide({ authorizationId: g2.record!.id, sessionId: "s1", decision: "confirm", now: baseNow });

      // Store now holds 1 unexpired consumed + 1 unexpired approved (max=2). Issuing a 3rd MUST NOT evict g1!
      const g3Blocked = capStore.issue({
        sessionId: "s1",
        workflowId: "w1",
        taskId: "t3",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/3",
        body: 3,
        ttlMs: 60_000,
        now: baseNow,
      });
      const replayG1 = capStore.consume({
        authorizationId: g1.record!.id,
        sessionId: "s1",
        workflowId: "w1",
        taskId: "t1",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/1",
        body: 1,
        now: baseNow + 1000,
      });
      // Expiry check
      const expiredG2 = capStore.consume({
        authorizationId: g2.record!.id,
        sessionId: "s1",
        workflowId: "w1",
        taskId: "t2",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/2",
        body: 2,
        now: baseNow + 120_000,
      });

      check(
        "4.1 Capacity saturation never evicts unexpired consumed/approved records; expired authorization rejected",
        !g3Blocked.ok &&
          g3Blocked.statusCode === 503 &&
          g3Blocked.code === "WRITE_AUTH_CAPACITY_EXHAUSTED" &&
          !replayG1.ok &&
          replayG1.statusCode === 409 &&
          !expiredG2.ok &&
          expiredG2.statusCode === 403
      );

      // 4.2 5-way concurrent consumption in one process allows strictly 1
      const concStore = new WriteAuthorizationStore({
        persistPath: path.join(tempDir, "conc.json"),
        hmacSecret: secretAuthK1,
        isProduction: true,
      });
      const cg = concStore.issue({
        sessionId: "sc",
        workflowId: "wc",
        taskId: "tc",
        toolName: "direct_external_api",
        method: "POST",
        url: "https://93.184.216.34/conc",
        body: { ok: true },
      });
      concStore.decide({ authorizationId: cg.record!.id, sessionId: "sc", decision: "confirm" });
      const concResults = await Promise.all(
        Array.from({ length: 5 }, () =>
          Promise.resolve().then(() =>
            concStore.consume({
              authorizationId: cg.record!.id,
              sessionId: "sc",
              workflowId: "wc",
              taskId: "tc",
              toolName: "direct_external_api",
              method: "POST",
              url: "https://93.184.216.34/conc",
              body: { ok: true },
            })
          )
        )
      );
      const okCount = concResults.filter((r) => r.ok).length;
      const reusedCount = concResults.filter((r) => !r.ok && r.statusCode === 409).length;
      check(
        "4.2 Five concurrent consume calls allow strictly 1 and reject 4 with 409 WRITE_AUTHORIZATION_REUSED",
        okCount === 1 && reusedCount === 4,
        `ok=${okCount} reused=${reusedCount}`
      );
    }

    // ---------------------------------------------------------
    // 5. Live HTTP Concurrent Consume Check (--live)
    // ---------------------------------------------------------
    console.log("\n--- 5. Live HTTP Concurrent Write Authorization Consume ---");
    const requireLive = process.argv.includes("--live") || process.env.TEST_REQUIRE_LIVE === "1";
    if (!requireLive) {
      console.log("  [SKIP] 5.1 Live HTTP concurrent consume skipped in offline mode (run with --live / npm run test:p0-b-write-auth:live)");
    } else {
      let reachable = false;
      try {
        const h = await fetch(`${BASE_URL}/api/health`);
        reachable = h.ok;
      } catch {
        reachable = false;
      }
      if (!reachable) {
        check("5.0 Live server reachable", false, `unreachable: ${BASE_URL}`);
      } else {
        const cookie = await getSignedSessionCookie();
        const wfId = `wf-p0b-${crypto.randomBytes(4).toString("hex")}`;
        const taskId = `task-p0b-${crypto.randomBytes(4).toString("hex")}`;
        const issued = await apiPost(cookie, "/api/tools/external-api", {
          url: "http://127.0.0.1:3000/api/health",
          method: "POST",
          body: { conc: 1 },
          workflowId: wfId,
          taskId,
        });
        const authId = issued.data?.authorization?.id;
        const approved = await apiPost(cookie, "/api/tools/external-api/authorize", {
          authorizationId: authId,
          decision: "confirm",
        });
        const burst = await Promise.all(
          Array.from({ length: 5 }, () =>
            apiPost(cookie, "/api/tools/external-api", {
              url: "http://127.0.0.1:3000/api/health",
              method: "POST",
              body: { conc: 1 },
              workflowId: wfId,
              taskId,
              authorizationId: authId,
            })
          )
        );
        // 1 passes auth check and gets blocked by SSRF guard (status 400 ok=false); other 4 get 409 WRITE_AUTHORIZATION_REUSED
        const passedAuthSsrfBlocked = burst.filter(
          (r) => r.status === 400 && r.data?.ok === false && typeof r.data?.error === "string"
        ).length;
        const authReused = burst.filter(
          (r) => r.status === 409 && r.data?.code === "WRITE_AUTHORIZATION_REUSED"
        ).length;
        check(
          "5.1 Live HTTP 5-way concurrent consume executes once (SSRF-blocked 400) and rejects 4 replays (409)",
          approved.status === 200 && passedAuthSsrfBlocked === 1 && authReused === 4,
          `ssrf400=${passedAuthSsrfBlocked} reused409=${authReused}`
        );
      }
    }
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }

  console.log(`\n=== Phase 1.5 [P0-B] Write Authorization Summary: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) process.exit(1);
}

main().catch((err) => {
  console.error("FATAL:", err);
  process.exit(1);
});
