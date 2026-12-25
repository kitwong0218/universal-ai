import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { MockAgent } from "undici";
import { callExternalApi } from "../server/tools/externalApi.ts";
import {
  ExecutionLedger,
  canonicalizeJson,
  computeLedgerEnvelopeMac,
  generateIdempotencyKey,
} from "../server/tools/executionLedger.ts";
import {
  discoverOpportunityCandidates,
  scanAndEvaluateOpportunities,
  verifyOpportunitySource,
} from "../server/tools/opportunityScanner.ts";
import { evaluateOpportunity } from "../server/tools/opportunityEngine.ts";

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

async function main(): Promise<void> {
  console.log("=== Stage 1: P0-2 Opportunity Scanner & Execution Ledger Security Tests ===\n");
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "uai-stage1-test-"));

  try {
    // -------------------------------------------------------------------------
    // 1. P0-2 Opportunity Scanner Reality & Truncation Checks
    // -------------------------------------------------------------------------
    console.log("--- 1. P0-2 Opportunity Scanner Truthfulness & Parsing ---");
    {
      const mockAgent = new MockAgent();
      mockAgent.disableNetConnect();
      const host = mockAgent.get("https://93.184.216.34");

      // 1.1 JSON feed with missing salary, RM currency inside USD feed, explicit MYR + hours
      host.intercept({ path: "/jobs.json", method: "GET" }).reply(
        200,
        JSON.stringify([
          {
            position: "No Salary Listing",
            description: "Worldwide remote role with zero upfront fee.",
            url: "https://93.184.216.34/job/no-salary",
          },
          {
            position: "Malaysia Copywriter",
            description: "Paid RM 450 per article. Remote anywhere.",
            url: "https://93.184.216.34/job/rm-copy",
          },
          {
            position: "Explicit MYR Task",
            description: "Remote automation project in APAC.",
            url: "https://93.184.216.34/job/myr-explicit",
            salary_min: 1800,
            salary_currency: "MYR",
            estimated_hours: 12,
          },
        ]),
        { headers: { "content-type": "application/json" } }
      );

      const disc = await discoverOpportunityCandidates({
        feeds: [
          {
            id: "json_test",
            name: "JSON Test Feed",
            url: "https://93.184.216.34/jobs.json",
            kind: "json_jobs",
            defaultCategory: "software_tech",
            defaultCurrency: "USD",
          },
        ],
        dispatcher: mockAgent,
      });

      const noSalary = disc.candidates.find((c) => c.rawInput.title === "No Salary Listing");
      const rmCopy = disc.candidates.find((c) => c.rawInput.title === "Malaysia Copywriter");
      const myrExplicit = disc.candidates.find((c) => c.rawInput.title === "Explicit MYR Task");

      check(
        "1.1 Missing salary does NOT fabricate 300 USD or 8h defaults",
        Boolean(noSalary) &&
          noSalary!.rawInput.estimatedRevenue === 0 &&
          noSalary!.rawInput.estimatedHours === 0 &&
          noSalary!.revenueKnown === false &&
          noSalary!.estimatedHoursKnown === false,
        `rev=${noSalary?.rawInput.estimatedRevenue}, hrs=${noSalary?.rawInput.estimatedHours}`
      );
      const evalNoSalary = evaluateOpportunity(noSalary!.rawInput);
      check(
        "1.2 Undisclosed revenue candidate is flagged ZERO_OR_MISSING_REVENUE and rejected by engine",
        evalNoSalary.status === "rejected" &&
          evalNoSalary.riskFlags.includes("ZERO_OR_MISSING_REVENUE"),
        evalNoSalary.riskFlags.join(",")
      );
      check(
        "1.3 Explicit RM currency in description is NOT overwritten by feed.defaultCurrency=USD",
        Boolean(rmCopy) &&
          rmCopy!.rawInput.currency === "RM" &&
          rmCopy!.rawInput.estimatedRevenue === 450 &&
          rmCopy!.rawInput.estimatedHours === 0,
        `cur=${rmCopy?.rawInput.currency}, rev=${rmCopy?.rawInput.estimatedRevenue}, hrs=${rmCopy?.rawInput.estimatedHours}`
      );
      check(
        "1.4 Explicit MYR currency & estimated_hours parsed accurately",
        Boolean(myrExplicit) &&
          myrExplicit!.rawInput.currency === "RM" &&
          myrExplicit!.rawInput.estimatedRevenue === 1800 &&
          myrExplicit!.rawInput.estimatedHours === 12 &&
          myrExplicit!.estimatedHoursKnown === true,
        `cur=${myrExplicit?.rawInput.currency}, rev=${myrExplicit?.rawInput.estimatedRevenue}, hrs=${myrExplicit?.rawInput.estimatedHours}`
      );

      // 1.5 RSS feed without salary and with RM salary
      host.intercept({ path: "/feed.rss", method: "GET" }).reply(
        200,
        `<rss><channel>
          <item><title>RSS No Pay</title><link>https://93.184.216.34/rss/1</link><description>Worldwide remote task</description></item>
          <item><title>RSS RM Task</title><link>https://93.184.216.34/rss/2</link><description>Budget RM 800 total</description></item>
        </channel></rss>`,
        { headers: { "content-type": "application/rss+xml" } }
      );
      const rssDisc = await discoverOpportunityCandidates({
        feeds: [
          {
            id: "rss_test",
            name: "RSS Test Feed",
            url: "https://93.184.216.34/feed.rss",
            kind: "rss_atom",
            defaultCategory: "freelance_remote",
            defaultCurrency: "USD",
          },
        ],
        dispatcher: mockAgent,
      });
      const rssNoPay = rssDisc.candidates.find((c) => c.rawInput.title === "RSS No Pay");
      const rssRm = rssDisc.candidates.find((c) => c.rawInput.title === "RSS RM Task");
      check(
        "1.5 RSS omits fabricated 300 USD / 8h defaults and preserves RM",
        rssNoPay?.rawInput.estimatedRevenue === 0 &&
          rssNoPay?.rawInput.estimatedHours === 0 &&
          rssRm?.rawInput.currency === "RM" &&
          rssRm?.rawInput.estimatedRevenue === 800 &&
          rssRm?.rawInput.estimatedHours === 0
      );

      // 1.6 Oversized >128KB JSON response must NOT report status=ok, candidateCount=0
      const bigBody = JSON.stringify(
        Array.from({ length: 1200 }, (_, i) => ({
          position: `Role ${i}`,
          description: "A".repeat(120),
          url: `https://93.184.216.34/big/${i}`,
        }))
      );
      host.intercept({ path: "/huge.json", method: "GET" }).reply(200, bigBody, {
        headers: { "content-type": "application/json" },
      });
      const hugeRes = await discoverOpportunityCandidates({
        feeds: [
          {
            id: "huge_json",
            name: "Huge Feed",
            url: "https://93.184.216.34/huge.json",
            kind: "json_jobs",
            defaultCategory: "software_tech",
          },
        ],
        dispatcher: mockAgent,
      });
      check(
        "1.6 Truncated >128KB JSON feed explicitly reports blocked_or_failed with RESPONSE_TRUNCATED",
        hugeRes.feedReports[0]?.status === "blocked_or_failed" &&
          String(hugeRes.feedReports[0]?.error || "").includes("RESPONSE_TRUNCATED"),
        `status=${hugeRes.feedReports[0]?.status} err=${hugeRes.feedReports[0]?.error}`
      );

      // 1.7 Invalid JSON & Invalid RSS (HTTP 200 HTML login page)
      host.intercept({ path: "/bad-json", method: "GET" }).reply(200, "<html>login</html>", {
        headers: { "content-type": "text/html" },
      });
      host.intercept({ path: "/bad-rss", method: "GET" }).reply(200, "<html>please sign in</html>", {
        headers: { "content-type": "text/html" },
      });
      const badFeeds = await discoverOpportunityCandidates({
        feeds: [
          {
            id: "bad_j",
            name: "Bad JSON",
            url: "https://93.184.216.34/bad-json",
            kind: "json_jobs",
            defaultCategory: "software_tech",
          },
          {
            id: "bad_r",
            name: "Bad RSS",
            url: "https://93.184.216.34/bad-rss",
            kind: "rss_atom",
            defaultCategory: "freelance_remote",
          },
        ],
        dispatcher: mockAgent,
      });
      check(
        "1.7 HTTP 200 HTML masquerading as JSON/RSS reports blocked_or_failed",
        badFeeds.feedReports[0]?.status === "blocked_or_failed" &&
          String(badFeeds.feedReports[0]?.error || "").includes("INVALID_JSON_FEED") &&
          badFeeds.feedReports[1]?.status === "blocked_or_failed" &&
          String(badFeeds.feedReports[1]?.error || "").includes("INVALID_RSS_FEED")
      );

      // 1.8 Stage 2 validity: login wall, empty body, soft 404, real active listing
      host.intercept({ path: "/page/login", method: "GET" }).reply(
        200,
        "<html><body>Please log in to view this opportunity. Sign in to continue.</body></html>",
        { headers: { "content-type": "text/html" } }
      ).times(2);
      host.intercept({ path: "/page/empty", method: "GET" }).reply(200, "<html><body>   </body></html>", {
        headers: { "content-type": "text/html" },
      });
      host.intercept({ path: "/page/soft404", method: "GET" }).reply(
        200,
        "<html><body>404 Not Found - Job not found</body></html>",
        { headers: { "content-type": "text/html" } }
      );
      host.intercept({ path: "/page/active", method: "GET" }).reply(
        200,
        "<html><body>Open remote role accepting worldwide and Malaysia applicants.</body></html>",
        { headers: { "content-type": "text/html" } }
      ).times(2);

      const loginCheck = await verifyOpportunitySource({
        sourceUrl: "https://93.184.216.34/page/login",
        dispatcher: mockAgent,
      });
      const emptyCheck = await verifyOpportunitySource({
        sourceUrl: "https://93.184.216.34/page/empty",
        dispatcher: mockAgent,
      });
      const soft404Check = await verifyOpportunitySource({
        sourceUrl: "https://93.184.216.34/page/soft404",
        dispatcher: mockAgent,
      });
      const activeCheck = await verifyOpportunitySource({
        sourceUrl: "https://93.184.216.34/page/active",
        dispatcher: mockAgent,
      });
      check(
        "1.8 HTTP 200 login wall is marked unverified (NOT active_listing)",
        loginCheck.validityStatus === "unverified",
        loginCheck.validityStatus
      );
      check(
        "1.9 HTTP 200 empty body is marked unverified",
        emptyCheck.validityStatus === "unverified",
        emptyCheck.validityStatus
      );
      check(
        "1.10 HTTP 200 soft-404 is marked unreachable with sourceReachable=false",
        soft404Check.validityStatus === "unreachable" && soft404Check.sourceReachable === false,
        soft404Check.validityStatus
      );
      check(
        "1.11 Genuine open job page is marked active_listing and eligible",
        activeCheck.validityStatus === "active_listing" &&
          activeCheck.sourceReachable === true &&
          activeCheck.malaysiaEligibility === "eligible"
      );

      // 1.12 Distinct candidates retain distinct feed metadata (no cross-contamination)
      const pipeReport = await scanAndEvaluateOpportunities({
        candidates: [
          {
            candidateId: "c1",
            feedId: "feed_alpha",
            feedName: "Alpha Feed",
            fetchedAt: new Date().toISOString(),
            rawInput: {
              title: "Alpha Job",
              sourceName: "Alpha Feed",
              sourceUrl: "https://93.184.216.34/page/active",
              currency: "RM",
              estimatedRevenue: 500,
              estimatedCost: 0,
              estimatedHours: 5,
            },
          },
          {
            candidateId: "c2",
            feedId: "feed_beta",
            feedName: "Beta Feed",
            fetchedAt: new Date().toISOString(),
            rawInput: {
              title: "Beta Job",
              sourceName: "Beta Feed",
              sourceUrl: "https://93.184.216.34/page/login",
              currency: "USD",
              estimatedRevenue: 0,
              estimatedCost: 0,
              estimatedHours: 0,
            },
          },
        ],
        verifyLiveUrls: true,
        dispatcher: mockAgent,
      });
      const alphaItem = pipeReport.items.find((i) => i.opportunity.title === "Alpha Job");
      const betaItem = pipeReport.items.find((i) => i.opportunity.title === "Beta Job");
      check(
        "1.12 Pipeline keeps each candidate bound to its own discovery & credibility report",
        alphaItem?.discovery.feedId === "feed_alpha" &&
          betaItem?.discovery.feedId === "feed_beta" &&
          alphaItem?.credibility.validityStatus === "active_listing" &&
          betaItem?.credibility.validityStatus === "unverified"
      );

      await mockAgent.close();
    }

    // -------------------------------------------------------------------------
    // 2. Execution Ledger Integrity, Fault Injection & Concurrency Tests
    // -------------------------------------------------------------------------
    console.log("\n--- 2. Execution Ledger Fail-Closed, Persistence & Concurrency ---");
    {
      // 2.1 Corrupt JSON ledger -> fail-closed & 0 outbound HTTP calls
      const corruptPath = path.join(tempDir, "corrupt_ledger.json");
      fs.writeFileSync(corruptPath, "{NOT_VALID_JSON", "utf-8");
      const corruptLedger = new ExecutionLedger({ persistPath: corruptPath });
      const corruptSlot = corruptLedger.acquireWriteSlot({
        sessionId: "s1",
        workflowId: "w1",
        taskId: "t1",
        toolName: "pay",
        method: "POST",
        url: "https://93.184.216.34/write",
        args: { amount: 1 },
      });
      let corruptNetworkHits = 0;
      const corruptMock = new MockAgent();
      corruptMock.disableNetConnect();
      corruptMock
        .get("https://93.184.216.34")
        .intercept({ path: "/write", method: "POST" })
        .reply(() => {
          corruptNetworkHits += 1;
          return { statusCode: 200, data: "should-not-hit" };
        });
      const corruptApi = await callExternalApi(
        {
          url: "https://93.184.216.34/write",
          method: "POST",
          sideEffect: "write",
          body: { amount: 1 },
          idempotencyContext: {
            sessionId: "s1",
            workflowId: "w1",
            taskId: "t1",
            toolName: "pay",
            ledger: corruptLedger,
          },
        },
        undefined,
        corruptMock
      );
      await corruptMock.close();
      check(
        "2.1 Corrupt JSON ledger fails closed (503 LEDGER_UNAVAILABLE, 0 outbound calls)",
        corruptSlot.action === "blocked_ledger_unavailable" &&
          corruptApi.ok === false &&
          corruptApi.status === 503 &&
          corruptNetworkHits === 0,
        `action=${corruptSlot.action} status=${corruptApi.status} hits=${corruptNetworkHits}`
      );

      // 2.2 Symlink ledger path -> fail-closed
      const realTarget = path.join(tempDir, "real_target.json");
      const symlinkPath = path.join(tempDir, "symlink_ledger.json");
      fs.writeFileSync(realTarget, JSON.stringify({ schemaVersion: 1, records: [] }), "utf-8");
      fs.symlinkSync(realTarget, symlinkPath);
      const symLedger = new ExecutionLedger({ persistPath: symlinkPath });
      const symSlot = symLedger.acquireWriteSlot({
        sessionId: "s1",
        workflowId: "w1",
        taskId: "t1",
        toolName: "pay",
        method: "POST",
        url: "https://93.184.216.34/write",
        args: {},
      });
      check(
        "2.2 Symlink ledger file is rejected fail-closed",
        symSlot.action === "blocked_ledger_unavailable" &&
          symLedger.getHealthStatus().state === "symlink_rejected",
        symLedger.getHealthStatus().state
      );

      // 2.3 Tampered schema records (invalid status / missing cachedResult on succeeded / duplicate keys)
      const tamperedCases: Array<[string, unknown]> = [
        [
          "invalid_status",
          {
            schemaVersion: 1,
            records: [
              {
                idempotencyKey: "a".repeat(64),
                status: "magic_bypass",
                method: "POST",
                url: "https://93.184.216.34/x",
                executionAttempt: 1,
                createdAt: Date.now(),
                updatedAt: Date.now(),
                expiresAt: Date.now() + 60_000,
              },
            ],
          },
        ],
        [
          "succeeded_without_cache",
          {
            schemaVersion: 1,
            records: [
              {
                idempotencyKey: "b".repeat(64),
                status: "succeeded",
                method: "POST",
                url: "https://93.184.216.34/x",
                executionAttempt: 1,
                createdAt: Date.now(),
                updatedAt: Date.now(),
                expiresAt: Date.now() + 60_000,
              },
            ],
          },
        ],
        [
          "duplicate_key",
          {
            schemaVersion: 1,
            records: [
              {
                idempotencyKey: "c".repeat(64),
                status: "failed",
                method: "POST",
                url: "https://93.184.216.34/x",
                executionAttempt: 1,
                createdAt: Date.now(),
                updatedAt: Date.now(),
                expiresAt: Date.now() + 60_000,
              },
              {
                idempotencyKey: "c".repeat(64),
                status: "failed",
                method: "POST",
                url: "https://93.184.216.34/x",
                executionAttempt: 1,
                createdAt: Date.now(),
                updatedAt: Date.now(),
                expiresAt: Date.now() + 60_000,
              },
            ],
          },
        ],
      ];
      let allTamperedRejected = true;
      for (const [name, payload] of tamperedCases) {
        const p = path.join(tempDir, `tamper_${name}.json`);
        fs.writeFileSync(p, JSON.stringify(payload), "utf-8");
        const l = new ExecutionLedger({ persistPath: p });
        const slot = l.acquireWriteSlot({
          sessionId: "s1",
          workflowId: "w1",
          taskId: "t1",
          toolName: "write",
          method: "POST",
          url: "https://93.184.216.34/x",
          args: {},
        });
        if (slot.action !== "blocked_ledger_unavailable") allTamperedRejected = false;
      }
      check("2.3 Tampered ledger schemas (bad status / missing cache / dup key) fail closed", allTamperedRejected);

      // 2.4 Unwritable persist target (directory path at filePath) -> fail-closed & rollback
      const dirAsFile = path.join(tempDir, "is_a_dir");
      fs.mkdirSync(dirAsFile);
      const unwritableLedger = new ExecutionLedger({ persistPath: dirAsFile });
      const uwSlot = unwritableLedger.acquireWriteSlot({
        sessionId: "s1",
        workflowId: "w1",
        taskId: "t1",
        toolName: "write",
        method: "POST",
        url: "https://93.184.216.34/x",
        args: {},
      });
      check(
        "2.4 Unwritable ledger path fails closed and records zero in-memory phantom entries",
        uwSlot.action === "blocked_ledger_unavailable" && unwritableLedger.size() === 0,
        `action=${uwSlot.action} size=${unwritableLedger.size()}`
      );

      // 2.5 Capacity saturation protects succeeded & uncertain_side_effect from eviction
      const capLedger = new ExecutionLedger({ persistPath: null, maxEntries: 2 });
      const s1 = capLedger.acquireWriteSlot({
        sessionId: "s1", workflowId: "w", taskId: "t1", toolName: "op", method: "POST", url: "https://93.184.216.34/1", args: { n: 1 },
      });
      capLedger.markSucceeded(s1.idempotencyKey, {
        ok: true, status: 200, statusText: "OK", url: "https://93.184.216.34/1", contentType: "text/plain", data: "ok", truncated: false, durationMs: 1,
      });
      const s2 = capLedger.acquireWriteSlot({
        sessionId: "s1", workflowId: "w", taskId: "t2", toolName: "op", method: "POST", url: "https://93.184.216.34/2", args: { n: 2 },
      });
      capLedger.markUncertain(s2.idempotencyKey, "timeout");
      const s3Blocked = capLedger.acquireWriteSlot({
        sessionId: "s1", workflowId: "w", taskId: "t3", toolName: "op", method: "POST", url: "https://93.184.216.34/3", args: { n: 3 },
      });
      const s2StillBlocked = capLedger.acquireWriteSlot({
        sessionId: "s1", workflowId: "w", taskId: "t2", toolName: "op", method: "POST", url: "https://93.184.216.34/2", args: { n: 2 },
      });
      check(
        "2.5 Capacity saturation never evicts succeeded or uncertain_side_effect (fails closed instead)",
        s3Blocked.action === "blocked_ledger_unavailable" &&
          s2StillBlocked.action === "blocked_uncertain",
        `s3=${s3Blocked.action}, s2=${s2StillBlocked.action}`
      );

      // 2.6 Capacity allows evicting ONLY failed entries while preserving uncertain_side_effect
      const evictLedger = new ExecutionLedger({ persistPath: null, maxEntries: 2 });
      const f1 = evictLedger.acquireWriteSlot({
        sessionId: "s1", workflowId: "w", taskId: "f1", toolName: "op", method: "POST", url: "https://93.184.216.34/f1", args: {},
      });
      evictLedger.markFailed(f1.idempotencyKey, "400");
      const u1 = evictLedger.acquireWriteSlot({
        sessionId: "s1", workflowId: "w", taskId: "u1", toolName: "op", method: "POST", url: "https://93.184.216.34/u1", args: {},
      });
      evictLedger.markUncertain(u1.idempotencyKey, "500");
      const n1 = evictLedger.acquireWriteSlot({
        sessionId: "s1", workflowId: "w", taskId: "n1", toolName: "op", method: "POST", url: "https://93.184.216.34/n1", args: {},
      });
      check(
        "2.6 Capacity evicts failed record cleanly while keeping uncertain_side_effect intact",
        n1.action === "proceed" &&
          !evictLedger.getRecord(f1.idempotencyKey) &&
          evictLedger.getRecord(u1.idempotencyKey)?.status === "uncertain_side_effect"
      );

      // 2.7 Concurrent duplicate external POST -> hits upstream EXACTLY ONCE
      const concFile = path.join(tempDir, "conc_ledger.json");
      const concLedger = new ExecutionLedger({ persistPath: concFile });
      let upstreamHits = 0;
      const concMock = new MockAgent();
      concMock.disableNetConnect();
      concMock
        .get("https://93.184.216.34")
        .intercept({ path: "/once", method: "POST" })
        .reply(201, { id: "ord_1" }, { headers: { "content-type": "application/json" } })
        .delay(80)
        .times(5);
      const results = await Promise.all(
        Array.from({ length: 5 }, () =>
          callExternalApi(
            {
              url: "https://93.184.216.34/once",
              method: "POST",
              sideEffect: "write",
              body: { b: 2, a: 1 },
              idempotencyContext: {
                sessionId: "user_a",
                workflowId: "wf_1",
                taskId: "task_1",
                toolName: "create_order",
                args: { a: 1, b: 2 },
                ledger: concLedger,
              },
            },
            undefined,
            concMock
          ).then((r) => {
            if (!r.replayedFromCache && r.ok) upstreamHits += 1;
            return r;
          })
        )
      );
      await concMock.close();
      const succeededCount = results.filter((r) => r.ok && r.status === 201).length;
      const conflictCount = results.filter((r) => r.status === 409 && r.statusText === "CONFLICT_PENDING").length;
      check(
        "2.7 Five concurrent identical write requests execute upstream EXACTLY once (4 blocked as 409)",
        upstreamHits === 1 && succeededCount === 1 && conflictCount === 4,
        `hits=${upstreamHits} ok=${succeededCount} conflicts=${conflictCount}`
      );

      // 2.8 File mode 0o600, no leaked .tmp files, and crash-restart pending -> uncertain_side_effect
      const statConc = fs.statSync(concFile);
      const leftoverTmps = fs.readdirSync(tempDir).filter((f) => f.includes(".tmp"));
      const restartPending = concLedger.acquireWriteSlot({
        sessionId: "user_a", workflowId: "wf_1", taskId: "task_crash", toolName: "create_order", method: "POST", url: "https://93.184.216.34/crash", args: {},
      });
      const afterRestart = new ExecutionLedger({ persistPath: concFile });
      afterRestart.reloadFromDiskForTests();
      const crashSlotAfter = afterRestart.acquireWriteSlot({
        sessionId: "user_a", workflowId: "wf_1", taskId: "task_crash", toolName: "create_order", method: "POST", url: "https://93.184.216.34/crash", args: {},
      });
      const replayDoneAfter = afterRestart.acquireWriteSlot({
        sessionId: "user_a", workflowId: "wf_1", taskId: "task_1", toolName: "create_order", method: "POST", url: "https://93.184.216.34/once", args: { b: 2, a: 1 },
      });
      check(
        "2.8 Ledger persisted with mode 0600, zero .tmp leaks, crash pending->uncertain, succeeded->cached",
        (statConc.mode & 0o777) === 0o600 &&
          leftoverTmps.length === 0 &&
          restartPending.action === "proceed" &&
          crashSlotAfter.action === "blocked_uncertain" &&
          replayDoneAfter.action === "return_cached",
        `mode=${(statConc.mode & 0o777).toString(8)} tmps=${leftoverTmps.length}`
      );

      // 2.9 Canonicalization, circular ref fail-closed, cross-user & cross-workflow key isolation
      const kUserA = generateIdempotencyKey({
        sessionId: "user_a", workflowId: "w1", taskId: "t1", toolName: "pay", method: "POST", url: "https://93.184.216.34/p", args: { z: 1, a: 0 },
      });
      const kUserAReordered = generateIdempotencyKey({
        sessionId: "user_a", workflowId: "w1", taskId: "t1", toolName: "pay", method: "POST", url: "https://93.184.216.34/p", args: { a: -0, z: 1 },
      });
      const kUserB = generateIdempotencyKey({
        sessionId: "user_b", workflowId: "w1", taskId: "t1", toolName: "pay", method: "POST", url: "https://93.184.216.34/p", args: { z: 1, a: 0 },
      });
      const kOtherWf = generateIdempotencyKey({
        sessionId: "user_a", workflowId: "w2", taskId: "t1", toolName: "pay", method: "POST", url: "https://93.184.216.34/p", args: { z: 1, a: 0 },
      });
      const circular: any = {};
      circular.self = circular;
      let circularBlocked = false;
      try {
        canonicalizeJson(circular);
      } catch (e: any) {
        circularBlocked = String(e?.message || "").includes("LEDGER_CANONICALIZE_CIRCULAR");
      }
      check(
        "2.9 Idempotency key canonicalizes reordered keys & -0, isolates users/workflows, rejects circular args",
        kUserA === kUserAReordered &&
          kUserA !== kUserB &&
          kUserA !== kOtherWf &&
          circularBlocked
      );

      // 2.10 Defense-in-depth: missing cachedResult on succeeded does NOT re-execute write
      const missingCacheLedger = new ExecutionLedger({ persistPath: null });
      const mcSlot = missingCacheLedger.acquireWriteSlot({
        sessionId: "s1", workflowId: "w1", taskId: "mc", toolName: "op", method: "POST", url: "https://93.184.216.34/mc", args: null,
      });
      missingCacheLedger.markSucceeded(mcSlot.idempotencyKey, {
        ok: true, status: 200, statusText: "OK", url: "https://93.184.216.34/mc", contentType: "text/plain", data: "ok", truncated: false, durationMs: 1,
      });
      delete missingCacheLedger.getRecord(mcSlot.idempotencyKey)!.cachedResult;
      const mcMock = new MockAgent();
      mcMock.disableNetConnect();
      let mcHits = 0;
      mcMock.get("https://93.184.216.34").intercept({ path: "/mc", method: "POST" }).reply(() => {
        mcHits += 1;
        return { statusCode: 200, data: "should-not-hit" };
      });
      const mcRes = await callExternalApi(
        {
          url: "https://93.184.216.34/mc",
          method: "POST",
          sideEffect: "write",
          idempotencyContext: { sessionId: "s1", workflowId: "w1", taskId: "mc", toolName: "op", args: null, ledger: missingCacheLedger },
        },
        undefined,
        mcMock
      );
      await mcMock.close();
      check(
        "2.10 Missing cachedResult on succeeded returns 409 LEDGER_CACHE_MISSING without re-executing",
        mcRes.ok === false && mcRes.status === 409 && mcRes.statusText === "LEDGER_CACHE_MISSING" && mcHits === 0,
        `status=${mcRes.status} text=${mcRes.statusText} hits=${mcHits}`
      );

      // 2.11 Post-send persistence failure returns uncertain_side_effect safely
      const postSendPath = path.join(tempDir, "post_send.json");
      const postSendLedger = new ExecutionLedger({ persistPath: postSendPath });
      const psMock = new MockAgent();
      psMock.disableNetConnect();
      psMock.get("https://93.184.216.34").intercept({ path: "/ps", method: "POST" }).reply(async () => {
        // Inject fault BEFORE response completes: replace ledger file with a directory to force persist failure!
        fs.unlinkSync(postSendPath);
        fs.mkdirSync(postSendPath);
        return { statusCode: 200, data: { ok: true } };
      });
      const psRes = await callExternalApi(
        {
          url: "https://93.184.216.34/ps",
          method: "POST",
          sideEffect: "write",
          idempotencyContext: { sessionId: "s1", workflowId: "w1", taskId: "ps", toolName: "op", ledger: postSendLedger },
        },
        undefined,
        psMock
      );
      await psMock.close();
      check(
        "2.11 Post-send ledger persist failure returns uncertain_side_effect + requiresUserConfirmation",
        psRes.ok === false &&
          psRes.ledgerStatus === "uncertain_side_effect" &&
          psRes.requiresUserConfirmation === true &&
          postSendLedger.getHealthStatus().state === "non_file_rejected",
        `ok=${psRes.ok} status=${psRes.ledgerStatus} health=${postSendLedger.getHealthStatus().state}`
      );
    }

    // -------------------------------------------------------------------------
    // 3. HMAC-SHA256 Integrity Auth, T1-T8 Tampering, Rotation & Mandatory Context
    // -------------------------------------------------------------------------
    console.log("\n--- 3. HMAC-SHA256 Integrity Auth, T1-T8 Tampering & Rotation ---");
    {
      const keyV1 = "ledger-hmac-primary-secret-key-v1-9f8e7d6c5b4a3210";
      const keyV2 = "ledger-hmac-rotated-secret-key-v2-1a2b3c4d5e6f7890";
      const wrongKey = "ledger-hmac-wrong-secret-key-xxxx-0011223344556677";

      const seedSignedV2 = async (targetFile: string) => {
        fs.rmSync(targetFile, { force: true, recursive: true });
        const l = new ExecutionLedger({
          persistPath: targetFile,
          hmacSecret: keyV1,
          hmacKeyId: "k1",
          isProduction: true,
        });
        const mock = new MockAgent();
        mock.disableNetConnect();
        mock
          .get("https://93.184.216.34")
          .intercept({ path: "/hmac-pay", method: "POST" })
          .reply(201, { paid: true, amount: 10 }, { headers: { "content-type": "application/json" } });
        const res = await callExternalApi(
          {
            url: "https://93.184.216.34/hmac-pay",
            method: "POST",
            sideEffect: "write",
            body: { amount: 10 },
            idempotencyContext: {
              sessionId: "user_A",
              workflowId: "wf_1",
              taskId: "t_1",
              toolName: "pay_tool",
              args: { amount: 10 },
              ledger: l,
            },
          },
          undefined,
          mock
        );
        await mock.close();
        const envelope = JSON.parse(fs.readFileSync(targetFile, "utf-8"));
        return { key: res.idempotencyKey!, envelope };
      };

      const verifyTamperBlockedZeroEgress = async (
        label: string,
        mutateFn: (env: any) => any,
        expectedState = "integrity_failed",
        ledgerOpts?: Partial<ConstructorParameters<typeof ExecutionLedger>[0]>
      ) => {
        const f = path.join(tempDir, `tamper_${label.replace(/[^a-z0-9]/gi, "_")}.json`);
        const { envelope } = await seedSignedV2(f);
        const mutated = mutateFn(structuredClone(envelope));
        fs.writeFileSync(f, JSON.stringify(mutated, null, 2), "utf-8");

        const verifier = new ExecutionLedger({
          persistPath: f,
          hmacSecret: keyV1,
          hmacKeyId: "k1",
          isProduction: true,
          ...ledgerOpts,
        });
        let hits = 0;
        const mock = new MockAgent();
        mock.disableNetConnect();
        mock
          .get("https://93.184.216.34")
          .intercept({ path: "/hmac-pay", method: "POST" })
          .reply(() => {
            hits += 1;
            return { statusCode: 201, data: { paid: true, duplicate: true } };
          });
        const res = await callExternalApi(
          {
            url: "https://93.184.216.34/hmac-pay",
            method: "POST",
            sideEffect: "write",
            body: { amount: 10 },
            idempotencyContext: {
              sessionId: "user_A",
              workflowId: "wf_1",
              taskId: "t_1",
              toolName: "pay_tool",
              args: { amount: 10 },
              ledger: verifier,
            },
          },
          undefined,
          mock
        );
        await mock.close();
        check(
          label,
          verifier.getHealthStatus().state === expectedState &&
            res.ok === false &&
            res.status === 503 &&
            hits === 0,
          `state=${verifier.getHealthStatus().state} status=${res.status} hits=${hits}`
        );
      };

      // T0: Confirm schemaVersion 2 envelope fields written cleanly
      {
        const f0 = path.join(tempDir, "signed_v2_check.json");
        const { envelope } = await seedSignedV2(f0);
        check(
          "3.0 Ledger persists schemaVersion 2 envelope with keyId, recordCount, and 64-hex HMAC integrityMac",
          envelope.schemaVersion === 2 &&
            envelope.keyId === "k1" &&
            envelope.recordCount === 1 &&
            typeof envelope.integrityMac === "string" &&
            /^[a-f0-9]{64}$/i.test(envelope.integrityMac)
        );
      }

      // T1: cachedResult tampering
      await verifyTamperBlockedZeroEgress("3.1 [T1] Tampered cachedResult blocked with 0 outbound writes", (env) => {
        env.records[0].cachedResult.data = { paid: true, amount: 999999, forged: true };
        return env;
      });

      // T2: sessionId & workflowId tampering
      await verifyTamperBlockedZeroEgress("3.2 [T2] Tampered sessionId/workflowId blocked with 0 outbound writes", (env) => {
        env.records[0].sessionId = "user_ATTACKER";
        env.records[0].workflowId = "wf_FORGED";
        return env;
      });

      // T2b: executionAttempt forgery
      await verifyTamperBlockedZeroEgress("3.3 [T2b] Forged executionAttempt blocked with 0 outbound writes", (env) => {
        env.records[0].executionAttempt = 99;
        return env;
      });

      // T3: succeeded downgraded to failed
      await verifyTamperBlockedZeroEgress("3.4 [T3] Status downgrade succeeded->failed blocked with 0 outbound writes", (env) => {
        env.records[0].status = "failed";
        delete env.records[0].cachedResult;
        return env;
      });

      // T4: expiresAt backdated
      await verifyTamperBlockedZeroEgress("3.5 [T4] Backdated expiresAt blocked with 0 outbound writes", (env) => {
        env.records[0].expiresAt = Date.now() - 1000;
        return env;
      });

      // T5: records deleted / truncated (both with unchanged recordCount and forged recordCount)
      await verifyTamperBlockedZeroEgress("3.6 [T5a] Record deletion (recordCount mismatch) blocked with 0 outbound writes", (env) => {
        env.records = [];
        return env;
      });
      await verifyTamperBlockedZeroEgress("3.7 [T5b] Record deletion with forged recordCount blocked by envelope MAC", (env) => {
        env.records = [];
        env.recordCount = 0;
        return env;
      });

      // T8: Fake 64-hex idempotency key
      await verifyTamperBlockedZeroEgress("3.8 [T8] Forged 64-hex idempotencyKey blocked with 0 outbound writes", (env) => {
        env.records[0].idempotencyKey = "f".repeat(64);
        return env;
      });

      // Valid MAC covering a tampered bad-schema record must still fail schema validation
      await verifyTamperBlockedZeroEgress(
        "3.9 Validly signed envelope containing invalid status still fails schema check",
        (env) => {
          env.records[0].status = "magic_bypass";
          env.integrityMac = computeLedgerEnvelopeMac(keyV1, {
            schemaVersion: 2,
            keyId: env.keyId,
            updatedAt: env.updatedAt,
            recordCount: env.recordCount,
            records: env.records,
          });
          return env;
        },
        "corrupt"
      );

      // HMAC key missing in production -> fail-closed 0 outbound writes
      {
        const fMiss = path.join(tempDir, "key_missing_prod.json");
        const lMiss = new ExecutionLedger({ persistPath: fMiss, hmacSecret: "", isProduction: true });
        let missHits = 0;
        const mock = new MockAgent();
        mock.disableNetConnect();
        mock.get("https://93.184.216.34").intercept({ path: "/miss", method: "POST" }).reply(() => {
          missHits += 1;
          return { statusCode: 200, data: "bad" };
        });
        const res = await callExternalApi(
          {
            url: "https://93.184.216.34/miss",
            method: "POST",
            sideEffect: "write",
            idempotencyContext: { sessionId: "s", workflowId: "w", taskId: "t", toolName: "op", args: null, ledger: lMiss },
          },
          undefined,
          mock
        );
        await mock.close();
        check(
          "3.10 Missing LEDGER_HMAC_SECRET in production fails closed (key_missing, 0 outbound writes)",
          lMiss.getHealthStatus().state === "key_missing" && res.status === 503 && missHits === 0,
          `state=${lMiss.getHealthStatus().state} hits=${missHits}`
        );
      }

      // Wrong HMAC secret -> integrity_failed & 0 outbound writes
      await verifyTamperBlockedZeroEgress(
        "3.11 Wrong LEDGER_HMAC_SECRET fails verification with 0 outbound writes",
        (env) => env,
        "integrity_failed",
        { hmacSecret: wrongKey, hmacKeyId: "k1" }
      );

      // Zero-downtime key rotation: k1 signed -> load with k2 active + k1 in previousSecrets -> re-signed as k2!
      {
        const fRot = path.join(tempDir, "key_rotation.json");
        await seedSignedV2(fRot);
        const rotatedLedger = new ExecutionLedger({
          persistPath: fRot,
          hmacSecret: keyV2,
          hmacKeyId: "k2",
          previousHmacSecrets: { k1: keyV1 },
          isProduction: true,
        });
        const slot = rotatedLedger.acquireWriteSlot({
          sessionId: "user_A",
          workflowId: "wf_1",
          taskId: "t_1",
          toolName: "pay_tool",
          method: "POST",
          url: "https://93.184.216.34/hmac-pay",
          args: { amount: 10 },
        });
        const rotatedEnvelope = JSON.parse(fs.readFileSync(fRot, "utf-8"));
        // Verify rotated file now loads with ONLY keyV2 (k1 removed)
        const afterDropOldKey = new ExecutionLedger({
          persistPath: fRot,
          hmacSecret: keyV2,
          hmacKeyId: "k2",
          isProduction: true,
        });
        const slot2 = afterDropOldKey.acquireWriteSlot({
          sessionId: "user_A",
          workflowId: "wf_1",
          taskId: "t_1",
          toolName: "pay_tool",
          method: "POST",
          url: "https://93.184.216.34/hmac-pay",
          args: { amount: 10 },
        });
        check(
          "3.12 Key rotation verifies previous k1, preserves cached replay, re-signs as k2 cleanly",
          slot.action === "return_cached" &&
            rotatedEnvelope.keyId === "k2" &&
            slot2.action === "return_cached" &&
            afterDropOldKey.getHealthStatus().state === "ok",
          `envKeyId=${rotatedEnvelope.keyId} slot=${slot.action} slot2=${slot2.action}`
        );
      }

      // Unsigned v1 ledger rejected by default, migrated only with explicit opt-in
      {
        const fV1 = path.join(tempDir, "legacy_v1.json");
        const v1Key = generateIdempotencyKey({
          sessionId: "user_A",
          workflowId: "wf_1",
          taskId: "t_v1",
          toolName: "pay",
          method: "POST",
          url: "https://93.184.216.34/v1",
          args: { n: 1 },
        });
        fs.writeFileSync(
          fV1,
          JSON.stringify({
            schemaVersion: 1,
            updatedAt: Date.now(),
            records: [
              {
                idempotencyKey: v1Key,
                sessionId: "user_A",
                workflowId: "wf_1",
                taskId: "t_v1",
                toolName: "pay",
                sideEffect: "write",
                method: "POST",
                url: "https://93.184.216.34/v1",
                status: "uncertain_side_effect",
                executionAttempt: 1,
                createdAt: Date.now(),
                updatedAt: Date.now(),
                expiresAt: Date.now() + 60_000,
              },
            ],
          }),
          "utf-8"
        );
        const deniedV1 = new ExecutionLedger({
          persistPath: fV1,
          hmacSecret: keyV1,
          hmacKeyId: "k1",
          isProduction: true,
        });
        const deniedSlot = deniedV1.acquireWriteSlot({
          sessionId: "user_A",
          workflowId: "wf_1",
          taskId: "t_v1",
          toolName: "pay",
          method: "POST",
          url: "https://93.184.216.34/v1",
          args: { n: 1 },
        });
        const migratedV1 = new ExecutionLedger({
          persistPath: fV1,
          hmacSecret: keyV1,
          hmacKeyId: "k1",
          isProduction: true,
          allowUnsignedV1Migration: true,
        });
        const migSlot = migratedV1.acquireWriteSlot({
          sessionId: "user_A",
          workflowId: "wf_1",
          taskId: "t_v1",
          toolName: "pay",
          method: "POST",
          url: "https://93.184.216.34/v1",
          args: { n: 1 },
        });
        const upgradedEnv = JSON.parse(fs.readFileSync(fV1, "utf-8"));
        check(
          "3.13 Unsigned v1 ledger rejected fail-closed by default and upgraded to signed v2 only on explicit opt-in",
          deniedSlot.action === "blocked_ledger_unavailable" &&
            deniedV1.getHealthStatus().state === "integrity_failed" &&
            migSlot.action === "blocked_uncertain" &&
            upgradedEnv.schemaVersion === 2 &&
            typeof upgradedEnv.integrityMac === "string",
          `denied=${deniedV1.getHealthStatus().state} mig=${migSlot.action} ver=${upgradedEnv.schemaVersion}`
        );
      }

      // Mandatory idempotencyContext contract on externalApi write calls (0 outbound writes!)
      {
        let bypassHits = 0;
        const mock = new MockAgent();
        mock.disableNetConnect();
        mock.get("https://93.184.216.34").intercept({ path: "/no-ctx", method: "POST" }).reply(() => {
          bypassHits += 1;
          return { statusCode: 200, data: "should-never-execute" };
        });
        const noCtxRes = await callExternalApi(
          {
            url: "https://93.184.216.34/no-ctx",
            method: "POST",
            sideEffect: "write",
            body: { amount: 1 },
          },
          undefined,
          mock
        );
        await mock.close();
        check(
          "3.14 [T7] Write call missing idempotencyContext is immediately rejected (400 IDEMPOTENCY_CONTEXT_REQUIRED, 0 outbound writes)",
          noCtxRes.ok === false &&
            noCtxRes.status === 400 &&
            noCtxRes.statusText === "IDEMPOTENCY_CONTEXT_REQUIRED" &&
            bypassHits === 0,
          `status=${noCtxRes.status} text=${noCtxRes.statusText} hits=${bypassHits}`
        );
      }
    }
  } finally {
    fs.rmSync(tempDir, { recursive: true, force: true });
  }

  console.log(`\n=== Stage 1 P0-2 & Ledger Summary: ${passed} passed, ${failed} failed ===`);
  if (failed > 0) process.exit(1);
}

main().catch((err) => {
  console.error("FATAL:", err);
  process.exit(1);
});
