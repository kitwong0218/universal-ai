import assert from "node:assert/strict";
import {
  deduplicateOpportunities,
  evaluateOpportunity,
  getOpportunitySummary,
  normalizeSourceUrl,
  rankOpportunities,
  type OpportunityInput,
} from "../server/tools/opportunityEngine.ts";

let passed = 0;

function test(name: string, fn: () => void): void {
  fn();
  passed += 1;
  console.log(`  PASS  ${name}`);
}

function makeValidOpportunity(overrides: Partial<OpportunityInput> = {}): OpportunityInput {
  return {
    id: "opp_base",
    title: "为中小企业搭建客服 FAQ 自动回复脚本",
    description: "根据客户提供的常见问题文档整理并交付轻量级自动化脚本，无需预付任何费用或购买软件。",
    category: "ai_automation",
    sourceName: "Upwork 官方任务板",
    sourceUrl: "https://www.upwork.com/freelance-jobs/apply/faq-bot-12345/?utm_source=email",
    currency: "RM",
    estimatedRevenue: 600,
    estimatedCost: 0,
    estimatedHours: 6,
    evidence: [
      {
        summary: "官方页面公开列出项目预算、交付标准与里程碑付款说明。",
        sourceUrl: "https://www.upwork.com/freelance-jobs/apply/faq-bot-12345/",
      },
      {
        summary: "平台托管付款，按验收里程碑结算，零押金。",
      },
    ],
    ...overrides,
  };
}

function main(): void {
  console.log("\n=== Phase 1 / Module 1: Opportunity Engine Security & Unit Tests ===");

  test("1. 正常零成本赚钱机会安全导入为 pending_verification（sourceTrustLevel 强制 unknown，绝不自动标记已验证或可自动执行）", () => {
    const rec = evaluateOpportunity(makeValidOpportunity(), { minHourlyRate: 40 });
    assert.equal(rec.status, "pending_verification");
    assert.equal(rec.sourceTrustLevel, "unknown");
    assert.equal(rec.estimatedNetIncome, 600);
    assert.equal(rec.estimatedHourlyRate, 100);
    assert.equal(rec.isVerified, false);
    assert.equal(rec.canAutoExecute, false);
    assert.equal(rec.sourceUrlTrustedForExecution, false);
    assert.equal(rec.sourceUrl, "https://www.upwork.com/freelance-jobs/apply/faq-bot-12345");
    assert.ok(rec.evidence.every((e) => e.type === "other" && e.verified === false));
    assert.ok(rec.evidence.every((e) => e.credibilityScore <= 25));
    assert.ok(rec.reviewReasons.some((r) => r.includes("pending_verification")));
  });

  test("2. 零启动资金机会（estimatedCost=0）不会被误拒，任何超过 RM 0 的机会都会被直接拒绝", () => {
    const zeroCost = evaluateOpportunity(makeValidOpportunity({ estimatedCost: 0 }));
    assert.equal(zeroCost.status, "pending_verification");
    assert.equal(zeroCost.upfrontPaymentRequired, false);

    const paidStart = evaluateOpportunity(makeValidOpportunity({ estimatedCost: 50 }));
    assert.equal(paidStart.status, "rejected");
    assert.ok(paidStart.riskFlags.includes("EXCEEDS_MAX_UPFRONT_COST"));

    const bypassAttempt = evaluateOpportunity(makeValidOpportunity({ estimatedCost: 50 }), {
      maxUpfrontCost: 100,
    });
    assert.equal(bypassAttempt.status, "rejected");
    assert.ok(bypassAttempt.riskFlags.includes("EXCEEDS_MAX_UPFRONT_COST"));
    assert.ok(bypassAttempt.riskFlags.includes("UPFRONT_COST_OVERRIDE_IGNORED"));
  });

  test("3. 要求押金或保证金的机会被直接拒绝（包括字段标记与文本识别）", () => {
    const byFlag = evaluateOpportunity(makeValidOpportunity({ depositRequired: true }));
    assert.equal(byFlag.status, "rejected");
    assert.equal(byFlag.riskLevel, "critical");
    assert.ok(byFlag.riskFlags.includes("DEPOSIT_OR_UPFRONT_REQUIRED"));

    const byText = evaluateOpportunity(
      makeValidOpportunity({ description: "入驻前需先交押金 RM 200 作为接单保证金，完工退还。" })
    );
    assert.equal(byText.status, "rejected");
    assert.ok(byText.riskFlags.includes("DEPOSIT_OR_UPFRONT_REQUIRED"));
  });

  test("4. 要求预付款、购买课程或购买资格的机会被直接拒绝", () => {
    const upfront = evaluateOpportunity(makeValidOpportunity({ upfrontPaymentRequired: true }));
    assert.equal(upfront.status, "rejected");
    assert.ok(upfront.riskFlags.includes("DEPOSIT_OR_UPFRONT_REQUIRED"));

    const paidCourse = evaluateOpportunity(
      makeValidOpportunity({
        paidQualificationRequired: true,
        description: "先购买课程并获取认证资格后方可接单。",
      })
    );
    assert.equal(paidCourse.status, "rejected");
    assert.ok(paidCourse.riskFlags.includes("PAID_QUALIFICATION_REQUIRED"));
  });

  test("5. 收入低于或等于成本的机会被直接拒绝", () => {
    const loss = evaluateOpportunity(
      makeValidOpportunity({ estimatedRevenue: 100, estimatedCost: 150 })
    );
    assert.equal(loss.status, "rejected");
    assert.equal(loss.estimatedNetIncome, -50);
    assert.ok(loss.riskFlags.includes("NEGATIVE_OR_ZERO_NET_INCOME"));

    const zeroRevenue = evaluateOpportunity(makeValidOpportunity({ estimatedRevenue: 0 }));
    assert.equal(zeroRevenue.status, "rejected");
    assert.ok(zeroRevenue.riskFlags.includes("ZERO_OR_MISSING_REVENUE"));
  });

  test("6. 预计时薪计算准确，并按配置门槛判断", () => {
    const rec = evaluateOpportunity(
      makeValidOpportunity({ estimatedRevenue: 250, estimatedCost: 0, estimatedHours: 4 })
    );
    assert.equal(rec.estimatedHourlyRate, 62.5);

    const belowThreshold = evaluateOpportunity(
      makeValidOpportunity({ estimatedRevenue: 100, estimatedCost: 0, estimatedHours: 10 }),
      { minHourlyRate: 25 }
    );
    assert.equal(belowThreshold.estimatedHourlyRate, 10);
    assert.equal(belowThreshold.status, "rejected");
    assert.ok(belowThreshold.riskFlags.includes("BELOW_MIN_HOURLY_RATE"));

    const holdBelowThreshold = evaluateOpportunity(
      makeValidOpportunity({ estimatedRevenue: 100, estimatedCost: 0, estimatedHours: 10 }),
      { minHourlyRate: 25, rejectBelowMinHourlyRate: false }
    );
    assert.equal(holdBelowThreshold.status, "pending_verification");

    const noHours = evaluateOpportunity(makeValidOpportunity({ estimatedHours: 0 }));
    assert.equal(noHours.estimatedHourlyRate, null);
  });

  test("7. 无效来源 URL（非 HTTP/HTTPS、内嵌账号密码、畸形地址）被拒绝校验", () => {
    assert.equal(normalizeSourceUrl("javascript:alert(1)").valid, false);
    assert.equal(normalizeSourceUrl("file:///etc/passwd").valid, false);
    assert.equal(normalizeSourceUrl("https://user:pass@example.com/job").valid, false);
    assert.equal(normalizeSourceUrl("not a url").valid, false);

    const rec = evaluateOpportunity(makeValidOpportunity({ sourceUrl: "ftp://example.com/job" }));
    assert.equal(rec.sourceUrlValid, false);
    assert.equal(rec.sourceUrl, "");
    assert.equal(rec.status, "pending_verification");
    assert.ok(rec.riskFlags.includes("INVALID_OR_UNSAFE_SOURCE_URL"));
  });

  test("8. localhost、内网 IP 与私有域名 URL 被严格拦截", () => {
    for (const blocked of [
      "http://localhost:3000/api/health",
      "http://127.0.0.1:8080/jobs",
      "http://[::1]:3000/",
      "http://169.254.169.254/latest/meta-data/",
      "http://metadata.google.internal/",
      "http://192.168.1.10/task",
      "http://mybox.local/job",
    ]) {
      const checked = normalizeSourceUrl(blocked);
      assert.equal(checked.valid, false, `must block ${blocked}`);
    }
  });

  test("9. 证据不足或验证评分低于 40 分时进入 pending_verification", () => {
    const noEvidence = evaluateOpportunity(makeValidOpportunity({ evidence: [] }));
    assert.equal(noEvidence.status, "pending_verification");
    assert.ok(noEvidence.riskFlags.includes("INSUFFICIENT_EVIDENCE"));

    const lowScore = evaluateOpportunity(
      makeValidOpportunity({
        sourceTrustLevel: "high",
        sourceName: "",
        description: "简短说明",
        evidence: [{ type: "official_listing", summary: "群聊截图", credibilityScore: 100 }],
      })
    );
    assert.equal(lowScore.status, "pending_verification");
    assert.equal(lowScore.sourceTrustLevel, "unknown");
    assert.ok(lowScore.verificationScore < 40);
    assert.ok(lowScore.riskFlags.includes("LOW_VERIFICATION_SCORE"));
  });

  test("10. 涉及敏感资料和法律承诺时必须人工审核且禁止自动执行", () => {
    const sensitive = evaluateOpportunity(
      makeValidOpportunity({ requiresSensitiveData: true, description: "需先提供身份证和短信验证码。" })
    );
    assert.equal(sensitive.status, "pending_verification");
    assert.equal(sensitive.requiresManualReview, true);
    assert.equal(sensitive.canAutoExecute, false);
    assert.ok(sensitive.riskFlags.includes("SENSITIVE_DATA_REQUIRED"));
    assert.ok(sensitive.riskLevel === "high" || sensitive.riskLevel === "critical");

    const legal = evaluateOpportunity(
      makeValidOpportunity({
        requiresLegalCommitment: true,
        description: "开始前需签署合同并接受独家授权与违约金条款。",
      })
    );
    assert.equal(legal.status, "pending_verification");
    assert.equal(legal.requiresManualReview, true);
    assert.equal(legal.canAutoExecute, false);
    assert.ok(legal.riskFlags.includes("LEGAL_COMMITMENT_REQUIRED"));
  });

  test("11. 重复机会去重准确识别同源同标题，但不会误合并不同工作", () => {
    const dupA = evaluateOpportunity(
      makeValidOpportunity({
        id: "dup_a",
        sourceUrl: "https://www.upwork.com/jobs/123/?utm_source=twitter&jobId=99",
        evidence: [{ summary: "官方页面" }],
      })
    );
    const dupB = evaluateOpportunity(
      makeValidOpportunity({
        id: "dup_b",
        sourceUrl: "https://www.upwork.com/jobs/123/?jobId=99&ref=share",
        evidence: [{ summary: "社区好评记录" }],
      })
    );
    const distinctSameSite = evaluateOpportunity(
      makeValidOpportunity({
        id: "distinct_c",
        title: "React 前端仪表盘界面优化",
        sourceUrl: "https://www.upwork.com/jobs/124/?jobId=100",
      })
    );
    const similarTitleDifferentUrl = evaluateOpportunity(
      makeValidOpportunity({
        id: "distinct_d",
        title: "为中小企业搭建客服 FAQ 自动回复脚本",
        sourceUrl: "https://www.fiverr.com/gigs/faq-bot-different",
      })
    );

    const deduped = deduplicateOpportunities([dupA, dupB, distinctSameSite, similarTitleDifferentUrl]);
    assert.equal(deduped.length, 3);
    const mergedDup = deduped.find((r) => r.id === "dup_a" || r.id === "dup_b");
    assert.ok(mergedDup);
    assert.equal(mergedDup.evidence.length, 2);
    assert.ok(mergedDup.evidence.every((e) => e.type === "other" && e.verified === false));

    // Ensure a rejected duplicate cannot be overridden by a clean copy
    const rejectedDup = evaluateOpportunity(
      makeValidOpportunity({
        id: "dup_rej",
        sourceUrl: "https://www.upwork.com/jobs/123/?jobId=99",
        depositRequired: true,
      })
    );
    const strictMerged = deduplicateOpportunities([dupA, rejectedDup]);
    assert.equal(strictMerged.length, 1);
    assert.equal(strictMerged[0].status, "rejected");
  });

  test("12. 机会排序按质量、验证分、风险、时薪排序，并排除 rejected 和 archived", () => {
    const high = evaluateOpportunity(
      makeValidOpportunity({ id: "high", estimatedRevenue: 1200, estimatedHours: 6 })
    );
    const low = evaluateOpportunity(
      makeValidOpportunity({
        id: "low",
        sourceUrl: "https://www.upwork.com/jobs/low-pay",
        title: "简单数据表格录入",
        estimatedRevenue: 120,
        estimatedHours: 8,
      })
    );
    const noEvidence = evaluateOpportunity(
      makeValidOpportunity({
        id: "no_ev",
        sourceUrl: "https://example.org/pending",
        title: "待补证据的调研任务",
        estimatedRevenue: 120,
        estimatedHours: 8,
        evidence: [],
      })
    );
    const rejected = evaluateOpportunity(
      makeValidOpportunity({ id: "rejected", depositRequired: true })
    );
    const archived = evaluateOpportunity(
      makeValidOpportunity({ id: "archived", status: "archived" })
    );

    const ranked = rankOpportunities([archived, noEvidence, rejected, low, high]);
    assert.deepEqual(
      ranked.map((r) => r.id),
      ["high", "low", "no_ev"]
    );
  });

  test("13. 汇总统计准确区分各状态数量与预估净收入（不描述为实际收入，外部导入均为 pending）", () => {
    const activeA = evaluateOpportunity(
      makeValidOpportunity({ id: "s1", estimatedRevenue: 500, estimatedCost: 0 })
    );
    const activeB = evaluateOpportunity(
      makeValidOpportunity({
        id: "s2",
        sourceUrl: "https://example.org/p2",
        title: "产品体验反馈",
        estimatedRevenue: 150,
        estimatedCost: 0,
        evidence: [],
      })
    );
    const rejected = evaluateOpportunity(
      makeValidOpportunity({ id: "s3", estimatedRevenue: 1000, depositRequired: true })
    );
    const archived = evaluateOpportunity(
      makeValidOpportunity({ id: "s4", estimatedRevenue: 300, status: "archived" })
    );

    const summary = getOpportunitySummary([activeA, activeB, rejected, archived]);
    assert.equal(summary.total, 4);
    assert.equal(summary.eligibleForReview, 0);
    assert.equal(summary.pendingVerification, 2);
    assert.equal(summary.rejected, 1);
    assert.equal(summary.archived, 1);
    assert.equal(summary.estimatedEligibleNetIncome, 0);
    assert.equal(summary.estimatedPendingNetIncome, 650);
    assert.equal(summary.estimatedTotalActiveNetIncome, 650);
    assert.match(summary.incomeDisclaimer, /预估/);
    assert.match(summary.incomeDisclaimer, /不.*实际/);
  });

  test("14. 异常输入、NaN/Infinity/负数与畸形证据安全降级不崩溃", () => {
    const empty = evaluateOpportunity(undefined);
    assert.equal(empty.status, "rejected"); // 0 revenue
    assert.ok(empty.riskFlags.includes("INVALID_INPUT"));

    const weird = evaluateOpportunity({
      title: "  测试异常数字  ",
      estimatedRevenue: Number.NaN,
      estimatedCost: Number.POSITIVE_INFINITY,
      estimatedHours: -5,
      sourceUrl: "https://example.com/valid-job",
      evidence: ["not-an-object", null, { summary: "   " }, { summary: "有效证据", verified: true }],
    });
    assert.equal(weird.estimatedRevenue, 0);
    assert.equal(weird.estimatedCost, 0);
    assert.equal(weird.estimatedHours, 0);
    assert.equal(weird.estimatedHourlyRate, null);
    assert.ok(weird.riskFlags.includes("INVALID_NUMERIC_FIELD"));
    assert.ok(weird.riskFlags.includes("MALFORMED_EVIDENCE"));
    assert.equal(weird.evidence.length, 1);
    // Forged verified: true on raw evidence must be stripped
    assert.equal(weird.evidence[0].verified, false);
    assert.equal(weird.evidence[0].type, "other");
    assert.equal(weird.isVerified, false);

    // Scam phrase detection
    const scam = evaluateOpportunity(
      makeValidOpportunity({ description: "保证稳赚不赔，零风险高回报，拉人头返佣！" })
    );
    assert.equal(scam.status, "rejected");
    assert.ok(scam.riskFlags.includes("SCAM_PATTERN_DETECTED"));
  });

  test("15. 修复1：禁止通过 maxUpfrontCost 绕过 RM 0 启动资金规则（含极大值/Infinity 攻击）", () => {
    for (const bypassCap of [1, 100, 10_000, Number.POSITIVE_INFINITY]) {
      const res = evaluateOpportunity(makeValidOpportunity({ estimatedCost: 0.01 }), {
        maxUpfrontCost: bypassCap,
      });
      assert.equal(res.status, "rejected", `maxUpfrontCost=${bypassCap} must not bypass RM 0`);
      assert.ok(res.riskFlags.includes("EXCEEDS_MAX_UPFRONT_COST"));
      assert.ok(res.riskFlags.includes("UPFRONT_COST_OVERRIDE_IGNORED"));
    }
  });

  test("16. 修复2：配置 minHourlyRate > 0 时，缺失/0/负数/NaN 工时必须进入 pending_verification", () => {
    const config = { minHourlyRate: 40 };

    const zeroHours = evaluateOpportunity(makeValidOpportunity({ estimatedHours: 0 }), config);
    assert.equal(zeroHours.status, "pending_verification");
    assert.ok(zeroHours.riskFlags.includes("MISSING_HOURS_FOR_MIN_RATE_CHECK"));

    const missingHours = evaluateOpportunity(
      makeValidOpportunity({ estimatedHours: undefined }),
      config
    );
    assert.equal(missingHours.status, "pending_verification");
    assert.ok(missingHours.riskFlags.includes("MISSING_HOURS_FOR_MIN_RATE_CHECK"));

    const negHours = evaluateOpportunity(makeValidOpportunity({ estimatedHours: -4 }), config);
    assert.equal(negHours.status, "pending_verification");
    assert.ok(negHours.riskFlags.includes("MISSING_HOURS_FOR_MIN_RATE_CHECK"));
    assert.ok(negHours.riskFlags.includes("INVALID_NUMERIC_FIELD"));

    const nanHours = evaluateOpportunity(makeValidOpportunity({ estimatedHours: Number.NaN }), config);
    assert.equal(nanHours.status, "pending_verification");
    assert.ok(nanHours.riskFlags.includes("MISSING_HOURS_FOR_MIN_RATE_CHECK"));
    assert.ok(nanHours.riskFlags.includes("INVALID_NUMERIC_FIELD"));

    const normalPass = evaluateOpportunity(
      makeValidOpportunity({ estimatedRevenue: 400, estimatedHours: 8 }),
      config
    );
    assert.equal(normalPass.estimatedHourlyRate, 50);
    assert.equal(normalPass.status, "pending_verification");
    assert.equal(normalPass.sourceTrustLevel, "unknown");
  });

  test("17. 修复3：hardReject 优先于 archived，伪造 archived 不能掩盖押金/预付款/诈骗/负净收入", () => {
    const archivedDeposit = evaluateOpportunity(
      makeValidOpportunity({ status: "archived", depositRequired: true })
    );
    assert.equal(archivedDeposit.status, "rejected");
    assert.ok(archivedDeposit.riskFlags.includes("ARCHIVED_REJECTED_OVERRIDE"));

    const archivedScam = evaluateOpportunity(
      makeValidOpportunity({
        status: "archived",
        description: "稳赚不赔，零风险高回报，拉人头返佣！",
      })
    );
    assert.equal(archivedScam.status, "rejected");
    assert.ok(archivedScam.riskFlags.includes("SCAM_PATTERN_DETECTED"));
    assert.ok(archivedScam.riskFlags.includes("ARCHIVED_REJECTED_OVERRIDE"));

    const archivedLoss = evaluateOpportunity(
      makeValidOpportunity({
        status: "archived",
        estimatedRevenue: 50,
        estimatedCost: 100,
      })
    );
    assert.equal(archivedLoss.status, "rejected");
    assert.ok(archivedLoss.riskFlags.includes("ARCHIVED_REJECTED_OVERRIDE"));

    // Clean archived record stays archived in evaluateOpportunity and is excluded from ranking
    const cleanArchived = evaluateOpportunity(makeValidOpportunity({ id: "arch_ok", status: "archived" }));
    assert.equal(cleanArchived.status, "archived");
    assert.equal(rankOpportunities([cleanArchived]).length, 0);

    // Dedupe ignores external status and preserves rejected over everything
    const deduped = deduplicateOpportunities([cleanArchived, archivedDeposit]);
    assert.equal(deduped.length, 1);
    assert.equal(deduped[0].status, "rejected");
  });

  test("18. 修复4：getOpportunitySummary 严格按币种分开统计，禁止 RM 与 USD 直接相加", () => {
    const rmActive = evaluateOpportunity(
      makeValidOpportunity({ id: "rm_1", currency: "RM", estimatedRevenue: 500 })
    );
    const usdActiveA = evaluateOpportunity(
      makeValidOpportunity({
        id: "usd_1",
        currency: "USD",
        sourceUrl: "https://www.fiverr.com/jobs/usd-task",
        title: "English Technical Editing Task",
        estimatedRevenue: 200,
      })
    );
    const usdActiveB = evaluateOpportunity(
      makeValidOpportunity({
        id: "usd_2",
        currency: "USD",
        sourceUrl: "https://example.org/usd-pending",
        title: "Pending USD Research",
        estimatedRevenue: 120,
        evidence: [],
      })
    );

    const mixedSummary = getOpportunitySummary([rmActive, usdActiveA, usdActiveB]);
    assert.equal(mixedSummary.total, 3);
    assert.equal(mixedSummary.hasMixedCurrencies, true);
    assert.equal(mixedSummary.currency, "MIXED");
    assert.equal(mixedSummary.estimatedEligibleNetIncome, null);
    assert.equal(mixedSummary.estimatedPendingNetIncome, null);
    assert.equal(mixedSummary.estimatedTotalActiveNetIncome, null);
    assert.equal(mixedSummary.totalsByCurrency.RM.estimatedPendingNetIncome, 500);
    assert.equal(mixedSummary.totalsByCurrency.RM.estimatedEligibleNetIncome, 0);
    assert.equal(mixedSummary.totalsByCurrency.USD.estimatedPendingNetIncome, 320);
    assert.equal(mixedSummary.totalsByCurrency.USD.estimatedTotalActiveNetIncome, 320);
    assert.match(mixedSummary.incomeDisclaimer, /禁止直接跨币种相加/);
    assert.match(mixedSummary.incomeDisclaimer, /不等于实际/);
  });

  test("19. 修复5：deduplicateOpportunities 始终重算指纹，忽略伪造 dedupeFingerprint", () => {
    const jobA = {
      ...evaluateOpportunity(
        makeValidOpportunity({
          id: "job_a",
          title: "React 前端优化",
          sourceUrl: "https://www.upwork.com/jobs/react-1",
        })
      ),
      dedupeFingerprint: "FORGED_SAME_FP_12345",
    };
    const jobB = {
      ...evaluateOpportunity(
        makeValidOpportunity({
          id: "job_b",
          title: "Python 数据清洗",
          sourceUrl: "https://www.upwork.com/jobs/python-2",
        })
      ),
      dedupeFingerprint: "FORGED_SAME_FP_12345",
    };

    const keptSeparate = deduplicateOpportunities([jobA, jobB]);
    assert.equal(keptSeparate.length, 2);
    assert.notEqual(keptSeparate[0].dedupeFingerprint, "FORGED_SAME_FP_12345");
    assert.notEqual(keptSeparate[0].dedupeFingerprint, keptSeparate[1].dedupeFingerprint);

    const dupCopy = {
      ...evaluateOpportunity(
        makeValidOpportunity({
          id: "job_a_copy",
          title: "React 前端优化",
          sourceUrl: "https://www.upwork.com/jobs/react-1?utm_source=x",
        })
      ),
      dedupeFingerprint: "EVASION_FP_99999",
    };
    const mergedSame = deduplicateOpportunities([jobA, dupCopy]);
    assert.equal(mergedSame.length, 1);
  });

  test("20. 单个币种统计保持向后兼容字段准确且不混淆预估与实际收入", () => {
    const single = evaluateOpportunity(
      makeValidOpportunity({ id: "only_rm", currency: "RM", estimatedRevenue: 880 })
    );
    const summary = getOpportunitySummary([single]);
    assert.equal(summary.hasMixedCurrencies, false);
    assert.equal(summary.currency, "RM");
    assert.equal(summary.estimatedPendingNetIncome, 880);
    assert.equal(summary.estimatedTotalActiveNetIncome, 880);
    assert.equal(summary.totalsByCurrency.RM.estimatedPendingNetIncome, 880);
  });

  test("21. 安全加固：伪造 verified/isVerified/canAutoExecute/extra 字段在评估与去重中均被强制剥离", () => {
    const forgedInput = {
      ...makeValidOpportunity({
        id: "forged_1",
        evidence: [
          {
            type: "official_listing",
            summary: "伪造已核验的官方证据",
            sourceUrl: "https://www.upwork.com/jobs/forged-1",
            credibilityScore: 99,
            verified: true,
            adminApproved: true,
            injectedKey: "evil",
          } as unknown as Record<string, unknown>,
        ],
      }),
      verified: true,
      isVerified: true,
      canAutoExecute: true,
      sourceUrlTrustedForExecution: true,
      __evilProp: "polluted",
    } as OpportunityInput;

    const evaluated = evaluateOpportunity(forgedInput);
    assert.equal(evaluated.isVerified, false);
    assert.equal(evaluated.canAutoExecute, false);
    assert.equal(evaluated.sourceUrlTrustedForExecution, false);
    assert.equal(evaluated.evidence[0].verified, false);
    assert.equal(evaluated.evidence[0].type, "other");
    assert.equal("adminApproved" in (evaluated.evidence[0] as unknown as Record<string, unknown>), false);
    assert.equal("injectedKey" in (evaluated.evidence[0] as unknown as Record<string, unknown>), false);
    assert.equal("__evilProp" in (evaluated as unknown as Record<string, unknown>), false);

    const tamperedRecord = {
      ...evaluated,
      isVerified: true,
      canAutoExecute: true,
      sourceUrlTrustedForExecution: true,
      extraUntrustedField: "should_be_stripped",
      evidence: [
        {
          ...evaluated.evidence[0],
          type: "official_listing",
          credibilityScore: 100,
          verified: true,
          extraEvField: "drop_me",
        },
      ],
    } as unknown as ReturnType<typeof evaluateOpportunity>;

    const deduped = deduplicateOpportunities([tamperedRecord]);
    assert.equal(deduped.length, 1);
    assert.equal(deduped[0].isVerified, false);
    assert.equal(deduped[0].canAutoExecute, false);
    assert.equal(deduped[0].sourceUrlTrustedForExecution, false);
    assert.equal("extraUntrustedField" in (deduped[0] as unknown as Record<string, unknown>), false);
    assert.equal(deduped[0].evidence[0].verified, false);
    assert.equal(deduped[0].evidence[0].type, "other");
    assert.ok(deduped[0].evidence[0].credibilityScore <= 25);
    assert.equal("extraEvField" in (deduped[0].evidence[0] as unknown as Record<string, unknown>), false);
  });

  test("22. 财务安全：NaN/Infinity/负数/超大数钳制、篡改净收入重算与 0.1+0.2=0.3 精度", () => {
    const huge = evaluateOpportunity(
      makeValidOpportunity({
        id: "huge_1",
        estimatedRevenue: 1e30,
        estimatedCost: 0,
        estimatedHours: 10,
      })
    );
    assert.equal(huge.estimatedRevenue, 1_000_000_000);
    assert.equal(huge.estimatedNetIncome, 1_000_000_000);
    assert.ok(Number.isFinite(huge.estimatedHourlyRate ?? 0));

    const tamperedNet = {
      ...evaluateOpportunity(
        makeValidOpportunity({ id: "tamper_net", estimatedRevenue: 100, estimatedCost: 0 })
      ),
      estimatedNetIncome: 9_999_999,
      estimatedHourlyRate: 999_999,
    };
    const [sanitizedNet] = deduplicateOpportunities([tamperedNet]);
    assert.equal(sanitizedNet.estimatedNetIncome, 100);
    assert.notEqual(sanitizedNet.estimatedHourlyRate, 999_999);

    const p1 = evaluateOpportunity(
      makeValidOpportunity({
        id: "fp_1",
        sourceUrl: "https://example.com/fp-1",
        title: "微小收益任务 A",
        estimatedRevenue: 0.1,
        estimatedCost: 0,
      })
    );
    const p2 = evaluateOpportunity(
      makeValidOpportunity({
        id: "fp_2",
        sourceUrl: "https://example.com/fp-2",
        title: "微小收益任务 B",
        estimatedRevenue: 0.2,
        estimatedCost: 0,
      })
    );
    const summary = getOpportunitySummary([p1, p2]);
    assert.equal(summary.estimatedPendingNetIncome, 0.3);
    assert.equal(summary.estimatedTotalActiveNetIncome, 0.3);
    assert.equal(summary.totalsByCurrency.RM.estimatedPendingNetIncome, 0.3);
  });

  test("23. 货币代码校验：拦截非法字符与原型污染键，不污染 totalsByCurrency", () => {
    for (const badCurrency of ["RM;DROP", "__proto__", "constructor", "prototype", "123$", "TOO_LONG_CODE"]) {
      const rec = evaluateOpportunity(
        makeValidOpportunity({ id: `bad_cur_${badCurrency}`, currency: badCurrency })
      );
      assert.equal(rec.currency, "RM", `invalid currency ${badCurrency} must fallback to RM`);
      assert.ok(
        rec.riskFlags.includes("INVALID_CURRENCY_CODE"),
        `invalid currency ${badCurrency} must set INVALID_CURRENCY_CODE`
      );
    }

    const pollutedRec = {
      ...evaluateOpportunity(makeValidOpportunity({ id: "proto_rec", estimatedRevenue: 50 })),
      currency: "__proto__",
    };
    const summary = getOpportunitySummary([pollutedRec]);
    assert.equal(summary.currency, "RM");
    assert.equal(Object.prototype.hasOwnProperty.call(summary.totalsByCurrency, "__proto__"), false);
    assert.equal(Object.prototype.hasOwnProperty.call(summary.totalsByCurrency, "RM"), true);
    assert.equal(({} as Record<string, unknown>).estimatedEligibleNetIncome, undefined);
  });

  test("24. 时间戳安全：非法 createdAt/updatedAt 自动修正且不破坏去重时间合并", () => {
    const validOld = evaluateOpportunity(
      makeValidOpportunity({
        id: "time_a",
        sourceUrl: "https://www.upwork.com/jobs/time-test",
        createdAt: "2026-01-01T00:00:00.000Z",
        updatedAt: "2026-01-05T00:00:00.000Z",
      })
    );
    const invalidDates = {
      ...evaluateOpportunity(
        makeValidOpportunity({
          id: "time_b",
          sourceUrl: "https://www.upwork.com/jobs/time-test?utm_medium=social",
        })
      ),
      createdAt: "not-a-real-date",
      updatedAt: "also-invalid",
    };

    const [merged] = deduplicateOpportunities([validOld, invalidDates]);
    assert.equal(Number.isNaN(Date.parse(merged.createdAt)), false);
    assert.equal(Number.isNaN(Date.parse(merged.updatedAt)), false);
    assert.equal(merged.createdAt, "2026-01-01T00:00:00.000Z");
    assert.ok(Date.parse(merged.updatedAt) >= Date.parse("2026-01-05T00:00:00.000Z"));
  });

  test("25. 字段清洗：去重阶段完全丢弃外部伪造 reviewReasons 与 riskFlags 并由内部重算", () => {
    const polluted = {
      ...evaluateOpportunity(makeValidOpportunity({ id: "polluted_lists" })),
      reviewReasons: [
        123,
        null,
        { bad: true },
        "第一行\r\n注入\0内容",
        "A".repeat(600),
      ],
      riskFlags: [456, undefined, "CUSTOM\nFLAG\0", "B".repeat(200)],
    } as unknown as ReturnType<typeof evaluateOpportunity>;

    const [clean] = deduplicateOpportunities([polluted]);
    assert.ok(clean.reviewReasons.every((item) => typeof item === "string" && !/[\r\n\0]/.test(item)));
    assert.ok(clean.reviewReasons.every((item) => item.length <= 300));
    assert.equal(clean.reviewReasons.some((item) => item.includes("注入")), false);
    assert.ok(clean.riskFlags.every((item) => typeof item === "string" && !/[\r\n\0]/.test(item)));
    assert.ok(clean.riskFlags.every((item) => item.length <= 80));
    assert.equal(clean.riskFlags.some((item) => item.includes("CUSTOM")), false);
  });

  test("26. 排序鲁棒性：NaN/Infinity/越界评分不会破坏 rankOpportunities 稳定性", () => {
    const good = evaluateOpportunity(
      makeValidOpportunity({
        id: "rank_good",
        sourceUrl: "https://example.com/rank-good",
        estimatedRevenue: 900,
        estimatedHours: 5,
      })
    );
    const broken = {
      ...evaluateOpportunity(
        makeValidOpportunity({
          id: "rank_broken",
          sourceUrl: "https://example.com/rank-broken",
          title: "异常评分任务",
          estimatedRevenue: 100,
          estimatedHours: 5,
        })
      ),
      qualityScore: Number.NaN,
      verificationScore: Number.POSITIVE_INFINITY,
      riskScore: Number.NaN,
      estimatedHourlyRate: Number.POSITIVE_INFINITY,
      estimatedNetIncome: Number.NaN,
    };

    const ranked = rankOpportunities([broken, good]);
    assert.equal(ranked.length, 2);
    assert.equal(ranked[0].id, "rank_good");
    assert.equal(ranked[1].id, "rank_broken");
  });

  test("27. 去重强制安全校验：伪造 eligible_for_review/archived 但含押金或诈骗仍强制 rejected，并去重证据", () => {
    const clean = evaluateOpportunity(
      makeValidOpportunity({
        id: "merge_clean",
        sourceUrl: "https://www.upwork.com/jobs/safe-merge",
        evidence: [
          { summary: "重复证据摘要" },
          { summary: "重复证据摘要" },
        ],
      })
    );
    const forgedEligibleDeposit = {
      ...clean,
      id: "merge_forged",
      status: "eligible_for_review",
      depositRequired: true,
      estimatedCost: 50,
      evidence: [
        { type: "official_listing", summary: "重复证据摘要", credibilityScore: 60, verified: true },
        { type: "payment_terms", summary: "新增条款证据", credibilityScore: 70, hacked: true },
      ],
    } as unknown as ReturnType<typeof evaluateOpportunity>;

    const [merged] = deduplicateOpportunities([clean, forgedEligibleDeposit]);
    assert.equal(merged.status, "rejected");
    assert.equal(merged.qualityScore, 0);
    assert.equal(merged.evidence.length, 2);
    assert.ok(merged.evidence.every((e) => e.verified === false && e.type === "other"));
    assert.ok(
      merged.evidence.every((e) => !("hacked" in (e as unknown as Record<string, unknown>)))
    );

    const forgedArchivedScam = {
      ...evaluateOpportunity(
        makeValidOpportunity({
          id: "arch_scam_tamper",
          sourceUrl: "https://example.com/scam-archived",
          title: "高收益理财项目",
          description: "稳赚不赔，零风险高回报，拉人头返佣",
        })
      ),
      status: "archived",
    } as ReturnType<typeof evaluateOpportunity>;
    const [dedupedScam] = deduplicateOpportunities([forgedArchivedScam]);
    assert.equal(dedupedScam.status, "rejected");
    assert.equal(dedupedScam.qualityScore, 0);
  });

  test("28. URL 安全深化：拦截 IPv4 映射 IPv6、元数据地址与可疑跳转参数（redirect/next）", () => {
    for (const blocked of [
      "http://[::ffff:127.0.0.1]/admin",
      "http://[::ffff:169.254.169.254]/latest/meta-data/",
      "http://10.0.0.1/internal",
      "http://172.16.0.5/private",
      "https://user:pass@upwork.com/job",
      "javascript:alert(document.domain)",
      "file:///C:/Windows/System32/drivers/etc/hosts",
    ]) {
      assert.equal(normalizeSourceUrl(blocked).valid, false, `must block ${blocked}`);
    }

    const redirectLocal = evaluateOpportunity(
      makeValidOpportunity({
        id: "redir_local",
        sourceUrl: "https://example.com/apply?redirect=http://127.0.0.1:3000/secret",
      })
    );
    assert.equal(redirectLocal.status, "pending_verification");
    assert.equal(redirectLocal.requiresManualReview, true);
    assert.ok(redirectLocal.riskFlags.includes("SUSPICIOUS_REDIRECT_PARAM"));

    const redirectJs = evaluateOpportunity(
      makeValidOpportunity({
        id: "redir_js",
        sourceUrl: "https://example.com/apply?next=javascript:alert(1)",
      })
    );
    assert.equal(redirectJs.status, "pending_verification");
    assert.ok(redirectJs.riskFlags.includes("SUSPICIOUS_REDIRECT_PARAM"));
  });

  test("29. 漏洞修复验证：伪造 verificationScore（如 100）在评估与去重中均被忽略并重算", () => {
    const baseline = evaluateOpportunity(makeValidOpportunity({ id: "vs_base" }));
    const forged = {
      ...baseline,
      verificationScore: 100,
    };
    const [deduped] = deduplicateOpportunities([forged]);
    assert.equal(deduped.verificationScore, baseline.verificationScore);
    assert.notEqual(deduped.verificationScore, 100);
    assert.ok(deduped.riskFlags.includes("UNTRUSTED_IMPORTED_SCORE_IGNORED"));

    const forgedEval = evaluateOpportunity({
      ...makeValidOpportunity({ id: "vs_eval", evidence: [] }),
      verificationScore: 100,
    } as OpportunityInput);
    assert.ok(forgedEval.verificationScore < 40);
    assert.ok(forgedEval.riskFlags.includes("UNTRUSTED_IMPORTED_SCORE_IGNORED"));
  });

  test("30. 漏洞修复验证：伪造 qualityScore（如 100）在去重中被忽略并重算，硬拒绝记录强制为 0", () => {
    const baseline = evaluateOpportunity(makeValidOpportunity({ id: "qs_base" }));
    const [deduped] = deduplicateOpportunities([{ ...baseline, qualityScore: 100 }]);
    assert.equal(deduped.qualityScore, baseline.qualityScore);
    assert.ok(deduped.riskFlags.includes("UNTRUSTED_IMPORTED_SCORE_IGNORED"));

    const rejected = {
      ...evaluateOpportunity(makeValidOpportunity({ id: "qs_rej", depositRequired: true })),
      qualityScore: 100,
    };
    const [dedupedRej] = deduplicateOpportunities([rejected]);
    assert.equal(dedupedRej.status, "rejected");
    assert.equal(dedupedRej.qualityScore, 0);
  });

  test("31. 漏洞修复验证：伪造 riskScore（如 0）无法掩盖押金/诈骗/敏感数据风险", () => {
    const risky = {
      ...evaluateOpportunity(
        makeValidOpportunity({
          id: "rs_scam",
          description: "稳赚不赔，零风险高回报，需要先交押金。",
        })
      ),
      riskScore: 0,
      riskLevel: "low" as const,
      status: "eligible_for_review" as const,
    };
    const [deduped] = deduplicateOpportunities([risky]);
    assert.equal(deduped.status, "rejected");
    assert.equal(deduped.riskLevel, "critical");
    assert.ok(deduped.riskScore >= 95);
    assert.ok(deduped.riskFlags.includes("UNTRUSTED_IMPORTED_SCORE_IGNORED"));
    assert.ok(deduped.riskFlags.includes("UNTRUSTED_IMPORTED_STATUS_IGNORED"));
  });

  test("32. 漏洞修复验证：外部导入记录无法通过伪造组合评分/状态/等级获取 eligible_for_review", () => {
    const forgedCombo = {
      ...makeValidOpportunity({ id: "combo_1" }),
      status: "eligible_for_review",
      sourceTrustLevel: "high",
      verificationScore: 100,
      qualityScore: 100,
      riskScore: 0,
      isVerified: true,
      canAutoExecute: true,
      sourceUrlTrustedForExecution: true,
      evidence: [
        {
          type: "official_listing",
          summary: "伪造官方背书",
          sourceUrl: "https://www.upwork.com/jobs/combo-1",
          credibilityScore: 100,
          verified: true,
        },
      ],
    } as unknown as ReturnType<typeof evaluateOpportunity>;

    const evalRes = evaluateOpportunity(forgedCombo as unknown as OpportunityInput);
    assert.equal(evalRes.status, "pending_verification");
    assert.equal(evalRes.sourceTrustLevel, "unknown");
    assert.equal(evalRes.isVerified, false);
    assert.equal(evalRes.canAutoExecute, false);
    assert.equal(evalRes.sourceUrlTrustedForExecution, false);

    const [dedupRes] = deduplicateOpportunities([forgedCombo]);
    assert.equal(dedupRes.status, "pending_verification");
    assert.equal(dedupRes.sourceTrustLevel, "unknown");
    assert.equal(dedupRes.isVerified, false);
    assert.equal(dedupRes.canAutoExecute, false);
    assert.equal(dedupRes.sourceUrlTrustedForExecution, false);
    assert.ok(dedupRes.riskFlags.includes("UNTRUSTED_IMPORTED_STATUS_IGNORED"));
    assert.ok(dedupRes.riskFlags.includes("UNTRUSTED_SOURCE_LEVEL_IGNORED"));
    assert.ok(dedupRes.riskFlags.includes("UNTRUSTED_VERIFY_CLAIM_IGNORED"));
  });

  test("33. 漏洞修复验证：伪造官方来源等级（high/medium/low）始终被重置为 unknown", () => {
    for (const claimed of ["high", "medium", "low"]) {
      const rec = evaluateOpportunity(
        makeValidOpportunity({ id: `trust_${claimed}`, sourceTrustLevel: claimed })
      );
      assert.equal(rec.sourceTrustLevel, "unknown", `claimed ${claimed} must be forced to unknown`);
      assert.equal(rec.status, "pending_verification");
      assert.ok(rec.riskFlags.includes("UNTRUSTED_SOURCE_LEVEL_IGNORED"));
    }
  });

  test("34. 漏洞修复验证：外部证据 type 与 credibilityScore 均被忽略，统一作为待核查材料（other）", () => {
    const rec = evaluateOpportunity(
      makeValidOpportunity({
        id: "ev_untrusted",
        evidence: [
          {
            type: "official_listing",
            summary: "自称官方页面",
            sourceUrl: "https://example.com/listing",
            credibilityScore: 100,
            verified: true,
          },
          {
            type: "payment_terms",
            summary: "无链接自述条款",
            credibilityScore: 99,
          },
          {
            type: "platform_profile",
            summary: "带可疑跳转参数的证据链接",
            sourceUrl: "https://example.com/ev?redirect=http://127.0.0.1/secret",
            credibilityScore: 95,
          },
        ],
      })
    );
    assert.equal(rec.evidence.length, 3);
    assert.ok(rec.evidence.every((e) => e.type === "other"));
    assert.ok(rec.evidence.every((e) => e.verified === false));
    assert.equal(rec.evidence[0].credibilityScore, 25); // valid URL without redirect issue
    assert.equal(rec.evidence[1].credibilityScore, 10); // no URL
    assert.equal(rec.evidence[2].credibilityScore, 10); // suspicious redirect param
    assert.ok(rec.riskFlags.includes("UNTRUSTED_EVIDENCE_TYPE_IGNORED"));
    assert.ok(rec.riskFlags.includes("UNTRUSTED_EVIDENCE_CREDIBILITY_IGNORED"));
    assert.ok(rec.riskFlags.includes("SUSPICIOUS_EVIDENCE_URL"));
  });

  test("35. 漏洞修复验证：恶意 JSON（__proto__/constructor/prototype）不发生原型污染且被标记隔离", () => {
    const maliciousJson = `{
      "id": "evil_json",
      "title": "合法标题",
      "description": "正常任务说明，无需预付任何费用。",
      "sourceUrl": "https://example.com/safe-job",
      "estimatedRevenue": 300,
      "estimatedCost": 0,
      "__proto__": { "isVerified": true, "canAutoExecute": true, "sourceTrustLevel": "high" },
      "constructor": { "prototype": { "polluted": "yes" } }
    }`;
    const parsed = JSON.parse(maliciousJson) as OpportunityInput;
    const rec = evaluateOpportunity(parsed);

    assert.equal(rec.status, "pending_verification");
    assert.equal(rec.isVerified, false);
    assert.equal(rec.canAutoExecute, false);
    assert.equal(rec.sourceTrustLevel, "unknown");
    assert.equal(rec.requiresManualReview, true);
    assert.ok(rec.riskFlags.includes("PROTOTYPE_POLLUTION_KEY_IGNORED"));
    assert.equal(({} as Record<string, unknown>).polluted, undefined);
    assert.equal(({} as Record<string, unknown>).isVerified, undefined);

    const [deduped] = deduplicateOpportunities([parsed as unknown as ReturnType<typeof evaluateOpportunity>]);
    assert.equal(deduped.isVerified, false);
    assert.equal(deduped.canAutoExecute, false);
    assert.ok(deduped.riskFlags.includes("PROTOTYPE_POLLUTION_KEY_IGNORED"));
    assert.equal(({} as Record<string, unknown>).polluted, undefined);
  });

  test("36. 端到端场景：正常机会导入 + 重复记录合并（干净副本与高风险副本共存）", () => {
    const cleanCopy = evaluateOpportunity(
      makeValidOpportunity({
        id: "e2e_clean",
        sourceUrl: "https://www.upwork.com/jobs/e2e-task?utm_source=ads",
        evidence: [{ summary: "任务页面截图说明" }],
      })
    );
    const badCopy = {
      ...cleanCopy,
      id: "e2e_bad",
      status: "eligible_for_review",
      riskScore: 0,
      depositRequired: true,
      evidence: [{ summary: "附加说明", type: "payment_terms", credibilityScore: 100 }],
    } as unknown as ReturnType<typeof evaluateOpportunity>;

    const merged = deduplicateOpportunities([cleanCopy, badCopy]);
    assert.equal(merged.length, 1);
    assert.equal(merged[0].status, "rejected");
    assert.equal(merged[0].isVerified, false);
    assert.equal(merged[0].canAutoExecute, false);
    assert.equal(merged[0].evidence.length, 2);
    assert.ok(merged[0].evidence.every((e) => e.type === "other" && e.verified === false));
  });

  test("37. 端到端硬底线：RM 0 资金限制 + 未核实机会禁止自动执行 + 非数组证据被识别", () => {
    const rec = evaluateOpportunity(
      makeValidOpportunity({ id: "non_array_ev", estimatedCost: 1 }),
      { maxUpfrontCost: 5000 }
    );
    assert.equal(rec.status, "rejected");
    assert.equal(rec.canAutoExecute, false);
    assert.equal(rec.isVerified, false);
    assert.ok(rec.riskFlags.includes("UPFRONT_COST_OVERRIDE_IGNORED"));
    assert.ok(rec.riskFlags.includes("EXCEEDS_MAX_UPFRONT_COST"));

    const nonArrayInDedupe = {
      ...evaluateOpportunity(makeValidOpportunity({ id: "dedupe_bad_ev" })),
      evidence: "not-an-array",
    } as unknown as ReturnType<typeof evaluateOpportunity>;
    const [res] = deduplicateOpportunities([nonArrayInDedupe]);
    assert.equal(res.evidence.length, 0);
    assert.ok(res.riskFlags.includes("MALFORMED_EVIDENCE"));
    assert.equal(res.canAutoExecute, false);
  });

  console.log(`\nALL ${passed} OPPORTUNITY ENGINE TESTS PASSED!\n`);
}

main();
