import { checkDagCycles as checkDagBackend, extractVerification } from "../server/agents/collaborative.ts";
import { checkDagCycles as checkDagFrontend } from "../src/types/collaborative.ts";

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

console.log("=== Phase 1.5 DAG Integrity & Agent Evidence Verification Tests ===");

// 1. DAG Integrity (Backend + Frontend parity)
console.log("\n--- 1. DAG Integrity (Negative & Positive Cases) ---");
for (const [label, fn] of [
  ["backend", checkDagBackend],
  ["frontend", checkDagFrontend],
] as const) {
  const missingRef = fn([
    { taskId: "t1", dependsOn: [] },
    { taskId: "t2", dependsOn: ["t_nonexistent"] },
  ]);
  check(
    `1.${label}.1 Rejects non-existent dependsOn taskId`,
    missingRef.valid === false &&
      Array.isArray(missingRef.missingDependencies) &&
      missingRef.missingDependencies[0]?.missingDependsOn === "t_nonexistent",
    missingRef.error || ""
  );

  const dupIds = fn([
    { taskId: "t1", dependsOn: [] },
    { taskId: "t1", dependsOn: [] },
  ]);
  check(
    `1.${label}.2 Rejects duplicate taskId`,
    dupIds.valid === false &&
      Array.isArray(dupIds.duplicateTaskIds) &&
      dupIds.duplicateTaskIds.includes("t1"),
    dupIds.error || ""
  );

  const selfDep = fn([{ taskId: "t1", dependsOn: ["t1"] }]);
  check(`1.${label}.3 Rejects self-dependency`, selfDep.valid === false && Boolean(selfDep.cycle), selfDep.error || "");

  const twoCycle = fn([
    { taskId: "t1", dependsOn: ["t2"] },
    { taskId: "t2", dependsOn: ["t1"] },
  ]);
  check(`1.${label}.4 Rejects 2-node cycle`, twoCycle.valid === false && Boolean(twoCycle.cycle), twoCycle.error || "");

  const threeCycle = fn([
    { taskId: "t1", dependsOn: ["t3"] },
    { taskId: "t2", dependsOn: ["t1"] },
    { taskId: "t3", dependsOn: ["t2"] },
  ]);
  check(`1.${label}.5 Rejects 3-node cycle`, threeCycle.valid === false && Boolean(threeCycle.cycle), threeCycle.error || "");

  const blankTaskId = fn([{ taskId: "   ", dependsOn: [] }]);
  check(`1.${label}.6 Rejects blank taskId`, blankTaskId.valid === false, blankTaskId.error || "");

  const blankDep = fn([{ taskId: "t1", dependsOn: [""] }]);
  check(`1.${label}.7 Rejects blank dependsOn entry`, blankDep.valid === false, blankDep.error || "");

  const nonArrayTasks = fn("not-an-array" as any);
  check(`1.${label}.8 Rejects non-array task list`, nonArrayTasks.valid === false, nonArrayTasks.error || "");

  const valid = fn([
    { taskId: "t1", dependsOn: [] },
    { taskId: "t2", dependsOn: ["t1"] },
    { taskId: "t3", dependsOn: ["t1", "t2"] },
  ]);
  check(`1.${label}.9 Accepts valid multi-level DAG`, valid.valid === true);
}

// 2. Research Agent Evidence Verification
console.log("\n--- 2. Research Agent Evidence Verification ---");
{
  const urlOnlyNoTrace = extractVerification(
    "research",
    "马来西亚远程工作签证申请条件已确认。",
    [],
    [{ url: "https://example.org/malaysia-visa", title: "马来西亚远程工作签证指南" }]
  );
  check(
    "2.1 Rejects research citations when no search/retrieval trace exists",
    urlOnlyNoTrace.status === "unverified",
    urlOnlyNoTrace.notes
  );

  const bareUrlNoTitle = extractVerification(
    "research",
    "根据资料，马来西亚远程工作签证支持多行业。",
    [{ kind: "search", label: "已完成联网检索并获取 1 条来源引用", status: "ok", detail: "" }],
    [{ url: "https://example.org/a", title: "https://example.org/a" }]
  );
  check(
    "2.2 Rejects bare HTTP/HTTPS URL with no descriptive title or snippet",
    bareUrlNoTitle.status === "unverified",
    bareUrlNoTitle.notes
  );

  const privateIpUrl = extractVerification(
    "research",
    "根据内网文档显示，系统配置已完成。",
    [{ kind: "search", label: "已完成联网检索并获取 1 条来源引用", status: "ok", detail: "内网文档" }],
    [{ url: "http://127.0.0.1:8080/internal-doc", title: "内网文档" }]
  );
  check(
    "2.3 Rejects loopback/private URL citations",
    privateIpUrl.status === "unverified",
    privateIpUrl.notes
  );

  const unrelatedEvidence = extractVerification(
    "research",
    "2026年新能源汽车电池固态电解质突破能量密度瓶颈。",
    [{ kind: "search", label: "已完成联网检索并获取 1 条来源引用", status: "ok", detail: "马来西亚咖啡种植园历史" }],
    [{ url: "https://example.org/coffee", title: "马来西亚咖啡种植园历史" }]
  );
  check(
    "2.4 Rejects research output when evidence has zero topical overlap with conclusion",
    unrelatedEvidence.status === "unverified",
    unrelatedEvidence.notes
  );

  const insufficientOutput = extractVerification(
    "research",
    "资料不足，无法验证该政策的具体执行日期。",
    [{ kind: "search", label: "已完成联网检索并获取 1 条来源引用", status: "ok", detail: "政策执行日期" }],
    [{ url: "https://example.org/policy", title: "政策执行日期公告" }]
  );
  check(
    "2.5 Marks insufficient/unconfirmable research output as unverified",
    insufficientOutput.status === "unverified",
    insufficientOutput.notes
  );

  const validResearch = extractVerification(
    "research",
    "根据官方指南，马来西亚数字游民签证要求申请人具备远程收入证明。",
    [{ kind: "search", label: "已完成联网检索并获取 1 条来源引用", status: "ok", detail: "马来西亚数字游民签证申请指南" }],
    [{ url: "https://mdec.my/derantau", title: "马来西亚数字游民签证申请指南" }]
  );
  check(
    "2.6 Verifies research output with real search trace, public URL, title, and topical correspondence",
    validResearch.status === "verified" && (validResearch.citations?.length ?? 0) === 1,
    validResearch.notes
  );
}

// 3. Coding Agent Evidence Verification
console.log("\n--- 3. Coding Agent Evidence Verification ---");
{
  const noSandbox = extractVerification("coding", "```js\nconst x = 42;\n```\n测试已通过。", [], []);
  check("3.1 Rejects coding output with code blocks only (no sandbox trace)", noSandbox.status === "unverified");

  const emptyDetail = extractVerification(
    "coding",
    "代码已运行成功。",
    [{ kind: "tool_result", label: "JS 沙箱执行成功", status: "ok", detail: "" }],
    []
  );
  check("3.2 Rejects coding trace with empty detail", emptyDetail.status === "unverified");

  const hiddenErrorDetail = extractVerification(
    "coding",
    "代码已运行。",
    [{ kind: "tool_result", label: "JS 沙箱执行成功", status: "ok", detail: "TypeError: x is not a function" }],
    []
  );
  check("3.3 Rejects coding trace whose detail hides runtime error", hiddenErrorDetail.status === "unverified");

  const failureClaim = extractVerification(
    "coding",
    "沙箱运行正常，但单元测试失败，尚未修复。",
    [{ kind: "tool_result", label: "JS 沙箱执行成功", status: "ok", detail: "return: 42" }],
    []
  );
  check("3.4 Rejects coding output that claims tests failed", failureClaim.status === "unverified");

  const validCoding = extractVerification(
    "coding",
    "算法已在沙箱中验证通过，返回结果为 42。",
    [{ kind: "tool_result", label: "JS 沙箱执行成功", status: "ok", detail: "stdout:\nOK\nreturn: 42" }],
    []
  );
  check(
    "3.5 Verifies coding output backed by real sandbox execution output",
    validCoding.status === "verified" && validCoding.hasCodeExecution === true && validCoding.testsPassed === true
  );
}

// 4. Data Agent Evidence Verification
console.log("\n--- 4. Data Agent Evidence Verification ---");
{
  const nanOutput = extractVerification(
    "data",
    "计算得到的均值为 NaN。",
    [{ kind: "tool_result", label: "JS 沙箱执行成功", status: "ok", detail: "return: NaN" }],
    []
  );
  check("4.1 Marks NaN output as disputed", nanOutput.status === "disputed");

  const noCalcTrace = extractVerification("data", "总营收为 RM 12,500。", [], []);
  check("4.2 Rejects data claims with no calculation trace", noCalcTrace.status === "unverified");

  const mismatchedNumbers = extractVerification(
    "data",
    "总营收为 99999 元，增长率 88%。",
    [{ kind: "tool_result", label: "JS 沙箱执行成功", status: "ok", detail: "return: 42" }],
    []
  );
  check(
    "4.3 Rejects data output whose numbers have zero match with calculation tool output",
    mismatchedNumbers.status === "unverified",
    mismatchedNumbers.notes
  );

  const nonNumericDetail = extractVerification(
    "data",
    "汇总已完成。",
    [{ kind: "tool_result", label: "JS 沙箱执行成功", status: "ok", detail: "stdout:\ndone" }],
    []
  );
  check("4.4 Rejects data trace lacking numeric calculation evidence", nonNumericDetail.status === "unverified");

  const validData = extractVerification(
    "data",
    "经沙箱计算，总营收为 12,500 MYR，平均值 6,250。",
    [{ kind: "tool_result", label: "JS 沙箱执行成功", status: "ok", detail: "return: {\"total\":12500,\"avg\":6250}" }],
    []
  );
  check("4.5 Verifies data output matching real numeric calculation trace", validData.status === "verified", validData.notes);
}

console.log(`\n=== Phase 1.5 DAG & Evidence Verification Summary: ${passed} passed, ${failed} failed ===`);
if (failed > 0) process.exit(1);
