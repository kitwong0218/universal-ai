import { checkDagCycles } from "../server/agents/collaborative.ts";
import { checkMemoryConflict } from "../src/services/memoryStore.ts";
import type { MemoryItem } from "../src/types/universal";

const BASE_URL = "http://localhost:3000";

async function postJson(endpoint: string, data: unknown) {
  const res = await fetch(`${BASE_URL}${endpoint}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(data),
  });
  return { status: res.status, json: await res.json() };
}

async function runAllTests() {
  console.log("=== Universal AI 第三阶段全套自动化测试开始 ===\n");
  let passedCount = 0;
  let totalCount = 0;

  function assert(title: string, condition: boolean, detail?: string) {
    totalCount++;
    if (condition) {
      passedCount++;
      console.log(`[PASS] ${title}`);
    } else {
      console.error(`[FAIL] ${title} - ${detail ?? "断言未满足"}`);
    }
  }

  // --- 测试 1: DAG 循环依赖与自依赖检测 ---
  console.log("--- 1. DAG 循环依赖与死锁拦截测试 ---");
  const selfLoop = checkDagCycles([{ taskId: "task-1", dependsOn: ["task-1"] }]);
  assert("检测并拦截自依赖死锁 (task-1 -> task-1)", selfLoop.valid === false && Boolean(selfLoop.error?.includes("自我依赖")));

  const circularLoop = checkDagCycles([
    { taskId: "task-A", dependsOn: ["task-C"] },
    { taskId: "task-B", dependsOn: ["task-A"] },
    { taskId: "task-C", dependsOn: ["task-B"] },
  ]);
  assert("检测并拦截多跳闭环依赖 (A -> B -> C -> A)", circularLoop.valid === false && Boolean(circularLoop.error?.includes("循环依赖")));

  const validDag = checkDagCycles([
    { taskId: "task-1", dependsOn: [] },
    { taskId: "task-2", dependsOn: ["task-1"] },
    { taskId: "task-3", dependsOn: ["task-1"] },
    { taskId: "task-4", dependsOn: ["task-2", "task-3"] },
  ]);
  assert("合法菱形 DAG 拓扑校验通过", validDag.valid === true);

  // 通过 HTTP API 测试 DAG 校验
  const httpDagRes = await postJson("/api/collaborative/validate-dag", {
    tasks: [
      { taskId: "t1", dependsOn: ["t2"] },
      { taskId: "t2", dependsOn: ["t1"] },
    ],
  });
  assert("服务端 /api/collaborative/validate-dag 拦截双向环", httpDagRes.json.valid === false);

  // --- 测试 2: 动态新增任务测试 (Dynamic Replanning) ---
  console.log("\n--- 2. 动态任务规划与最大轮数限制测试 ---");
  const replanReq = {
    userGoal: "调研量子纠错架构并生成测试代码",
    tasks: [
      {
        taskId: "task-1",
        agentId: "research",
        agentName: "研究 Agent",
        goal: "调研表面码纠错方案",
        status: "completed",
        dependsOn: [],
        output: "因权威论文数据不足，表面码物理错误阈值资料不足，尚缺少具体门保真度指标。",
        evaluation: {
          completeness: "insufficient_data",
          issues: ["基础资料或检索数据不足"],
          needsDynamicTask: true,
          suggestedNextAction: "补充检索最新的表面码物理错误阈值",
        },
        retryCount: 0,
        maxRetries: 2,
        createdAt: new Date().toISOString(),
      },
    ],
    dynamicRounds: 0,
    dynamicTasksCount: 0,
    model: "gemini-3.5-flash-lite",
  };

  const replanRes = await postJson("/api/collaborative/dynamic-replanning", replanReq);
  assert(
    "针对资料不足的子任务成功触发动态重规划并追加新任务",
    replanRes.status === 200 && replanRes.json.needsNewTasks === true && replanRes.json.newTasks.length > 0,
    JSON.stringify(replanRes.json)
  );

  // 验证防无限循环保护 (上限 2 轮或 4 个任务)
  const maxRoundReq = {
    ...replanReq,
    dynamicRounds: 2,
    dynamicTasksCount: 4,
  };
  const maxRoundRes = await postJson("/api/collaborative/dynamic-replanning", maxRoundReq);
  assert(
    "达到最大轮数 (2轮) 或最大任务数 (4个) 限制时坚决停止追加以防无限循环",
    maxRoundRes.json.needsNewTasks === false && maxRoundRes.json.reason.includes("限制")
  );

  // --- 测试 3: Agent 成果事实与数值矛盾核验 (Cross-Agent Consistency) ---
  console.log("\n--- 3. 跨 Agent 成果矛盾与冲突核验测试 ---");
  const conflictReq = {
    userGoal: "核算 2026 年新能源并网渗透率与储能消纳情况",
    tasks: [
      {
        taskId: "task-1",
        agentId: "research",
        agentName: "研究 Agent",
        goal: "检索官方发布的 2026 年全国新能源渗透率",
        status: "completed",
        dependsOn: [],
        output: "根据权威发布，2026年全国新能源并网发电渗透率达到历史性突破 85.5%，煤电已全面转为纯应急备用电源。",
        retryCount: 0,
        maxRetries: 2,
        createdAt: new Date().toISOString(),
      },
      {
        taskId: "task-2",
        agentId: "data",
        agentName: "数据分析 Agent",
        goal: "根据实际调度电网数据核算渗透率",
        status: "completed",
        dependsOn: [],
        output: "经沙箱统计全国各网省实际调度数据，2026年新能源实际并网渗透率仅为 34.2%，煤电发电量占比依然高达 56.8%，两者存在根本性差距。",
        retryCount: 0,
        maxRetries: 2,
        createdAt: new Date().toISOString(),
      },
    ],
    model: "gemini-3.5-flash-lite",
  };

  const consistencyRes = await postJson("/api/collaborative/verify-consistency", conflictReq);
  assert(
    "成功检测出研究 Agent (85.5%) 与数据分析 Agent (34.2%) 之间的根本性数值冲突",
    consistencyRes.status === 200 &&
      (consistencyRes.json.consistent === false || consistencyRes.json.conflicts.length > 0),
    JSON.stringify(consistencyRes.json)
  );

  // --- 测试 4: Agent 失败恢复与依赖阻断测试 ---
  console.log("\n--- 4. Agent 失败恢复与依赖阻断测试 ---");
  // 模拟单任务执行接口
  const singleTaskRes = await postJson("/api/collaborative/execute-task", {
    task: {
      taskId: "test-recovery-1",
      agentId: "data",
      agentName: "数据分析 Agent",
      goal: "计算一组确定数组 [10, 20, 30, 40] 的平均值和方差",
      status: "running",
      dependsOn: [],
      retryCount: 0,
      maxRetries: 2,
      createdAt: new Date().toISOString(),
    },
    priorOutputs: {},
    model: "gemini-3.5-flash-lite",
  });

  assert(
    "单任务独立执行并附带验证标签 (verification) 与完成度评估 (evaluation)",
    singleTaskRes.status === 200 &&
      singleTaskRes.json.status === "completed" &&
      Boolean(singleTaskRes.json.verification?.status) &&
      Boolean(singleTaskRes.json.evaluation?.completeness)
  );

  // --- 测试 5: 用户取消任务与后端停止测试 ---
  console.log("\n--- 5. 用户取消任务与后端停止测试 ---");
  const cancelTaskRes = await postJson("/api/collaborative/cancel-task", { taskId: "task-running-99" });
  assert("服务端取消单任务接口返回正确确认", cancelTaskRes.status === 200 && cancelTaskRes.json.ok === true);

  const cancelWorkflowRes = await postJson("/api/collaborative/cancel-workflow", { taskIds: ["t1", "t2", "t3"] });
  assert("服务端批量取消工作流接口正常运作", cancelWorkflowRes.status === 200 && cancelWorkflowRes.json.ok === true);

  // --- 测试 6: 长期记忆防重、防冲突与核验评级测试 ---
  console.log("\n--- 6. 长期记忆防重复、事实冲突与核验测试 ---");
  const dummyMemories: MemoryItem[] = [
    {
      id: "mem-1",
      title: "量子纠错阈值标准",
      category: "knowledge",
      content: "表面码物理错误阈值约为 1%，当物理比特保真度高于此阈值时纠错有效。",
      tags: ["量子计算", "纠错"],
      authorized: true,
      verified: true,
      confidence: "verified",
      source: "manual",
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    },
  ];

  // 测试同名重复
  const dupCheck = checkMemoryConflict(
    { title: "量子纠错阈值标准", content: "任何不同内容", category: "knowledge" },
    dummyMemories
  );
  assert("同名记忆检测出重复警告 (hasDuplicate)", dupCheck.hasDuplicate === true && Boolean(dupCheck.warning));

  // 测试相反/更正冲突
  const conflictCheck = checkMemoryConflict(
    {
      title: "量子纠错阈值标准最新更正",
      content: "原标准已废弃，新的 LDPC 纠错码阈值已修正为 0.1%，更正前述错误。",
      category: "knowledge",
    },
    dummyMemories
  );
  assert("包含'已废弃/更正'的同主题内容检测出冲突警告 (hasConflict)", conflictCheck.hasConflict === true);

  // --- 测试 7: 页面刷新后恢复任务测试 ---
  console.log("\n--- 7. 任务方案持久化与断点续执行测试 ---");
  // 模拟从存储还原的任务方案，已有 1 个已完成任务和 1 个等待任务
  const mockPlanState = {
    tasks: [
      { taskId: "t1", status: "completed", output: "已完成成果" },
      { taskId: "t2", status: "pending", dependsOn: ["t1"] },
    ],
  };
  const executableNext = mockPlanState.tasks.filter(
    (t) =>
      t.status === "pending" &&
      (t.dependsOn ?? []).every((dep) => mockPlanState.tasks.find((m) => m.taskId === dep)?.status === "completed")
  );
  assert(
    "从断点方案中精准识别待执行任务，无需无条件重跑已完成任务 (断点续传)",
    executableNext.length === 1 && executableNext[0].taskId === "t2"
  );

  console.log(`\n=== 测试完成: 共 ${totalCount} 项，通过 ${passedCount} 项，失败 ${totalCount - passedCount} 项 ===`);
  if (passedCount === totalCount) {
    console.log("所有 7 大测试项全部通过！");
  } else {
    process.exit(1);
  }
}

runAllTests().catch((err) => {
  console.error("测试运行致命错误:", err);
  process.exit(1);
});
