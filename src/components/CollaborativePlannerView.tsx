import React, { useRef, useState } from "react";
import {
  AlertCircle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  HelpCircle,
  Loader2,
  Play,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Square,
  Trash2,
} from "lucide-react";
import type {
  AgentDefinition,
  ExternalToolConfig,
  ModelId,
  MemoryItem,
} from "../types/universal";
import type {
  CollaborativeSessionPlan,
  SubAgentTaskRecord,
} from "../types/collaborative";
import {
  cancelCollaborativeWorkflowApi,
  decomposeCollaborativeGoal,
  evaluateDynamicReplanningApi,
  executeSubAgentTaskApi,
  verifyCrossAgentConsistencyApi,
} from "../services/api";
import { MarkdownText } from "./MarkdownText";

interface CollaborativePlannerViewProps {
  plans: CollaborativeSessionPlan[];
  agents: AgentDefinition[];
  model: ModelId;
  memories: MemoryItem[];
  externalTools: ExternalToolConfig[];
  onCreatePlan: (plan: CollaborativeSessionPlan) => void;
  onUpdatePlan: (
    planId: string,
    updater: (prev: CollaborativeSessionPlan) => CollaborativeSessionPlan
  ) => void;
  onDeletePlan: (planId: string) => void;
  onSaveProgressToMemory: (plan: CollaborativeSessionPlan) => void;
}

const STATUS_LABELS: Record<SubAgentTaskRecord["status"], string> = {
  pending: "等待前置",
  running: "执行中",
  completed: "已完成",
  failed: "失败",
  cancelled: "已取消",
  blocked: "依赖受阻",
};

export function CollaborativePlannerView({
  plans,
  agents,
  model,
  memories,
  externalTools,
  onCreatePlan,
  onUpdatePlan,
  onDeletePlan,
  onSaveProgressToMemory,
}: CollaborativePlannerViewProps) {
  const [goalInput, setGoalInput] = useState("");
  const [decomposing, setDecomposing] = useState(false);
  const [errorMsg, setErrorMsg] = useState("");
  const [selectedPlanId, setSelectedPlanId] = useState<string>(plans[0]?.id ?? "");
  const [runningWorkflow, setRunningWorkflow] = useState(false);
  const cancelRequestedRef = useRef(false);
  const workflowAbortRef = useRef<AbortController | null>(null);
  const decomposeAbortRef = useRef<AbortController | null>(null);
  const [expandedTaskId, setExpandedTaskId] = useState<string | null>(null);
  const [dynamicNotice, setDynamicNotice] = useState<string>("");
  const [retryingTaskId, setRetryingTaskId] = useState<string | null>(null);
  const [verifyingConsistency, setVerifyingConsistency] = useState(false);

  const activePlan = plans.find((p) => p.id === selectedPlanId) ?? plans[0] ?? null;
  const authorizedMemories = memories.filter((m) => m.authorized);

  const handleDecompose = async (e: React.FormEvent) => {
    e.preventDefault();
    const goal = goalInput.trim();
    if (!goal || decomposing) return;

    setErrorMsg("");
    setDynamicNotice("");
    setDecomposing(true);
    const controller = new AbortController();
    decomposeAbortRef.current = controller;
    try {
      const resp = await decomposeCollaborativeGoal({
        userGoal: goal,
        model,
        memories: authorizedMemories,
        signal: controller.signal,
      });
      const now = new Date().toISOString();
      const newPlan: CollaborativeSessionPlan = {
        id: resp.workflowId,
        userGoal: goal,
        summary: resp.summary,
        model,
        createdAt: now,
        updatedAt: now,
        tasks: resp.tasks,
        dynamicRounds: 0,
        maxDynamicRounds: 2,
        dynamicTasksCount: 0,
        maxDynamicTasks: 4,
      };
      onCreatePlan(newPlan);
      setSelectedPlanId(newPlan.id);
      setGoalInput("");
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") {
        setErrorMsg("协作计划生成已取消。");
      } else {
        setErrorMsg(err instanceof Error ? err.message : "多 Agent 协作任务规划失败，请重试。");
      }
    } finally {
      decomposeAbortRef.current = null;
      setDecomposing(false);
    }
  };

  const handleRunWorkflow = async () => {
    if (!activePlan || runningWorkflow) return;
    setRunningWorkflow(true);
    cancelRequestedRef.current = false;
    const workflowController = new AbortController();
    workflowAbortRef.current = workflowController;
    setDynamicNotice("");
    let currentPlan = activePlan;

    try {
      while (true) {
        if (cancelRequestedRef.current || workflowController.signal.aborted) break;

        const completedTaskIds = new Set(
          currentPlan.tasks.filter((t) => t.status === "completed").map((t) => t.taskId)
        );
        const failedOrCancelledTaskIds = new Set(
          currentPlan.tasks
            .filter((t) => t.status === "failed" || t.status === "cancelled" || t.status === "blocked")
            .map((t) => t.taskId)
        );

        // 1. Identify and block any pending tasks whose dependencies failed
        let hasBlockedUpdates = false;
        const updatedTasks = currentPlan.tasks.map((t) => {
          if (t.status === "pending") {
            const failedDep = t.dependsOn.find((dep) => failedOrCancelledTaskIds.has(dep));
            if (failedDep) {
              hasBlockedUpdates = true;
              return {
                ...t,
                status: "blocked" as const,
                blockedReason: `前置依赖 [${failedDep}] 失败或被取消，已阻断后续错误执行。`,
              };
            }
          }
          return t;
        });

        if (hasBlockedUpdates) {
          currentPlan = { ...currentPlan, tasks: updatedTasks, updatedAt: new Date().toISOString() };
          onUpdatePlan(currentPlan.id, () => currentPlan);
        }

        // 2. Find pending tasks whose dependencies are ALL completed
        const executableTasks = currentPlan.tasks.filter(
          (t) =>
            t.status === "pending" &&
            t.dependsOn.every((depId) => completedTaskIds.has(depId))
        );

        const runningTasks = currentPlan.tasks.filter((t) => t.status === "running");

        // If no tasks can be executed right now
        if (executableTasks.length === 0 && runningTasks.length === 0) {
          // Check if dynamic replanning can and should be triggered
          const canReplanning =
            (currentPlan.dynamicRounds ?? 0) < (currentPlan.maxDynamicRounds ?? 2) &&
            (currentPlan.dynamicTasksCount ?? 0) < (currentPlan.maxDynamicTasks ?? 4);

          const hasNeedsDynamic = currentPlan.tasks.some(
            (t) => t.status === "completed" && t.evaluation?.needsDynamicTask
          );

          if (canReplanning && hasNeedsDynamic && !cancelRequestedRef.current && !workflowController.signal.aborted) {
            setDynamicNotice("主协调 Agent 正在评估资料与结果，执行动态重规划...");
            try {
              const replanResult = await evaluateDynamicReplanningApi({
                workflowId: currentPlan.id,
                userGoal: currentPlan.userGoal,
                tasks: currentPlan.tasks,
                dynamicRounds: currentPlan.dynamicRounds ?? 0,
                dynamicTasksCount: currentPlan.dynamicTasksCount ?? 0,
                model,
                memories: authorizedMemories,
                signal: workflowController.signal,
              });

              if (replanResult.needsNewTasks && replanResult.newTasks.length > 0) {
                setDynamicNotice(`动态重规划成功：${replanResult.reason}（新增 ${replanResult.newTasks.length} 个子任务）`);
                currentPlan = {
                  ...currentPlan,
                  dynamicRounds: (currentPlan.dynamicRounds ?? 0) + 1,
                  dynamicTasksCount:
                    (currentPlan.dynamicTasksCount ?? 0) + replanResult.newTasks.length,
                  tasks: [...currentPlan.tasks, ...replanResult.newTasks],
                  updatedAt: new Date().toISOString(),
                };
                onUpdatePlan(currentPlan.id, () => currentPlan);
                // Pause slightly and continue next iteration to execute new tasks
                await new Promise((resolve) => setTimeout(resolve, 300));
                continue;
              }
            } catch {
              // Ignore replan failure gracefully
            }
          }

          // All done or completely blocked
          break;
        }

        // 3. Execute executable tasks in parallel
        const executionPromises = executableTasks.map(async (task) => {
          if (cancelRequestedRef.current || workflowController.signal.aborted) {
            return {
              ...task,
              status: "cancelled" as const,
              error: "任务已被用户取消，后端执行已安全终止。",
            };
          }

          const runningTask: SubAgentTaskRecord = { ...task, status: "running" };
          onUpdatePlan(currentPlan.id, (prev) => ({
            ...prev,
            tasks: prev.tasks.map((t) => (t.taskId === task.taskId ? runningTask : t)),
          }));
          setExpandedTaskId(task.taskId);

          // Gather prior outputs
          const priorOutputs: Record<string, string> = {};
          for (const depId of task.dependsOn) {
            const found = currentPlan.tasks.find((t) => t.taskId === depId);
            if (found && found.output) {
              priorOutputs[depId] = found.output;
            }
          }

          try {
            const result = await executeSubAgentTaskApi({
              workflowId: currentPlan.id,
              task: runningTask,
              priorOutputs,
              model,
              memories: authorizedMemories,
              externalTools,
              signal: workflowController.signal,
            });
            return result;
          } catch (err) {
            if (cancelRequestedRef.current || workflowController.signal.aborted || (err instanceof Error && err.name === "AbortError")) {
              return {
                ...task,
                status: "cancelled" as const,
                error: "任务已被用户取消，后端执行已安全终止。",
              };
            }
            return {
              ...task,
              status: "failed" as const,
              error: err instanceof Error ? err.message : String(err),
            };
          }
        });

        const results = await Promise.all(executionPromises);

        currentPlan = {
          ...currentPlan,
          updatedAt: new Date().toISOString(),
          tasks: currentPlan.tasks.map((t) => {
            const matched = results.find((r) => r.taskId === t.taskId);
            return matched ?? t;
          }),
        };

        const planId = currentPlan.id;
        onUpdatePlan(planId, () => currentPlan);

        // If user cancelled, break out
        if (cancelRequestedRef.current || results.some((r) => r.status === "cancelled")) {
          break;
        }

        await new Promise((resolve) => setTimeout(resolve, 200));
      }

      // 4. Trigger Cross-Agent Consistency Verification if at least 2 tasks completed and not cancelled
      const finalCompleted = currentPlan.tasks.filter((t) => t.status === "completed" && t.output);
      if (
        !cancelRequestedRef.current &&
        !workflowController.signal.aborted &&
        finalCompleted.length >= 2 &&
        !currentPlan.crossVerification?.evaluated
      ) {
        setVerifyingConsistency(true);
        try {
          const report = await verifyCrossAgentConsistencyApi({
            workflowId: currentPlan.id,
            userGoal: currentPlan.userGoal,
            tasks: currentPlan.tasks,
            model,
            signal: workflowController.signal,
          });
          currentPlan = {
            ...currentPlan,
            crossVerification: report,
            updatedAt: new Date().toISOString(),
          };
          onUpdatePlan(currentPlan.id, () => currentPlan);
        } catch {
          // Ignore consistency check failure gracefully
        } finally {
          setVerifyingConsistency(false);
        }
      }
    } finally {
      if (workflowAbortRef.current === workflowController) {
        workflowAbortRef.current = null;
      }
      setRunningWorkflow(false);
      cancelRequestedRef.current = false;
    }
  };

  const handleCancelWorkflow = async () => {
    cancelRequestedRef.current = true;
    // Immediately abort all in-flight HTTP fetch calls so backend reqController triggers close/abort
    workflowAbortRef.current?.abort();
    if (!activePlan) return;

    const runningTaskIds = activePlan.tasks
      .filter((t) => t.status === "running")
      .map((t) => t.taskId);

    // Also notify server explicitly to abort active controllers with session & workflow ownership check
    await cancelCollaborativeWorkflowApi(activePlan.id, runningTaskIds).catch(() => ({}));

    onUpdatePlan(activePlan.id, (prev) => ({
      ...prev,
      tasks: prev.tasks.map((t) =>
        t.status === "pending" || t.status === "running"
          ? { ...t, status: "cancelled", error: "任务已被用户取消，后端执行已安全终止。" }
          : t
      ),
    }));
  };

  const handleRetrySingleTask = async (task: SubAgentTaskRecord) => {
    if (!activePlan || retryingTaskId) return;
    setRetryingTaskId(task.taskId);

    const runningTask: SubAgentTaskRecord = {
      ...task,
      status: "running",
      error: undefined,
      blockedReason: undefined,
    };

    onUpdatePlan(activePlan.id, (prev) => ({
      ...prev,
      tasks: prev.tasks.map((t) => (t.taskId === task.taskId ? runningTask : t)),
    }));

    try {
      const priorOutputs: Record<string, string> = {};
      for (const depId of task.dependsOn) {
        const found = activePlan.tasks.find((t) => t.taskId === depId);
        if (found && found.output) {
          priorOutputs[depId] = found.output;
        }
      }

      const result = await executeSubAgentTaskApi({
        workflowId: activePlan.id,
        task: runningTask,
        priorOutputs,
        model,
        memories: authorizedMemories,
        externalTools,
      });

      // Update task and unblock dependent tasks if completed!
      onUpdatePlan(activePlan.id, (prev) => {
        const updated = prev.tasks.map((t) => {
          if (t.taskId === task.taskId) return result;
          if (t.status === "blocked" && t.dependsOn.includes(task.taskId) && result.status === "completed") {
            return { ...t, status: "pending" as const, blockedReason: undefined };
          }
          return t;
        });
        return { ...prev, tasks: updated, updatedAt: new Date().toISOString() };
      });
    } catch (err) {
      onUpdatePlan(activePlan.id, (prev) => ({
        ...prev,
        tasks: prev.tasks.map((t) =>
          t.taskId === task.taskId
            ? { ...t, status: "failed", error: err instanceof Error ? err.message : String(err) }
            : t
        ),
      }));
    } finally {
      setRetryingTaskId(null);
    }
  };

  return (
    <div className="h-full overflow-y-auto px-4 lg:px-6 py-6">
      <div className="max-w-5xl mx-auto space-y-6">
        {/* Goal Submission */}
        <section className="rounded-xl border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#14171F] p-5 shadow-xs">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-[18px] font-semibold text-slate-900 dark:text-zinc-100">多 Agent 动态自主协作系统</h2>
            <span className="text-[12px] bg-blue-50 dark:bg-blue-950/30 text-blue-700 dark:text-blue-400 font-medium px-2 py-0.5 rounded">
              Phase 3 动态规划 &amp; 结果验证
            </span>
          </div>
          <p className="mt-1 text-[13px] text-slate-600 dark:text-zinc-400">
            主协调 Agent 自动进行 DAG 任务拆分、拓扑并发调度、动态资料补充、跨 Agent 事实矛盾审核及防循环检测。
          </p>
          <form onSubmit={handleDecompose} className="mt-4 flex flex-col sm:flex-row gap-3">
            <input
              type="text"
              value={goalInput}
              onChange={(e) => setGoalInput(e.target.value)}
              placeholder="例如：调研量子计算最新突破，编写一段模拟贝尔态的 JavaScript 脚本并统计概率分布"
              className="flex-1 h-10 rounded-lg border border-slate-300 dark:border-zinc-700 px-3.5 text-[14px] text-slate-900 dark:text-zinc-100 placeholder:text-slate-400 dark:text-zinc-500 focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
            />
            <button
              type="submit"
              disabled={decomposing || !goalInput.trim()}
              className="h-10 inline-flex items-center justify-center gap-1.5 rounded-lg bg-blue-600 dark:bg-blue-600 px-4 text-[14px] font-medium text-white hover:bg-blue-700 dark:hover:bg-blue-500 disabled:opacity-50 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              {decomposing ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  智能编排中…
                </>
              ) : (
                <>
                  <Plus className="w-4 h-4" />
                  生成协作计划
                </>
              )}
            </button>
          </form>
          {errorMsg && <p className="mt-2.5 text-[13px] text-red-700 dark:text-red-400">{errorMsg}</p>}
        </section>

        {/* Dynamic Notice Banner */}
        {dynamicNotice && (
          <div className="rounded-lg border border-[#BFDBFE] bg-blue-50 dark:bg-blue-950/30 px-4 py-2.5 text-[13px] text-[#1E40AF] flex items-center justify-between gap-2 shadow-xs">
            <div className="flex items-center gap-2">
              <RefreshCw className="w-4 h-4 animate-spin text-blue-700 dark:text-blue-400" />
              <span>{dynamicNotice}</span>
            </div>
            <button
              type="button"
              onClick={() => setDynamicNotice("")}
              className="text-[12px] text-[#60A5FA] hover:text-[#1E40AF] cursor-pointer"
            >
              关闭
            </button>
          </div>
        )}

        {/* Plans Area */}
        {plans.length === 0 ? (
          <div className="rounded-xl border border-dashed border-slate-300 dark:border-zinc-700 bg-white dark:bg-[#14171F] px-6 py-12 text-center">
            <p className="text-[15px] font-medium text-slate-900 dark:text-zinc-100">尚无多 Agent 协作任务</p>
            <p className="mt-1.5 text-[13px] text-slate-500 dark:text-zinc-400">
              在上方输入复合目标，主协调 Agent 将自动为您编排多智能体流水线。已支持从中断处继续执行与刷新恢复。
            </p>
          </div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
            {/* List */}
            <aside className="lg:col-span-4 rounded-xl border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#14171F] divide-y divide-slate-200 dark:divide-zinc-800 shadow-xs">
              <div className="px-4 py-3 text-[13px] font-medium text-slate-500 dark:text-zinc-400">
                协作计划列表（<span className="tabular-nums">{plans.length}</span>）
              </div>
              {plans.map((plan) => {
                const completedCount = plan.tasks.filter((t) => t.status === "completed").length;
                const active = activePlan?.id === plan.id;
                return (
                  <div
                    key={plan.id}
                    className={`p-4 transition-colors ${active ? "bg-blue-50 dark:bg-blue-950/30/70" : "hover:bg-slate-50 dark:bg-[#0D1117]"}`}
                  >
                    <button
                      type="button"
                      onClick={() => {
                        setSelectedPlanId(plan.id);
                        setDynamicNotice("");
                      }}
                      className="w-full text-left cursor-pointer"
                    >
                      <div className="text-[14px] font-medium text-slate-900 dark:text-zinc-100 line-clamp-2">
                        {plan.userGoal}
                      </div>
                      <div className="mt-1.5 flex items-center justify-between text-[12px] text-slate-500 dark:text-zinc-400 tabular-nums">
                        <span>
                          完成 {completedCount}/{plan.tasks.length}
                        </span>
                        <div className="flex items-center gap-1.5">
                          {plan.dynamicTasksCount > 0 && (
                            <span className="text-[11px] bg-[#E0E7FF] text-[#3730A3] px-1.5 py-0.2 rounded font-mono">
                              +{plan.dynamicTasksCount} 动态
                            </span>
                          )}
                          <span className="font-mono text-slate-400 dark:text-zinc-500">{plan.model}</span>
                        </div>
                      </div>
                    </button>
                  </div>
                );
              })}
            </aside>

            {/* Active Collaborative Plan */}
            {activePlan && (
              <section className="lg:col-span-8 rounded-xl border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#14171F] overflow-hidden shadow-xs">
                <div className="p-5 border-b border-slate-200 dark:border-zinc-800">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2 flex-wrap">
                        <h3 className="text-[17px] font-semibold text-slate-900 dark:text-zinc-100 leading-snug">
                          {activePlan.userGoal}
                        </h3>
                        {activePlan.dynamicTasksCount > 0 && (
                          <span className="text-[11px] bg-[#E0E7FF] text-[#3730A3] font-medium px-2 py-0.5 rounded">
                            已动态追加 {activePlan.dynamicTasksCount} 项任务（轮数: {activePlan.dynamicRounds}/2）
                          </span>
                        )}
                      </div>
                      <p className="mt-1.5 text-[13px] text-slate-600 dark:text-zinc-400">{activePlan.summary}</p>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      {runningWorkflow ? (
                        <button
                          type="button"
                          onClick={handleCancelWorkflow}
                          className="h-9 inline-flex items-center gap-1.5 rounded-lg bg-red-600 dark:bg-red-600 px-3.5 text-[13px] font-medium text-white hover:bg-red-700 dark:hover:bg-red-500 transition-colors whitespace-nowrap cursor-pointer"
                        >
                          <Square className="w-3.5 h-3.5" />
                          取消执行
                        </button>
                      ) : (
                        <button
                          type="button"
                          onClick={handleRunWorkflow}
                          disabled={activePlan.tasks.every((t) => t.status === "completed")}
                          className="h-9 inline-flex items-center gap-1.5 rounded-lg bg-blue-600 dark:bg-blue-600 px-3.5 text-[13px] font-medium text-white hover:bg-blue-700 dark:hover:bg-blue-500 disabled:opacity-50 disabled:cursor-not-allowed transition-colors whitespace-nowrap cursor-pointer"
                        >
                          <Play className="w-3.5 h-3.5" />
                          {activePlan.tasks.some((t) => t.status === "completed")
                            ? "继续执行待完成任务"
                            : "开始自动协作"}
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => onSaveProgressToMemory(activePlan)}
                        className="h-9 px-3 rounded-lg border border-slate-300 dark:border-zinc-700 bg-white dark:bg-[#14171F] text-[13px] text-slate-700 dark:text-zinc-300 hover:text-slate-900 dark:text-zinc-100 transition-colors whitespace-nowrap cursor-pointer"
                      >
                        归档至长期记忆
                      </button>
                      <button
                        type="button"
                        onClick={() => onDeletePlan(activePlan.id)}
                        className="h-9 w-9 inline-flex items-center justify-center rounded-lg border border-slate-200 dark:border-zinc-800 text-slate-500 dark:text-zinc-400 hover:text-red-700 dark:text-red-400 transition-colors cursor-pointer"
                        aria-label="删除协作计划"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  </div>
                </div>

                {/* Cross-Agent Consistency Verification Report */}
                {activePlan.crossVerification && (
                  <div
                    className={`mx-5 my-4 p-4 rounded-xl border text-[13px] ${
                      activePlan.crossVerification.consistent
                        ? "bg-[#F0FDF4] border-[#BBF7D0] text-[#166534]"
                        : "bg-amber-50 dark:bg-amber-950/30 border-[#FEF08A] text-[#854D0E]"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 mb-1.5">
                      <div className="flex items-center gap-2 font-semibold text-[14px]">
                        {activePlan.crossVerification.consistent ? (
                          <>
                            <ShieldCheck className="w-4 h-4 text-emerald-700 dark:text-emerald-400" />
                            <span>跨 Agent 成果一致性核验通过</span>
                          </>
                        ) : (
                          <>
                            <ShieldAlert className="w-4 h-4 text-amber-700 dark:text-amber-400" />
                            <span>跨 Agent 发现潜在事实/数值矛盾</span>
                          </>
                        )}
                      </div>
                    </div>
                    <p className="leading-relaxed whitespace-pre-wrap">
                      {activePlan.crossVerification.synthesis}
                    </p>
                    {activePlan.crossVerification.conflicts.length > 0 && (
                      <div className="mt-2.5 pt-2 border-t border-amber-200/60 space-y-1 text-[12px]">
                        <span className="font-semibold text-amber-900">矛盾明细：</span>
                        {activePlan.crossVerification.conflicts.map((c, i) => (
                          <div key={i} className="flex items-start gap-1.5">
                            <span className="font-mono text-amber-800 shrink-0">
                              [{c.sourceTask} vs {c.targetTask}]:
                            </span>
                            <span>{c.issue}</span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}

                {/* Task List */}
                <div className="divide-y divide-slate-200 dark:divide-zinc-800">
                  {activePlan.tasks.map((task, index) => {
                    const isExpanded = expandedTaskId === task.taskId;
                    const statusColor =
                      task.status === "completed"
                        ? "text-emerald-700 dark:text-emerald-400"
                        : task.status === "failed" || task.status === "cancelled" || task.status === "blocked"
                          ? "text-red-700 dark:text-red-400"
                          : task.status === "running"
                            ? "text-amber-700 dark:text-amber-400"
                            : "text-slate-500 dark:text-zinc-400";

                    return (
                      <div key={task.taskId} className="p-5">
                        <div className="flex flex-wrap items-start justify-between gap-3">
                          <div className="flex items-start gap-3 min-w-0 flex-1">
                            <span className="mt-0.5 text-[13px] font-mono tabular-nums text-slate-500 dark:text-zinc-400 shrink-0">
                              {String(index + 1).padStart(2, "0")}.
                            </span>
                            <div className="min-w-0">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="text-[14px] font-semibold text-slate-900 dark:text-zinc-100">
                                  {task.agentName}
                                </span>
                                <span className="text-[12px] text-slate-500 dark:text-zinc-400">({task.agentId})</span>

                                {task.isDynamic && (
                                  <span className="text-[11px] bg-[#E0E7FF] text-[#3730A3] font-medium px-2 py-0.5 rounded">
                                    动态追加 (轮次 {task.roundAdded ?? 1})
                                  </span>
                                )}

                                {/* Verification Status Badge */}
                                {task.verification && (
                                  <span
                                    className={`inline-flex items-center gap-1 text-[11px] font-medium px-2 py-0.5 rounded ${
                                      task.verification.status === "verified"
                                        ? "bg-emerald-100 dark:bg-emerald-950/40 text-emerald-700 dark:text-emerald-400"
                                        : task.verification.status === "disputed"
                                          ? "bg-[#FEE2E2] text-red-800 dark:text-red-300"
                                          : "bg-amber-100 dark:bg-amber-950/40 text-amber-700 dark:text-amber-400"
                                    }`}
                                  >
                                    {task.verification.status === "verified" ? (
                                      <ShieldCheck className="w-3 h-3" />
                                    ) : task.verification.status === "disputed" ? (
                                      <ShieldAlert className="w-3 h-3" />
                                    ) : (
                                      <HelpCircle className="w-3 h-3" />
                                    )}
                                    {task.verification.status === "verified"
                                      ? "已核实"
                                      : task.verification.status === "disputed"
                                        ? "存疑/争议"
                                        : "未验证"}
                                  </span>
                                )}
                              </div>

                              <p className="mt-1 text-[13px] leading-relaxed text-slate-600 dark:text-zinc-400">
                                {task.goal}
                              </p>

                              {/* Blocked or Error Alert */}
                              {task.blockedReason && (
                                <div className="mt-2 text-[12px] text-red-700 dark:text-red-400 bg-red-50 dark:bg-red-950/30 border border-red-200 dark:border-red-900/60 rounded px-2.5 py-1 flex items-center gap-1.5">
                                  <AlertCircle className="w-3.5 h-3.5 shrink-0" />
                                  <span>{task.blockedReason}</span>
                                </div>
                              )}

                              {/* Verification Notes */}
                              {task.verification?.notes && (
                                <p className="mt-1 text-[12px] text-slate-500 dark:text-zinc-400">
                                  核验证据：{task.verification.notes}
                                </p>
                              )}

                              {/* Completeness / Issues tag */}
                              {task.evaluation && task.evaluation.issues.length > 0 && (
                                <div className="mt-1.5 flex flex-wrap gap-1">
                                  {task.evaluation.issues.map((issue, idx) => (
                                    <span
                                      key={idx}
                                      className="text-[11px] bg-[#FFFBEB] border border-amber-200 dark:border-amber-800/60 text-amber-700 dark:text-amber-400 px-2 py-0.5 rounded"
                                    >
                                      {issue}
                                    </span>
                                  ))}
                                </div>
                              )}

                              <div className="mt-2 flex flex-wrap items-center gap-2 text-[12px] text-slate-500 dark:text-zinc-400">
                                {task.dependsOn.length > 0 && (
                                  <>
                                    <span>依赖: [{task.dependsOn.join(", ")}]</span>
                                    <span aria-hidden="true">·</span>
                                  </>
                                )}
                                <span className={`font-medium inline-flex items-center gap-1 ${statusColor}`}>
                                  {task.status === "completed" && <CheckCircle2 className="w-3.5 h-3.5" />}
                                  {(task.status === "failed" || task.status === "cancelled" || task.status === "blocked") && (
                                    <AlertCircle className="w-3.5 h-3.5" />
                                  )}
                                  {task.status === "running" && (
                                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                                  )}
                                  {STATUS_LABELS[task.status]}
                                </span>
                                {task.retryCount > 0 && (
                                  <>
                                    <span aria-hidden="true">·</span>
                                    <span>重试 {task.retryCount} 次</span>
                                  </>
                                )}
                                {typeof task.durationMs === "number" && (
                                  <>
                                    <span aria-hidden="true">·</span>
                                    <span className="font-mono tabular-nums">
                                      {(task.durationMs / 1000).toFixed(2)}s
                                    </span>
                                  </>
                                )}
                              </div>
                            </div>
                          </div>

                          <div className="flex items-center gap-2 shrink-0">
                            {/* Single Retry Button */}
                            {(task.status === "failed" || task.status === "cancelled" || task.status === "blocked") && (
                              <button
                                type="button"
                                onClick={() => handleRetrySingleTask(task)}
                                disabled={retryingTaskId === task.taskId || runningWorkflow}
                                className="h-8 px-2.5 rounded border border-slate-300 dark:border-zinc-700 bg-white dark:bg-[#14171F] text-[12px] text-slate-700 dark:text-zinc-300 hover:text-slate-900 dark:text-zinc-100 hover:bg-slate-50 dark:bg-[#0D1117] transition-colors inline-flex items-center gap-1 cursor-pointer"
                              >
                                {retryingTaskId === task.taskId ? (
                                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                                ) : (
                                  <RefreshCw className="w-3 h-3" />
                                )}
                                重试
                              </button>
                            )}

                            {(task.output || task.error) && (
                              <button
                                type="button"
                                onClick={() =>
                                  setExpandedTaskId(isExpanded ? null : task.taskId)
                                }
                                className="h-8 px-2 text-slate-600 dark:text-zinc-400 hover:text-slate-900 dark:text-zinc-100 cursor-pointer"
                                aria-label="展开或收起结果"
                              >
                                {isExpanded ? (
                                  <ChevronDown className="w-4 h-4" />
                                ) : (
                                  <ChevronRight className="w-4 h-4" />
                                )}
                              </button>
                            )}
                          </div>
                        </div>

                        {isExpanded && (task.output || task.error) && (
                          <div className="mt-4 pt-3 border-t border-slate-200 dark:border-zinc-800">
                            {task.error ? (
                              <p className="text-[13px] text-red-700 dark:text-red-400">执行错误：{task.error}</p>
                            ) : (
                              <MarkdownText content={task.output ?? ""} />
                            )}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </section>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
