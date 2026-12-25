import React, { useEffect, useRef, useState } from "react";
import {
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ExternalLink,
  Loader2,
  Play,
  Plus,
  Square,
  Trash2,
  AlertCircle,
} from "lucide-react";
import type {
  AgentDefinition,
  ExternalToolConfig,
  ModelId,
  MemoryItem,
  TaskPlan,
  TaskStep,
} from "../types/universal";
import { decomposeGoal, executeTaskStep } from "../services/api";
import { MarkdownText } from "./MarkdownText";

interface PlannerViewProps {
  plans: TaskPlan[];
  agents: AgentDefinition[];
  model: ModelId;
  memories: MemoryItem[];
  externalTools: ExternalToolConfig[];
  initialGoalDraft?: string;
  onClearInitialGoalDraft: () => void;
  onCreatePlan: (plan: TaskPlan) => void;
  onUpdatePlan: (planId: string, updater: (prev: TaskPlan) => TaskPlan) => void;
  onDeletePlan: (planId: string) => void;
  onSaveProgressToMemory: (plan: TaskPlan) => void;
}

const TOOL_LABELS: Record<TaskStep["toolHint"], string> = {
  none: "通用推理",
  search: "联网搜索",
  code: "代码沙箱",
  memory: "长期记忆",
  external_api: "外部 API",
};

const STATUS_LABELS: Record<TaskStep["status"], string> = {
  pending: "待执行",
  running: "执行中",
  done: "已完成",
  error: "失败",
};

export function PlannerView({
  plans,
  agents,
  model,
  memories,
  externalTools,
  initialGoalDraft,
  onClearInitialGoalDraft,
  onCreatePlan,
  onUpdatePlan,
  onDeletePlan,
  onSaveProgressToMemory,
}: PlannerViewProps) {
  const [goalInput, setGoalInput] = useState("");
  const [decomposing, setDecomposing] = useState(false);
  const [errorMsg, setErrorMsg] = useState("");
  const [selectedPlanId, setSelectedPlanId] = useState<string>(plans[0]?.id ?? "");
  const [runningAll, setRunningAll] = useState(false);
  const [expandedStepId, setExpandedStepId] = useState<string | null>(null);
  const decomposeAbortRef = useRef<AbortController | null>(null);
  const executionAbortRef = useRef<AbortController | null>(null);
  const cancelPlanExecutionRef = useRef(false);

  useEffect(() => {
    if (initialGoalDraft) {
      setGoalInput(initialGoalDraft);
      onClearInitialGoalDraft();
    }
  }, [initialGoalDraft, onClearInitialGoalDraft]);

  useEffect(() => {
    if (!selectedPlanId && plans.length > 0) {
      setSelectedPlanId(plans[0].id);
    } else if (selectedPlanId && !plans.some((p) => p.id === selectedPlanId)) {
      setSelectedPlanId(plans[0]?.id ?? "");
    }
  }, [plans, selectedPlanId]);

  const activePlan = plans.find((p) => p.id === selectedPlanId) ?? plans[0] ?? null;
  const authorizedMemories = memories.filter((m) => m.authorized);

  const getAgentName = (id: string) => agents.find((a) => a.id === id)?.name ?? id;

  const handleDecompose = async (e: React.FormEvent) => {
    e.preventDefault();
    const goal = goalInput.trim();
    if (!goal || decomposing) return;

    setErrorMsg("");
    setDecomposing(true);
    const controller = new AbortController();
    decomposeAbortRef.current = controller;
    try {
      const draft = await decomposeGoal({
        goal,
        model,
        memories: authorizedMemories,
        signal: controller.signal,
      });
      const now = new Date().toISOString();
      const newPlan: TaskPlan = {
        id: `plan-${Date.now().toString(36)}`,
        goal,
        summary: draft.summary,
        model: draft.model,
        createdAt: now,
        updatedAt: now,
        steps: draft.steps.map((s) => ({
          ...s,
          status: "pending",
        })),
      };
      onCreatePlan(newPlan);
      setSelectedPlanId(newPlan.id);
      setGoalInput("");
    } catch (err) {
      if (err instanceof Error && err.name === "AbortError") {
        setErrorMsg("任务拆解已取消。");
      } else {
        setErrorMsg(err instanceof Error ? err.message : "任务拆解失败，请重试。");
      }
    } finally {
      decomposeAbortRef.current = null;
      setDecomposing(false);
    }
  };

  const handleCancelDecompose = () => {
    decomposeAbortRef.current?.abort();
  };

  const runSingleStep = async (plan: TaskPlan, stepIndex: number): Promise<TaskStep | null> => {
    const step = plan.steps[stepIndex];
    if (!step) return null;

    const previousResults = plan.steps
      .slice(0, stepIndex)
      .filter((s) => s.status === "done" && s.output)
      .map((s) => ({ title: s.title, result: s.output ?? "" }));

    onUpdatePlan(plan.id, (prev) => ({
      ...prev,
      updatedAt: new Date().toISOString(),
      steps: prev.steps.map((s, idx) =>
        idx === stepIndex ? { ...s, status: "running", error: undefined } : s
      ),
    }));
    setExpandedStepId(step.id);

    const stepController = new AbortController();
    executionAbortRef.current = stepController;

    try {
      const res = await executeTaskStep({
        goal: plan.goal,
        step,
        previousResults,
        planId: plan.id,
        model,
        memories: authorizedMemories,
        externalTools,
        signal: stepController.signal,
      });

      const updatedStep: TaskStep = {
        ...step,
        status: "done",
        output: res.output,
        trace: res.trace,
        citations: res.citations,
        durationMs: res.durationMs,
        executedAt: new Date().toISOString(),
        error: undefined,
      };

      onUpdatePlan(plan.id, (prev) => ({
        ...prev,
        updatedAt: new Date().toISOString(),
        steps: prev.steps.map((s, idx) => (idx === stepIndex ? updatedStep : s)),
      }));
      return updatedStep;
    } catch (err) {
      const isAbort = err instanceof Error && err.name === "AbortError";
      const msg = isAbort ? "步骤执行已由用户主动取消。" : err instanceof Error ? err.message : "步骤执行失败。";
      const failedStep: TaskStep = {
        ...step,
        status: "error",
        error: msg,
        executedAt: new Date().toISOString(),
      };
      onUpdatePlan(plan.id, (prev) => ({
        ...prev,
        updatedAt: new Date().toISOString(),
        steps: prev.steps.map((s, idx) => (idx === stepIndex ? failedStep : s)),
      }));
      return failedStep;
    } finally {
      if (executionAbortRef.current === stepController) {
        executionAbortRef.current = null;
      }
    }
  };

  const handleRunAllRemaining = async () => {
    if (!activePlan || runningAll) return;
    setRunningAll(true);
    cancelPlanExecutionRef.current = false;
    let workingPlan = activePlan;

    try {
      for (let i = 0; i < workingPlan.steps.length; i += 1) {
        if (cancelPlanExecutionRef.current) break;
        if (workingPlan.steps[i].status === "done") continue;
        const resultStep = await runSingleStep(workingPlan, i);
        if (cancelPlanExecutionRef.current || !resultStep || resultStep.status === "error") {
          break;
        }
        workingPlan = {
          ...workingPlan,
          steps: workingPlan.steps.map((s, idx) => (idx === i ? resultStep : s)),
        };
      }
    } finally {
      setRunningAll(false);
      cancelPlanExecutionRef.current = false;
    }
  };

  const handleCancelExecution = () => {
    cancelPlanExecutionRef.current = true;
    executionAbortRef.current?.abort();
  };

  return (
    <div className="h-full overflow-y-auto px-4 lg:px-6 py-6">
      <div className="max-w-5xl mx-auto space-y-6">
        {/* Goal Decomposition Form */}
        <section className="rounded-xl border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#14171F] p-5">
          <h2 className="text-[16px] font-semibold text-slate-900 dark:text-zinc-100">新建复杂任务并智能拆解</h2>
          <p className="mt-1 text-[13px] text-slate-600 dark:text-zinc-400">
            输入总体目标，规划器会调用 Gemini 生成结构化 JSON 执行步骤，并按步骤分配至对应子 Agent 与工具执行。
          </p>
          <form onSubmit={handleDecompose} className="mt-4 flex flex-col sm:flex-row gap-3">
            <input
              type="text"
              value={goalInput}
              onChange={(e) => setGoalInput(e.target.value)}
              placeholder="例如：调研 2026 年主流开源 AI Agent 评测基准，并制定一套本地评估脚本方案"
              className="flex-1 h-10 rounded-lg border border-slate-300 dark:border-zinc-700 px-3.5 text-[14px] text-slate-900 dark:text-zinc-100 placeholder:text-slate-400 dark:text-zinc-500 focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
            />
            {decomposing ? (
              <button
                type="button"
                onClick={handleCancelDecompose}
                className="h-10 inline-flex items-center justify-center gap-1.5 rounded-lg bg-red-600 dark:bg-red-600 px-4 text-[14px] font-medium text-white hover:bg-red-700 dark:hover:bg-red-500 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Square className="w-4 h-4" />
                取消拆解
              </button>
            ) : (
              <button
                type="submit"
                disabled={!goalInput.trim()}
                className="h-10 inline-flex items-center justify-center gap-1.5 rounded-lg bg-blue-600 dark:bg-blue-600 px-4 text-[14px] font-medium text-white hover:bg-blue-700 dark:hover:bg-blue-500 disabled:opacity-50 disabled:cursor-not-allowed transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Plus className="w-4 h-4" />
                生成任务计划
              </button>
            )}
          </form>
          {errorMsg && <p className="mt-2.5 text-[13px] text-red-700 dark:text-red-400">{errorMsg}</p>}
        </section>

        {/* Empty State */}
        {plans.length === 0 ? (
          <div className="rounded-xl border border-dashed border-slate-300 dark:border-zinc-700 bg-white dark:bg-[#14171F] px-6 py-12 text-center">
            <p className="text-[15px] font-medium text-slate-900 dark:text-zinc-100">尚未创建任务计划</p>
            <p className="mt-1.5 text-[13px] text-slate-500 dark:text-zinc-400">
              在上方输入任意复杂目标，系统会自动将其拆解为可逐项执行与追踪的步骤列表。
            </p>
          </div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
            {/* Plan List */}
            <aside className="lg:col-span-4 rounded-xl border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#14171F] divide-y divide-slate-200 dark:divide-zinc-800">
              <div className="px-4 py-3 text-[13px] font-medium text-slate-500 dark:text-zinc-400">
                计划列表（<span className="tabular-nums">{plans.length}</span>）
              </div>
              {plans.map((plan) => {
                const doneCount = plan.steps.filter((s) => s.status === "done").length;
                const active = activePlan?.id === plan.id;
                return (
                  <div
                    key={plan.id}
                    className={`p-4 transition-colors ${active ? "bg-blue-50 dark:bg-blue-950/30/70" : "hover:bg-slate-50 dark:bg-[#0D1117]"}`}
                  >
                    <button
                      type="button"
                      onClick={() => setSelectedPlanId(plan.id)}
                      className="w-full text-left cursor-pointer"
                    >
                      <div className="text-[14px] font-medium text-slate-900 dark:text-zinc-100 line-clamp-2">
                        {plan.goal}
                      </div>
                      <div className="mt-1.5 flex items-center justify-between text-[12px] text-slate-500 dark:text-zinc-400 tabular-nums">
                        <span>
                          进度 {doneCount}/{plan.steps.length}
                        </span>
                        <span className="font-mono">{plan.model}</span>
                      </div>
                    </button>
                  </div>
                );
              })}
            </aside>

            {/* Active Plan Detail */}
            {activePlan && (
              <section className="lg:col-span-8 rounded-xl border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#14171F] overflow-hidden">
                <div className="p-5 border-b border-slate-200 dark:border-zinc-800">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0 flex-1">
                      <h3 className="text-[17px] font-semibold text-slate-900 dark:text-zinc-100 leading-snug">
                        {activePlan.goal}
                      </h3>
                      <p className="mt-1.5 text-[13px] text-slate-600 dark:text-zinc-400">{activePlan.summary}</p>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                      {runningAll ? (
                        <button
                          type="button"
                          onClick={handleCancelExecution}
                          className="h-9 inline-flex items-center gap-1.5 rounded-lg bg-red-600 dark:bg-red-600 px-3.5 text-[13px] font-medium text-white hover:bg-red-700 dark:hover:bg-red-500 transition-colors whitespace-nowrap cursor-pointer"
                        >
                          <Square className="w-3.5 h-3.5" />
                          取消执行
                        </button>
                      ) : (
                        <button
                          type="button"
                          onClick={handleRunAllRemaining}
                          disabled={activePlan.steps.every((s) => s.status === "done")}
                          className="h-9 inline-flex items-center gap-1.5 rounded-lg bg-blue-600 dark:bg-blue-600 px-3.5 text-[13px] font-medium text-white hover:bg-blue-700 dark:hover:bg-blue-500 disabled:opacity-50 disabled:cursor-not-allowed transition-colors whitespace-nowrap cursor-pointer"
                        >
                          <Play className="w-3.5 h-3.5" />
                          执行待办步骤
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => onSaveProgressToMemory(activePlan)}
                        className="h-9 px-3 rounded-lg border border-slate-300 dark:border-zinc-700 bg-white dark:bg-[#14171F] text-[13px] text-slate-700 dark:text-zinc-300 hover:text-slate-900 dark:text-zinc-100 transition-colors whitespace-nowrap cursor-pointer"
                      >
                        存为进度记忆
                      </button>
                      <button
                        type="button"
                        onClick={() => onDeletePlan(activePlan.id)}
                        className="h-9 w-9 inline-flex items-center justify-center rounded-lg border border-slate-200 dark:border-zinc-800 text-slate-500 dark:text-zinc-400 hover:text-red-700 dark:text-red-400 transition-colors cursor-pointer"
                        aria-label="删除任务计划"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  </div>
                </div>

                <div className="divide-y divide-slate-200 dark:divide-zinc-800">
                  {activePlan.steps.map((step, index) => {
                    const isExpanded = expandedStepId === step.id;
                    const statusColor =
                      step.status === "done"
                        ? "text-emerald-700 dark:text-emerald-400"
                        : step.status === "error"
                          ? "text-red-700 dark:text-red-400"
                          : step.status === "running"
                            ? "text-amber-700 dark:text-amber-400"
                            : "text-slate-500 dark:text-zinc-400";

                    return (
                      <div key={step.id} className="p-5">
                        <div className="flex flex-wrap items-start justify-between gap-3">
                          <div className="flex items-start gap-3 min-w-0 flex-1">
                            <span className="mt-0.5 text-[13px] font-mono tabular-nums text-slate-500 dark:text-zinc-400 shrink-0">
                              {String(index + 1).padStart(2, "0")}.
                            </span>
                            <div className="min-w-0">
                              <div className="text-[15px] font-medium text-slate-900 dark:text-zinc-100">
                                {step.title}
                              </div>
                              <p className="mt-1 text-[13px] leading-relaxed text-slate-600 dark:text-zinc-400">
                                {step.description}
                              </p>
                              <div className="mt-2 flex flex-wrap items-center gap-2 text-[12px] text-slate-500 dark:text-zinc-400">
                                <span>{getAgentName(step.assignedAgent)}</span>
                                <span aria-hidden="true">·</span>
                                <span>{TOOL_LABELS[step.toolHint]}</span>
                                <span aria-hidden="true">·</span>
                                <span className={`font-medium inline-flex items-center gap-1 ${statusColor}`}>
                                  {step.status === "done" && <CheckCircle2 className="w-3.5 h-3.5" />}
                                  {step.status === "error" && <AlertCircle className="w-3.5 h-3.5" />}
                                  {step.status === "running" && (
                                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                                  )}
                                  {STATUS_LABELS[step.status]}
                                </span>
                                {typeof step.durationMs === "number" && (
                                  <>
                                    <span aria-hidden="true">·</span>
                                    <span className="font-mono tabular-nums">
                                      {(step.durationMs / 1000).toFixed(2)}s
                                    </span>
                                  </>
                                )}
                              </div>
                            </div>
                          </div>

                          <div className="flex items-center gap-2 shrink-0">
                            <button
                              type="button"
                              disabled={runningAll || step.status === "running"}
                              onClick={() => runSingleStep(activePlan, index)}
                              className="h-8 px-3 rounded-md border border-slate-300 dark:border-zinc-700 bg-white dark:bg-[#14171F] text-[12px] font-medium text-slate-900 dark:text-zinc-100 hover:bg-slate-50 dark:bg-[#0D1117] disabled:opacity-50 transition-colors whitespace-nowrap cursor-pointer"
                            >
                              {step.status === "done" ? "重新执行" : "执行此步"}
                            </button>
                            {(step.output || step.error) && (
                              <button
                                type="button"
                                onClick={() =>
                                  setExpandedStepId(isExpanded ? null : step.id)
                                }
                                className="h-8 px-2 text-slate-600 dark:text-zinc-400 hover:text-slate-900 dark:text-zinc-100 cursor-pointer"
                                aria-label="展开或收起执行结果"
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

                        {isExpanded && (step.output || step.error) && (
                          <div className="mt-4 pt-3 border-t border-slate-200 dark:border-zinc-800">
                            {step.error ? (
                              <p className="text-[13px] text-red-700 dark:text-red-400">执行出错：{step.error}</p>
                            ) : (
                              <>
                                <MarkdownText content={step.output ?? ""} />
                                {step.citations && step.citations.length > 0 && (
                                  <div className="mt-3 pt-2.5 border-t border-slate-200 dark:border-zinc-800 space-y-1">
                                    <div className="text-[12px] text-slate-500 dark:text-zinc-400">引用来源</div>
                                    {step.citations.map((cite) => (
                                      <a
                                        key={cite.url}
                                        href={cite.url}
                                        target="_blank"
                                        rel="noopener noreferrer"
                                        className="flex items-center gap-1.5 text-[12px] text-blue-700 dark:text-blue-400 hover:underline truncate"
                                      >
                                        <ExternalLink className="w-3 h-3 shrink-0" />
                                        <span className="truncate">{cite.title || cite.url}</span>
                                      </a>
                                    ))}
                                  </div>
                                )}
                              </>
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
