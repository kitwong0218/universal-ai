import React, { useEffect, useRef, useState } from "react";
import {
  Check,
  Code2,
  Copy,
  GitMerge,
  Loader2,
  Play,
  Square,
  Terminal,
  Trash2,
  X,
} from "lucide-react";
import type {
  AgentDefinition,
  ExternalToolConfig,
  ModelId,
  MemoryItem,
  SandboxExecutionResult,
  TraceStepItem,
} from "../types/universal";
import type { CollaborativeSessionPlan } from "../types/collaborative";
import {
  cancelCollaborativeWorkflowApi,
  decomposeCollaborativeGoal,
  executeSubAgentTaskApi,
  runSandboxCode,
} from "../services/api";

export type ArtifactTab = "sandbox" | "trace" | "collab";

interface ArtifactDrawerProps {
  open: boolean;
  onClose: () => void;
  activeTab: ArtifactTab;
  onChangeTab: (tab: ArtifactTab) => void;
  code: string;
  language: string;
  onChangeCode: (next: string) => void;
  latestSandboxResult: SandboxExecutionResult | null;
  onSandboxResult: (res: SandboxExecutionResult | null) => void;
  traceSteps: TraceStepItem[];
  collabPlans: CollaborativeSessionPlan[];
  model: ModelId;
  memories: MemoryItem[];
  externalTools: ExternalToolConfig[];
  agents: AgentDefinition[];
  onCreateCollabPlan: (plan: CollaborativeSessionPlan) => void;
  onUpdateCollabPlan: (
    planId: string,
    updater: (prev: CollaborativeSessionPlan) => CollaborativeSessionPlan
  ) => void;
  onOpenFullCollab: () => void;
  initialCollabGoal?: string;
  onClearInitialCollabGoal?: () => void;
}

const DEFAULT_SANDBOX_CODE = `// 服务端隔离 JavaScript 沙箱（ES2022）
const data = [14, 22, 35, 28, 49, 41];
const sum = data.reduce((a, b) => a + b, 0);
const avg = sum / data.length;
console.log("样本数:", data.length, "总和:", sum);
return { mean: Number(avg.toFixed(2)), max: Math.max(...data) };`;

export function ArtifactDrawer({
  open,
  onClose,
  activeTab,
  onChangeTab,
  code,
  language,
  onChangeCode,
  latestSandboxResult,
  onSandboxResult,
  traceSteps,
  collabPlans,
  model,
  memories,
  externalTools,
  onCreateCollabPlan,
  onUpdateCollabPlan,
  onOpenFullCollab,
  initialCollabGoal,
  onClearInitialCollabGoal,
}: ArtifactDrawerProps) {
  const [running, setRunning] = useState(false);
  const [copied, setCopied] = useState(false);
  const sandboxAbortRef = useRef<AbortController | null>(null);

  // Quick collaborative runner state inside right drawer
  const [collabGoal, setCollabGoal] = useState("");
  const [decomposingCollab, setDecomposingCollab] = useState(false);
  const [runningCollab, setRunningCollab] = useState(false);
  const [collabError, setCollabError] = useState("");
  const collabAbortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    if (initialCollabGoal) {
      setCollabGoal(initialCollabGoal);
      onClearInitialCollabGoal?.();
    }
  }, [initialCollabGoal, onClearInitialCollabGoal]);

  const effectiveCode = code || DEFAULT_SANDBOX_CODE;
  const activeCollabPlan = collabPlans[0] ?? null;

  const handleCopyCode = async () => {
    try {
      await navigator.clipboard.writeText(effectiveCode);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };

  const handleRunSandbox = async () => {
    if (running) return;
    setRunning(true);
    const controller = new AbortController();
    sandboxAbortRef.current = controller;
    try {
      const res = await runSandboxCode(effectiveCode, controller.signal);
      onSandboxResult(res);
    } catch (err) {
      const isAbort = err instanceof Error && err.name === "AbortError";
      onSandboxResult({
        success: false,
        stdout: [],
        returnValue: "",
        durationMs: 0,
        error: isAbort
          ? "已停止沙箱执行。"
          : err instanceof Error
            ? err.message
            : "沙箱请求失败。",
      });
    } finally {
      if (sandboxAbortRef.current === controller) {
        sandboxAbortRef.current = null;
      }
      setRunning(false);
    }
  };

  const handleStopSandbox = () => {
    sandboxAbortRef.current?.abort();
  };

  const handleDecomposeCollab = async (e: React.FormEvent) => {
    e.preventDefault();
    const goal = collabGoal.trim();
    if (!goal || decomposingCollab) return;
    setCollabError("");
    setDecomposingCollab(true);
    const controller = new AbortController();
    collabAbortRef.current = controller;
    try {
      const resp = await decomposeCollaborativeGoal({
        userGoal: goal,
        model,
        memories: memories.filter((m) => m.authorized),
        signal: controller.signal,
      });
      const now = new Date().toISOString();
      onCreateCollabPlan({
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
      });
      setCollabGoal("");
    } catch (err) {
      setCollabError(err instanceof Error ? err.message : "协作拆解失败。");
    } finally {
      if (collabAbortRef.current === controller) collabAbortRef.current = null;
      setDecomposingCollab(false);
    }
  };

  const handleRunCollab = async () => {
    if (!activeCollabPlan || runningCollab) return;
    setCollabError("");
    setRunningCollab(true);
    const controller = new AbortController();
    collabAbortRef.current = controller;
    const planId = activeCollabPlan.id;
    const outputs: Record<string, string> = {};
    for (const t of activeCollabPlan.tasks) {
      if (t.status === "completed" && t.output) {
        outputs[t.taskId] = t.output;
      }
    }

    try {
      for (const task of activeCollabPlan.tasks) {
        if (controller.signal.aborted) break;
        if (task.status === "completed") continue;
        onUpdateCollabPlan(planId, (prev) => ({
          ...prev,
          updatedAt: new Date().toISOString(),
          tasks: prev.tasks.map((t) =>
            t.taskId === task.taskId ? { ...t, status: "running", error: undefined } : t
          ),
        }));
        const result = await executeSubAgentTaskApi({
          workflowId: planId,
          task,
          priorOutputs: outputs,
          model,
          memories: memories.filter((m) => m.authorized),
          externalTools,
          signal: controller.signal,
        });
        if (result.status === "completed" && result.output) {
          outputs[task.taskId] = result.output;
        }
        onUpdateCollabPlan(planId, (prev) => ({
          ...prev,
          updatedAt: new Date().toISOString(),
          tasks: prev.tasks.map((t) => (t.taskId === task.taskId ? result : t)),
        }));
        if (result.status === "failed" || result.status === "cancelled") {
          break;
        }
      }
    } catch (err) {
      const isAbort = err instanceof Error && err.name === "AbortError";
      setCollabError(isAbort ? "已取消协作任务执行。" : err instanceof Error ? err.message : "协作执行异常。");
    } finally {
      if (collabAbortRef.current === controller) collabAbortRef.current = null;
      setRunningCollab(false);
    }
  };

  const handleStopCollab = async () => {
    collabAbortRef.current?.abort();
    if (activeCollabPlan) {
      await cancelCollaborativeWorkflowApi(
        activeCollabPlan.id,
        activeCollabPlan.tasks.map((t) => t.taskId)
      ).catch(() => undefined);
    }
  };

  if (!open) return null;

  const panelBody = (
    <div className="flex h-full flex-col bg-slate-50 dark:bg-[#11141C] border-l border-slate-200 dark:border-zinc-800">
      {/* Drawer header */}
      <div className="h-13 shrink-0 px-4 flex items-center justify-between gap-2 border-b border-slate-200 dark:border-zinc-800">
        <div className="flex items-center gap-1 p-0.5 rounded-lg bg-slate-200/70 dark:bg-zinc-900">
          <button
            type="button"
            onClick={() => onChangeTab("sandbox")}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-[12px] font-medium transition-colors whitespace-nowrap cursor-pointer ${
              activeTab === "sandbox"
                ? "bg-white dark:bg-zinc-800 text-slate-900 dark:text-zinc-100 shadow-xs"
                : "text-slate-600 dark:text-zinc-400 hover:text-slate-900 dark:hover:text-zinc-100"
            }`}
          >
            <Code2 className="w-3.5 h-3.5" />
            沙箱终端
          </button>
          <button
            type="button"
            onClick={() => onChangeTab("trace")}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-[12px] font-medium transition-colors whitespace-nowrap cursor-pointer ${
              activeTab === "trace"
                ? "bg-white dark:bg-zinc-800 text-slate-900 dark:text-zinc-100 shadow-xs"
                : "text-slate-600 dark:text-zinc-400 hover:text-slate-900 dark:hover:text-zinc-100"
            }`}
          >
            <Terminal className="w-3.5 h-3.5" />
            执行日志
            {traceSteps.length > 0 && (
              <span className="font-mono tabular-nums text-[11px] opacity-70">
                {traceSteps.length}
              </span>
            )}
          </button>
          <button
            type="button"
            onClick={() => onChangeTab("collab")}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-[12px] font-medium transition-colors whitespace-nowrap cursor-pointer ${
              activeTab === "collab"
                ? "bg-white dark:bg-zinc-800 text-slate-900 dark:text-zinc-100 shadow-xs"
                : "text-slate-600 dark:text-zinc-400 hover:text-slate-900 dark:hover:text-zinc-100"
            }`}
          >
            <GitMerge className="w-3.5 h-3.5" />
            协作规划
          </button>
        </div>

        <button
          type="button"
          onClick={onClose}
          className="p-1.5 rounded-lg text-slate-500 dark:text-zinc-400 hover:text-slate-900 dark:hover:text-zinc-100 hover:bg-slate-200/70 dark:hover:bg-zinc-800 transition-colors cursor-pointer"
          aria-label="收起工作区"
          title="收起右侧工作区"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Tab 1: Artifact Code & Sandbox Terminal */}
      {activeTab === "sandbox" && (
        <div className="flex-1 min-h-0 flex flex-col">
          <div className="shrink-0 px-4 py-2.5 flex items-center justify-between gap-2 border-b border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#14171F]">
            <span className="text-[12px] font-mono text-slate-600 dark:text-zinc-400 truncate">
              artifact.{language === "typescript" || language === "ts" ? "ts" : "js"}
            </span>
            <div className="flex items-center gap-1.5 shrink-0">
              <button
                type="button"
                onClick={handleCopyCode}
                className="inline-flex items-center gap-1 h-7 px-2.5 rounded-md border border-slate-200 dark:border-zinc-700 bg-slate-50 dark:bg-zinc-900 text-[12px] text-slate-700 dark:text-zinc-200 hover:bg-slate-100 dark:hover:bg-zinc-800 transition-colors whitespace-nowrap cursor-pointer"
              >
                {copied ? <Check className="w-3 h-3 text-emerald-500" /> : <Copy className="w-3 h-3" />}
                {copied ? "已复制" : "复制"}
              </button>
              {running ? (
                <button
                  type="button"
                  onClick={handleStopSandbox}
                  className="inline-flex items-center gap-1 h-7 px-2.5 rounded-md bg-red-600 text-white text-[12px] font-medium hover:bg-red-700 transition-colors whitespace-nowrap cursor-pointer"
                >
                  <Square className="w-3 h-3 fill-current" />
                  停止
                </button>
              ) : (
                <button
                  type="button"
                  onClick={handleRunSandbox}
                  className="inline-flex items-center gap-1 h-7 px-2.5 rounded-md bg-blue-600 text-white text-[12px] font-medium hover:bg-blue-700 transition-colors whitespace-nowrap cursor-pointer"
                >
                  <Play className="w-3 h-3 fill-current" />
                  运行沙箱
                </button>
              )}
            </div>
          </div>

          {/* Code editor area */}
          <div className="flex-1 min-h-[180px] flex flex-col bg-white dark:bg-[#0D1117]">
            <textarea
              value={effectiveCode}
              onChange={(e) => onChangeCode(e.target.value)}
              spellCheck={false}
              aria-label="沙箱 JavaScript 代码"
              className="flex-1 w-full resize-none bg-transparent p-4 font-mono text-[13px] leading-relaxed text-slate-800 dark:text-zinc-100 focus:outline-none"
            />
          </div>

          {/* Terminal Output */}
          <div className="h-[42%] min-h-[160px] shrink-0 flex flex-col border-t border-slate-200 dark:border-zinc-800 bg-[#0D1117] text-zinc-200">
            <div className="shrink-0 px-4 py-2 flex items-center justify-between border-b border-zinc-800 bg-[#14171F]">
              <div className="flex items-center gap-2 text-[12px] text-zinc-400">
                <Terminal className="w-3.5 h-3.5" />
                <span>执行终端</span>
                {latestSandboxResult && (
                  <>
                    <span aria-hidden="true">·</span>
                    <span
                      className={`font-mono tabular-nums ${
                        latestSandboxResult.success ? "text-emerald-400" : "text-red-400"
                      }`}
                    >
                      {latestSandboxResult.success ? "完成" : "失败"} ·{" "}
                      {latestSandboxResult.durationMs}ms
                    </span>
                  </>
                )}
              </div>
              {latestSandboxResult && (
                <button
                  type="button"
                  onClick={() => onSandboxResult(null)}
                  className="text-zinc-500 hover:text-zinc-200 transition-colors cursor-pointer"
                  aria-label="清空终端"
                  title="清空输出"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
            <div className="flex-1 overflow-y-auto p-4 font-mono text-[12px] leading-relaxed space-y-2">
              {running ? (
                <div className="flex items-center gap-2 text-zinc-400">
                  <Loader2 className="w-3.5 h-3.5 animate-spin text-blue-400" />
                  <span>正在隔离沙箱中执行脚本…</span>
                </div>
              ) : !latestSandboxResult ? (
                <div className="text-zinc-500">
                  点击右上角「运行沙箱」，或在对话回复的代码块中点击「运行」即可在此查看真实终端输出。
                </div>
              ) : (
                <>
                  {latestSandboxResult.stdout.length > 0 && (
                    <div>
                      <div className="text-zinc-500 text-[11px] mb-1">stdout</div>
                      <pre className="whitespace-pre-wrap break-words text-zinc-200">
                        {latestSandboxResult.stdout.join("\n")}
                      </pre>
                    </div>
                  )}
                  {latestSandboxResult.returnValue && (
                    <div>
                      <div className="text-zinc-500 text-[11px] mb-1">return</div>
                      <pre className="whitespace-pre-wrap break-words text-emerald-300">
                        {latestSandboxResult.returnValue}
                      </pre>
                    </div>
                  )}
                  {latestSandboxResult.error && (
                    <div>
                      <div className="text-red-400 text-[11px] mb-1">stderr</div>
                      <pre className="whitespace-pre-wrap break-words text-red-300">
                        {latestSandboxResult.error}
                      </pre>
                    </div>
                  )}
                  {latestSandboxResult.success &&
                    latestSandboxResult.stdout.length === 0 &&
                    !latestSandboxResult.returnValue && (
                      <div className="text-zinc-400">脚本执行完成，无输出。</div>
                    )}
                </>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Tab 2: Live Agent Reasoning & Tool Trace */}
      {activeTab === "trace" && (
        <div className="flex-1 overflow-y-auto p-4 space-y-3">
          {traceSteps.length === 0 ? (
            <div className="py-12 text-center text-[13px] text-slate-500 dark:text-zinc-500">
              当前对话尚无工具调用日志。发送需要联网检索、沙箱计算或记忆查询的指令后，这里会实时展示完整推理轨迹。
            </div>
          ) : (
            traceSteps.map((step) => (
              <div
                key={step.id}
                className="rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#161922] p-3.5"
              >
                <div className="flex items-start justify-between gap-2">
                  <span className="text-[13px] font-medium text-slate-900 dark:text-zinc-100">
                    {step.label}
                  </span>
                  <span
                    className={`text-[11px] font-mono tabular-nums whitespace-nowrap shrink-0 ${
                      step.status === "error"
                        ? "text-red-600 dark:text-red-400"
                        : step.status === "pending"
                          ? "text-amber-600 dark:text-amber-400"
                          : "text-emerald-600 dark:text-emerald-400"
                    }`}
                  >
                    {step.status === "error" ? "异常" : step.status === "pending" ? "待确认" : "完成"}
                    {typeof step.durationMs === "number" ? ` · ${step.durationMs}ms` : ""}
                  </span>
                </div>
                {step.detail && (
                  <pre className="mt-2 p-2.5 rounded-md bg-slate-50 dark:bg-[#0D1117] text-[12px] font-mono text-slate-700 dark:text-zinc-300 whitespace-pre-wrap break-words max-h-60 overflow-y-auto">
                    {step.detail}
                  </pre>
                )}
              </div>
            ))
          )}
        </div>
      )}

      {/* Tab 3: Quick Multi-Agent Collaborative Planner */}
      {activeTab === "collab" && (
        <div className="flex-1 min-h-0 flex flex-col">
          <form
            onSubmit={handleDecomposeCollab}
            className="shrink-0 p-4 border-b border-slate-200 dark:border-zinc-800 space-y-2.5"
          >
            <textarea
              value={collabGoal}
              onChange={(e) => setCollabGoal(e.target.value)}
              rows={2}
              placeholder="输入需要多 Agent 协同拆解的复杂目标…"
              className="w-full resize-none rounded-lg border border-slate-200 dark:border-zinc-700 bg-white dark:bg-[#0D1117] px-3 py-2 text-[13px] text-slate-900 dark:text-zinc-100 placeholder:text-slate-400 dark:placeholder:text-zinc-500 focus:outline-none focus:border-blue-500"
            />
            <div className="flex items-center justify-between gap-2">
              <button
                type="button"
                onClick={onOpenFullCollab}
                className="text-[12px] text-slate-500 dark:text-zinc-400 hover:text-blue-600 dark:hover:text-blue-400 transition-colors cursor-pointer"
              >
                打开完整 DAG 视图
              </button>
              <button
                type="submit"
                disabled={decomposingCollab || !collabGoal.trim()}
                className="inline-flex items-center gap-1.5 h-8 px-3 rounded-lg bg-blue-600 text-white text-[12px] font-medium hover:bg-blue-700 disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap"
              >
                {decomposingCollab && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                拆解协作计划
              </button>
            </div>
            {collabError && (
              <div className="text-[12px] text-red-600 dark:text-red-400">{collabError}</div>
            )}
          </form>

          <div className="flex-1 overflow-y-auto p-4 space-y-3">
            {!activeCollabPlan ? (
              <div className="py-10 text-center text-[13px] text-slate-500 dark:text-zinc-500">
                在上方输入复杂目标，自动拆解为研究、编程、数据分析与执行子任务。
              </div>
            ) : (
              <>
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="text-[13px] font-semibold text-slate-900 dark:text-zinc-100 truncate">
                      {activeCollabPlan.userGoal}
                    </div>
                    <div className="mt-0.5 text-[12px] text-slate-500 dark:text-zinc-400">
                      {activeCollabPlan.summary}
                    </div>
                  </div>
                  {runningCollab ? (
                    <button
                      type="button"
                      onClick={handleStopCollab}
                      className="inline-flex items-center gap-1 h-7 px-2.5 rounded-md bg-red-600 text-white text-[12px] font-medium hover:bg-red-700 shrink-0 cursor-pointer"
                    >
                      <Square className="w-3 h-3 fill-current" />
                      停止
                    </button>
                  ) : (
                    <button
                      type="button"
                      onClick={handleRunCollab}
                      className="inline-flex items-center gap-1 h-7 px-2.5 rounded-md bg-slate-900 dark:bg-zinc-100 text-white dark:text-zinc-900 text-[12px] font-medium hover:opacity-90 shrink-0 cursor-pointer"
                    >
                      <Play className="w-3 h-3 fill-current" />
                      执行
                    </button>
                  )}
                </div>

                <div className="divide-y divide-slate-200 dark:divide-zinc-800 rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#161922]">
                  {activeCollabPlan.tasks.map((task) => {
                    const statusText =
                      task.status === "completed"
                        ? "已完成"
                        : task.status === "running"
                          ? "执行中"
                          : task.status === "failed"
                            ? "失败"
                            : task.status === "cancelled"
                              ? "已取消"
                              : task.status === "blocked"
                                ? "受阻"
                                : "待执行";
                    const statusClass =
                      task.status === "completed"
                        ? "text-emerald-600 dark:text-emerald-400"
                        : task.status === "running"
                          ? "text-blue-600 dark:text-blue-400"
                          : task.status === "failed" || task.status === "cancelled"
                            ? "text-red-600 dark:text-red-400"
                            : "text-slate-500 dark:text-zinc-400";

                    return (
                      <div key={task.taskId} className="p-3 space-y-1.5">
                        <div className="flex items-center justify-between gap-2 text-[12px]">
                          <span className="font-medium text-slate-900 dark:text-zinc-100 truncate">
                            {task.agentName}
                          </span>
                          <span className={`font-mono whitespace-nowrap shrink-0 ${statusClass}`}>
                            {statusText}
                          </span>
                        </div>
                        <p className="text-[12px] text-slate-600 dark:text-zinc-300 leading-relaxed">
                          {task.goal}
                        </p>
                        {task.output && (
                          <div className="pt-1 text-[12px] text-slate-500 dark:text-zinc-400 line-clamp-3">
                            {task.output}
                          </div>
                        )}
                        {task.error && (
                          <div className="pt-1 text-[12px] text-red-600 dark:text-red-400">
                            {task.error}
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );

  return (
    <>
      {/* Desktop docked right pane */}
      <aside className="hidden lg:block w-[420px] xl:w-[480px] shrink-0 h-full">{panelBody}</aside>
      {/* Mobile / tablet overlay drawer */}
      <div className="fixed inset-0 z-50 lg:hidden flex justify-end">
        <div className="fixed inset-0 bg-slate-950/50 backdrop-blur-[1px]" onClick={onClose} />
        <aside className="relative w-[92vw] max-w-[460px] h-full z-10">{panelBody}</aside>
      </div>
    </>
  );
}
