import React, { useEffect, useMemo, useRef, useState } from "react";
import {
  ArrowRightLeft,
  ArrowUp,
  Bot,
  Check,
  ChevronDown,
  ChevronRight,
  Code2,
  Database,
  ExternalLink,
  GitMerge,
  Globe,
  ListChecks,
  Loader2,
  Plug,
  Square,
  Terminal,
  X,
} from "lucide-react";
import type {
  AgentDefinition,
  AgentId,
  ChatMessage,
  ChatSession,
  ExternalToolConfig,
  FallbackConfig,
  MemoryItem,
  MemoryProposal,
  ModelId,
  SandboxExecutionResult,
  TraceStepItem,
} from "../types/universal";
import { sendAgentChat } from "../services/api";
import { extractCodeBlocks, MarkdownText, type CodeBlockPayload } from "./MarkdownText";

interface ChatWorkspaceProps {
  session: ChatSession;
  agents: AgentDefinition[];
  model: ModelId;
  fallbackConfig: FallbackConfig;
  theme: "dark" | "light";
  memories: MemoryItem[];
  externalTools: ExternalToolConfig[];
  onUpdateSession: (updater: (prev: ChatSession) => ChatSession) => void;
  onAcceptMemoryProposal: (proposal: MemoryProposal, messageId: string) => void;
  onRejectMemoryProposal: (proposalId: string, messageId: string) => void;
  onJumpToPlanner: (goalText: string) => void;
  onOpenMemoryModal: () => void;
  onOpenSandboxWithCode: (payload: CodeBlockPayload) => void;
  onOpenArtifactTab: (tab: "sandbox" | "trace" | "collab", options?: { collabGoal?: string }) => void;
  onAssistantArtifacts: (payload: {
    code?: CodeBlockPayload;
    trace?: TraceStepItem[];
    sandboxResult?: SandboxExecutionResult | null;
    autoOpenTab?: "sandbox" | "trace" | "collab";
  }) => void;
}

interface SlashCommand {
  id: string;
  cmd: string;
  label: string;
  description: string;
  icon: typeof Bot;
  action: "agent" | "sandbox" | "collab" | "plan" | "memory";
  agentId?: AgentId;
}

const SLASH_COMMANDS: SlashCommand[] = [
  {
    id: "cmd-orchestrator",
    cmd: "/orchestrator",
    label: "主协调 Agent",
    description: "综合规划、自动调用工具并整合结论",
    icon: Bot,
    action: "agent",
    agentId: "orchestrator",
  },
  {
    id: "cmd-research",
    cmd: "/research",
    label: "研究 Agent",
    description: "联网检索、事实核验并附带来源链接",
    icon: Globe,
    action: "agent",
    agentId: "research",
  },
  {
    id: "cmd-coding",
    cmd: "/coding",
    label: "编程 Agent",
    description: "代码生成、调试与 JS 沙箱验证",
    icon: Code2,
    action: "agent",
    agentId: "coding",
  },
  {
    id: "cmd-data",
    cmd: "/data",
    label: "数据分析 Agent",
    description: "统计建模、CSV/JSON 数值核验",
    icon: Terminal,
    action: "agent",
    agentId: "data",
  },
  {
    id: "cmd-executor",
    cmd: "/executor",
    label: "执行 Agent",
    description: "受控调用已注册外部 API 工具",
    icon: Plug,
    action: "agent",
    agentId: "executor",
  },
  {
    id: "cmd-sandbox",
    cmd: "/sandbox",
    label: "打开沙箱终端",
    description: "展开右侧代码编辑与实时执行面板",
    icon: Terminal,
    action: "sandbox",
  },
  {
    id: "cmd-collab",
    cmd: "/collab",
    label: "多 Agent 协作",
    description: "在右侧工作区发起多智能体 DAG 拆解",
    icon: GitMerge,
    action: "collab",
  },
  {
    id: "cmd-plan",
    cmd: "/plan",
    label: "转为任务规划",
    description: "将当前输入目标送入任务规划视图",
    icon: ListChecks,
    action: "plan",
  },
  {
    id: "cmd-memory",
    cmd: "/memory",
    label: "长期记忆管理",
    description: "打开长期记忆管理弹窗",
    icon: Database,
    action: "memory",
  },
];

const STARTER_PROMPTS = [
  {
    title: "代码与沙箱",
    prompt:
      "请编写一个 JavaScript 函数计算数组的标准差、中位数与 95 分位数，并在沙箱中运行一组示例数据返回结果。",
  },
  {
    title: "联网研究",
    prompt: "请联网搜索近期 AI Agent 多智能体协作框架的最新进展，并整理成带来源的对比表格。",
  },
  {
    title: "规划与记忆",
    prompt: "我准备启动一个 Universal AI 研究项目，请分析关键技术里程碑并提议保存核心背景到长期记忆。",
  },
];

function TraceAccordion({
  trace,
  onInspectInDrawer,
}: {
  trace: TraceStepItem[];
  onInspectInDrawer: () => void;
}) {
  const [open, setOpen] = useState(false);
  if (!trace || trace.length === 0) return null;

  const errorCount = trace.filter((t) => t.status === "error").length;
  const totalMs = trace.reduce((sum, t) => sum + (t.durationMs ?? 0), 0);

  return (
    <div className="mb-3">
      <div className="inline-flex items-center gap-2">
        <button
          type="button"
          onClick={() => setOpen((v) => !v)}
          className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-100 dark:bg-zinc-900 text-[12px] text-slate-600 dark:text-zinc-400 hover:text-slate-900 dark:hover:text-zinc-100 border border-slate-200/80 dark:border-zinc-800 transition-colors cursor-pointer"
        >
          {open ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
          <span className="tabular-nums">
            思考与工具日志（{trace.length} 步
            {errorCount > 0 ? ` · ${errorCount} 项异常` : ""}
            {totalMs > 0 ? ` · ${totalMs}ms` : ""}）
          </span>
        </button>
        {open && (
          <button
            type="button"
            onClick={onInspectInDrawer}
            className="text-[12px] text-blue-600 dark:text-blue-400 hover:underline cursor-pointer"
          >
            在右侧展开
          </button>
        )}
      </div>

      {open && (
        <div className="mt-2 rounded-xl border border-slate-200 dark:border-zinc-800 bg-slate-50/90 dark:bg-[#14171F] divide-y divide-slate-200 dark:divide-zinc-800 overflow-hidden">
          {trace.map((step) => (
            <div key={step.id} className="px-3.5 py-2.5 text-[12px]">
              <div className="flex items-center justify-between gap-2">
                <span className="font-medium text-slate-800 dark:text-zinc-200">{step.label}</span>
                <span
                  className={`font-mono tabular-nums whitespace-nowrap shrink-0 ${
                    step.status === "error"
                      ? "text-red-600 dark:text-red-400"
                      : step.status === "pending"
                        ? "text-amber-600 dark:text-amber-400"
                        : "text-slate-500 dark:text-zinc-400"
                  }`}
                >
                  {step.status === "error" ? "失败" : step.status === "pending" ? "待确认" : "完成"}
                  {typeof step.durationMs === "number" ? ` · ${step.durationMs}ms` : ""}
                </span>
              </div>
              {step.detail && (
                <pre className="mt-1.5 text-[12px] font-mono text-slate-600 dark:text-zinc-400 whitespace-pre-wrap break-words max-h-44 overflow-y-auto">
                  {step.detail}
                </pre>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function parseSandboxFromTrace(trace: TraceStepItem[]): SandboxExecutionResult | null {
  const step = [...trace].reverse().find(
    (t) =>
      t.kind === "tool_result" &&
      (t.label.includes("JS 沙箱执行成功") || t.label.includes("JS 沙箱执行出错"))
  );
  if (!step) return null;
  const ok = step.status === "ok";
  const detail = step.detail || "";
  if (!ok) {
    return {
      success: false,
      stdout: [],
      returnValue: "",
      durationMs: step.durationMs ?? 0,
      error: detail,
    };
  }
  const returnIdx = detail.indexOf("\nreturn: ");
  if (detail.startsWith("stdout:\n") && returnIdx !== -1) {
    return {
      success: true,
      stdout: detail.slice("stdout:\n".length, returnIdx).split("\n"),
      returnValue: detail.slice(returnIdx + "\nreturn: ".length),
      durationMs: step.durationMs ?? 0,
    };
  }
  if (detail.startsWith("return: ")) {
    return {
      success: true,
      stdout: [],
      returnValue: detail.slice("return: ".length),
      durationMs: step.durationMs ?? 0,
    };
  }
  return {
    success: true,
    stdout: detail ? [detail] : [],
    returnValue: "",
    durationMs: step.durationMs ?? 0,
  };
}

export function ChatWorkspace({
  session,
  agents,
  model,
  fallbackConfig,
  theme,
  memories,
  externalTools,
  onUpdateSession,
  onAcceptMemoryProposal,
  onRejectMemoryProposal,
  onJumpToPlanner,
  onOpenMemoryModal,
  onOpenSandboxWithCode,
  onOpenArtifactTab,
  onAssistantArtifacts,
}: ChatWorkspaceProps) {
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [selectedAgent, setSelectedAgent] = useState<AgentId>(session.agentId || "orchestrator");
  const [enableSearch, setEnableSearch] = useState(true);
  const [enableCode, setEnableCode] = useState(true);
  const [enableMemory, setEnableMemory] = useState(true);
  const [enableExternalApis, setEnableExternalApis] = useState(true);
  const [showToolMenu, setShowToolMenu] = useState(false);

  // Slash command menu state
  const [slashIndex, setSlashIndex] = useState(0);
  const [slashDismissed, setSlashDismissed] = useState(false);

  const scrollEndRef = useRef<HTMLDivElement>(null);
  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const chatAbortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    setSelectedAgent(session.agentId || "orchestrator");
  }, [session.id, session.agentId]);

  useEffect(() => {
    scrollEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [session.messages.length, loading]);

  // Auto-resize textarea height cleanly
  useEffect(() => {
    const el = textareaRef.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${Math.min(el.scrollHeight, 200)}px`;
  }, [input]);

  const authorizedMemories = memories.filter((m) => m.authorized);
  const enabledExternalCount = externalTools.filter((t) => t.enabled).length;
  const activeAgentObj = agents.find((a) => a.id === selectedAgent);

  // Determine slash query when user types `/` at start of input
  const slashQuery = useMemo(() => {
    if (slashDismissed) return null;
    if (!input.startsWith("/")) return null;
    const firstToken = input.split(/\s/)[0];
    if (input.includes(" ") && firstToken.length > 1) return null;
    return firstToken.toLowerCase();
  }, [input, slashDismissed]);

  const filteredCommands = useMemo(() => {
    if (slashQuery === null) return [];
    return SLASH_COMMANDS.filter(
      (c) =>
        c.cmd.toLowerCase().includes(slashQuery) ||
        c.label.toLowerCase().includes(slashQuery) ||
        c.description.toLowerCase().includes(slashQuery)
    );
  }, [slashQuery]);

  const isSlashOpen = slashQuery !== null && filteredCommands.length > 0;

  useEffect(() => {
    setSlashIndex(0);
  }, [slashQuery]);

  const executeSlashCommand = (cmd: SlashCommand) => {
    const rest = input.includes(" ") ? input.slice(input.indexOf(" ") + 1) : "";
    if (cmd.action === "agent" && cmd.agentId) {
      setSelectedAgent(cmd.agentId);
      setInput(rest);
      setSlashDismissed(false);
      textareaRef.current?.focus();
      return;
    }
    if (cmd.action === "sandbox") {
      setInput("");
      onOpenArtifactTab("sandbox");
      return;
    }
    if (cmd.action === "collab") {
      setInput("");
      onOpenArtifactTab("collab", { collabGoal: rest || undefined });
      return;
    }
    if (cmd.action === "plan") {
      setInput("");
      onJumpToPlanner(rest || "");
      return;
    }
    if (cmd.action === "memory") {
      setInput("");
      onOpenMemoryModal();
    }
  };

  const handleSubmit = async (promptOverride?: string) => {
    const prompt = (promptOverride ?? input).trim();
    if (!prompt || loading) return;

    if (!promptOverride) {
      setInput("");
      setSlashDismissed(false);
    }

    const userMessage: ChatMessage = {
      id: `msg-u-${Date.now()}`,
      role: "user",
      content: prompt,
      timestamp: new Date().toISOString(),
    };

    const history = session.messages
      .filter((m) => !m.error)
      .slice(-8)
      .map((m) => ({ role: m.role, content: m.content }));

    onUpdateSession((prev) => ({
      ...prev,
      agentId: selectedAgent,
      title: prev.messages.length === 0 ? prompt.slice(0, 26) : prev.title,
      updatedAt: new Date().toISOString(),
      messages: [...prev.messages, userMessage],
    }));

    setLoading(true);
    const controller = new AbortController();
    chatAbortRef.current = controller;
    try {
      const response = await sendAgentChat({
        prompt,
        agentId: selectedAgent,
        model,
        fallbackConfig,
        history,
        memories: enableMemory ? authorizedMemories : [],
        externalTools: enableExternalApis ? externalTools : [],
        toolToggles: {
          search: enableSearch,
          codeExecution: enableCode,
          memory: enableMemory,
          externalApis: enableExternalApis,
        },
        signal: controller.signal,
      });

      const usedModel = response.usedModel || response.model;
      const assistantMessage: ChatMessage = {
        id: `msg-a-${Date.now()}`,
        role: "assistant",
        content: response.reply,
        timestamp: new Date().toISOString(),
        agentId: response.agentId,
        agentName: response.agentName,
        model: usedModel,
        usedModel,
        requestedModel: response.requestedModel || model,
        fallbackUsed: Boolean(response.fallbackUsed),
        ...(response.fallbackReason ? { fallbackReason: response.fallbackReason } : {}),
        trace: response.trace,
        citations: response.citations,
        memoryProposals: response.memoryProposals,
        durationMs: response.durationMs,
      };

      onUpdateSession((prev) => ({
        ...prev,
        updatedAt: new Date().toISOString(),
        messages: [...prev.messages, assistantMessage],
      }));

      // Auto-populate and expand right Artifact/Sandbox drawer when code or sandbox ran
      const codeBlocks = extractCodeBlocks(response.reply);
      const jsBlock =
        codeBlocks.find((b) =>
          ["js", "javascript", "ts", "typescript"].includes(b.language.toLowerCase())
        ) ?? codeBlocks[0];
      const sandboxRes = parseSandboxFromTrace(response.trace ?? []);
      const executedCodeStep = (response.trace ?? []).find(
        (t) => t.kind === "tool_call" && t.label.includes("execute_javascript")
      );
      let executedCode: string | undefined;
      if (executedCodeStep?.detail) {
        try {
          const parsed = JSON.parse(executedCodeStep.detail);
          if (typeof parsed.code === "string") executedCode = parsed.code;
        } catch {
          executedCode = undefined;
        }
      }

      if (jsBlock || sandboxRes) {
        onAssistantArtifacts({
          code: executedCode
            ? { code: executedCode, language: "javascript" }
            : jsBlock,
          trace: response.trace,
          sandboxResult: sandboxRes,
          autoOpenTab: "sandbox",
        });
      } else if (response.trace && response.trace.length > 0) {
        onAssistantArtifacts({ trace: response.trace });
      }
    } catch (err) {
      const isAbort = err instanceof Error && err.name === "AbortError";
      const msg = isAbort
        ? "已停止生成，后端请求已安全取消。"
        : err instanceof Error
          ? err.message
          : "调用智能体时发生未知错误。";

      const errMessage: ChatMessage = {
        id: `msg-e-${Date.now()}`,
        role: "assistant",
        content: msg,
        timestamp: new Date().toISOString(),
        error: msg,
      };
      onUpdateSession((prev) => ({
        ...prev,
        updatedAt: new Date().toISOString(),
        messages: [...prev.messages, errMessage],
      }));
    } finally {
      if (chatAbortRef.current === controller) {
        chatAbortRef.current = null;
      }
      setLoading(false);
    }
  };

  const handleStopGeneration = () => {
    chatAbortRef.current?.abort();
  };

  const activeToolCount = [enableSearch, enableCode, enableMemory, enableExternalApis].filter(
    Boolean
  ).length;

  return (
    <div className="flex flex-col h-full bg-white dark:bg-[#0D1117]">
      {/* Messages Scroll Viewport */}
      <div className="flex-1 overflow-y-auto px-4 sm:px-6 py-6">
        <div className="max-w-3xl mx-auto space-y-7">
          {session.messages.length === 0 ? (
            <div className="py-12 sm:py-16">
              <h2 className="text-[28px] sm:text-[32px] font-semibold tracking-tight text-slate-900 dark:text-zinc-100 text-balance">
                今天想一起完成什么？
              </h2>
              <p className="mt-2.5 text-[15px] leading-relaxed text-slate-500 dark:text-zinc-400 max-w-xl">
                输入 <code className="px-1.5 py-0.5 rounded bg-slate-100 dark:bg-zinc-800 font-mono text-[13px] text-slate-700 dark:text-zinc-200">/</code> 呼出快捷 Agent 指令菜单，或直接提问调用联网搜索、隔离 JS 沙箱与长期记忆。
              </p>

              <div className="mt-8 grid grid-cols-1 sm:grid-cols-3 gap-3">
                {STARTER_PROMPTS.map((item) => (
                  <button
                    key={item.title}
                    type="button"
                    onClick={() => handleSubmit(item.prompt)}
                    className="text-left p-4 rounded-xl border border-slate-200 dark:border-zinc-800 bg-slate-50/70 dark:bg-[#14171F] hover:border-slate-300 dark:hover:border-zinc-700 hover:bg-slate-100/70 dark:hover:bg-[#1A1E28] transition-colors cursor-pointer flex flex-col gap-1.5"
                  >
                    <span className="text-[13px] font-semibold text-slate-900 dark:text-zinc-100">
                      {item.title}
                    </span>
                    <span className="text-[13px] leading-relaxed text-slate-500 dark:text-zinc-400 line-clamp-3">
                      {item.prompt}
                    </span>
                  </button>
                ))}
              </div>
            </div>
          ) : (
            session.messages.map((message) => {
              if (message.role === "user") {
                return (
                  <div key={message.id} className="flex justify-end">
                    <div className="max-w-[85%] sm:max-w-[78%] rounded-2xl bg-slate-100 dark:bg-zinc-800/95 text-slate-900 dark:text-zinc-100 px-4 py-2.5 text-[15px] leading-relaxed whitespace-pre-wrap break-words">
                      {message.content}
                    </div>
                  </div>
                );
              }

              return (
                <div key={message.id} className="flex flex-col items-start">
                  {/* Compact notice when auto-fallback switched models */}
                  {!message.error &&
                    (message.fallbackUsed ||
                      Boolean(message.fallbackReason) ||
                      (message.requestedModel &&
                        message.usedModel &&
                        message.requestedModel !== message.usedModel)) && (
                      <div
                        className="mb-2 inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border border-amber-200 dark:border-amber-500/30 bg-amber-50 dark:bg-amber-500/10 text-[12px] text-amber-800 dark:text-amber-300"
                        title={message.fallbackReason}
                      >
                        <ArrowRightLeft className="w-3.5 h-3.5 shrink-0" />
                        <span>
                          已自动切换至备用模型：
                          <span className="font-mono font-medium">
                            {message.usedModel || message.model}
                          </span>
                        </span>
                      </div>
                    )}

                  {/* Subtle unboxed assistant header */}
                  <div className="flex items-center gap-2 text-[12px] text-slate-500 dark:text-zinc-400 mb-2">
                    <span className="font-medium text-slate-800 dark:text-zinc-200">
                      {message.error ? "执行中断" : message.agentName || "主协调 Agent"}
                    </span>
                    {!message.error && (message.usedModel || message.model) && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="font-mono">{message.usedModel || message.model}</span>
                      </>
                    )}
                    {typeof message.durationMs === "number" && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="font-mono tabular-nums">
                          {(message.durationMs / 1000).toFixed(2)}s
                        </span>
                      </>
                    )}
                  </div>

                  <div className="w-full">
                    {message.trace && message.trace.length > 0 && (
                      <TraceAccordion
                        trace={message.trace}
                        onInspectInDrawer={() => {
                          onAssistantArtifacts({ trace: message.trace });
                          onOpenArtifactTab("trace");
                        }}
                      />
                    )}

                    {message.error ? (
                      <div className="rounded-xl border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 px-4 py-3 text-[14px] text-red-700 dark:text-red-300">
                        {message.content}
                      </div>
                    ) : (
                      <MarkdownText
                        content={message.content}
                        theme={theme}
                        onOpenInSandbox={onOpenSandboxWithCode}
                      />
                    )}

                    {/* Web citations */}
                    {message.citations && message.citations.length > 0 && (
                      <div className="mt-4 pt-3 border-t border-slate-200 dark:border-zinc-800">
                        <div className="text-[12px] font-medium text-slate-500 dark:text-zinc-400 mb-2">
                          来源引用（{message.citations.length}）
                        </div>
                        <div className="flex flex-col gap-1">
                          {message.citations.map((cite) => (
                            <a
                              key={cite.url}
                              href={cite.url}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex items-center gap-1.5 text-[13px] text-blue-600 dark:text-blue-400 hover:underline break-all"
                            >
                              <ExternalLink className="w-3.5 h-3.5 shrink-0" />
                              <span className="truncate">{cite.title || cite.url}</span>
                            </a>
                          ))}
                        </div>
                      </div>
                    )}

                    {/* Memory save proposals */}
                    {message.memoryProposals && message.memoryProposals.length > 0 && (
                      <div className="mt-4 pt-3 border-t border-slate-200 dark:border-zinc-800 space-y-2.5">
                        <div className="text-[12px] font-medium text-amber-700 dark:text-amber-400">
                          记忆写入提议（需您确认授权后保存）
                        </div>
                        {message.memoryProposals.map((prop) => (
                          <div
                            key={prop.id}
                            className="rounded-xl bg-slate-50 dark:bg-[#14171F] p-3.5 border border-slate-200 dark:border-zinc-800"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="text-[13px] font-semibold text-slate-900 dark:text-zinc-100">
                                {prop.title}
                              </span>
                              <span className="text-[12px] text-slate-500 dark:text-zinc-400">
                                {prop.category === "knowledge"
                                  ? "知识"
                                  : prop.category === "project"
                                    ? "项目资料"
                                    : "任务进度"}
                              </span>
                            </div>
                            <p className="mt-1.5 text-[13px] text-slate-700 dark:text-zinc-300 leading-relaxed">
                              {prop.content}
                            </p>
                            <div className="mt-1 text-[12px] text-slate-500 dark:text-zinc-400">
                              建议原因：{prop.reason}
                            </div>

                            <div className="mt-3 flex items-center gap-2">
                              {prop.decision === "accepted" ? (
                                <span className="inline-flex items-center gap-1 text-[12px] font-medium text-emerald-700 dark:text-emerald-400">
                                  <Check className="w-3.5 h-3.5" />
                                  已授权并保存
                                </span>
                              ) : prop.decision === "rejected" ? (
                                <span className="text-[12px] text-slate-500 dark:text-zinc-500">
                                  已忽略
                                </span>
                              ) : (
                                <>
                                  <button
                                    type="button"
                                    onClick={() => onAcceptMemoryProposal(prop, message.id)}
                                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-blue-600 text-white text-[12px] font-medium hover:bg-blue-700 transition-colors cursor-pointer"
                                  >
                                    <Check className="w-3.5 h-3.5" />
                                    授权保存
                                  </button>
                                  <button
                                    type="button"
                                    onClick={() => onRejectMemoryProposal(prop.id, message.id)}
                                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-zinc-700 text-slate-600 dark:text-zinc-300 text-[12px] font-medium hover:bg-slate-100 dark:hover:bg-zinc-800 transition-colors cursor-pointer"
                                  >
                                    <X className="w-3.5 h-3.5" />
                                    忽略
                                  </button>
                                </>
                              )}
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
              );
            })
          )}

          {loading && (
            <div className="flex items-center gap-2.5 text-[14px] text-slate-500 dark:text-zinc-400 py-1">
              <Loader2 className="w-4 h-4 animate-spin text-blue-600 dark:text-blue-400" />
              <span>正在思考并调度工具…</span>
            </div>
          )}
          <div ref={scrollEndRef} />
        </div>
      </div>

      {/* Professional Composer */}
      <div className="shrink-0 px-4 sm:px-6 pb-4 pt-2 bg-white dark:bg-[#0D1117]">
        <div className="max-w-3xl mx-auto relative">
          {/* Slash Command Popover */}
          {isSlashOpen && (
            <div
              role="listbox"
              aria-label="快捷 Agent 指令菜单"
              className="absolute left-0 right-0 bottom-full mb-2 rounded-xl border border-slate-200 dark:border-zinc-700 bg-white dark:bg-[#161922] shadow-xl overflow-hidden z-30"
            >
              <div className="px-3.5 py-2 border-b border-slate-100 dark:border-zinc-800 text-[11px] font-medium text-slate-500 dark:text-zinc-400 flex items-center justify-between">
                <span>快捷指令</span>
                <span className="font-mono">↑↓ 选择 · Enter 确认 · Esc 关闭</span>
              </div>
              <div className="max-h-64 overflow-y-auto py-1">
                {filteredCommands.map((cmd, idx) => {
                  const Icon = cmd.icon;
                  const active = idx === slashIndex;
                  return (
                    <button
                      key={cmd.id}
                      type="button"
                      role="option"
                      aria-selected={active}
                      onMouseEnter={() => setSlashIndex(idx)}
                      onMouseDown={(e) => {
                        e.preventDefault();
                        executeSlashCommand(cmd);
                      }}
                      className={`w-full px-3.5 py-2 flex items-center gap-3 text-left transition-colors cursor-pointer ${
                        active
                          ? "bg-slate-100 dark:bg-zinc-800 text-slate-900 dark:text-zinc-100"
                          : "text-slate-700 dark:text-zinc-300 hover:bg-slate-50 dark:hover:bg-zinc-800/50"
                      }`}
                    >
                      <Icon className="w-4 h-4 shrink-0 text-slate-500 dark:text-zinc-400" />
                      <div className="flex-1 min-w-0 flex items-baseline gap-2.5">
                        <span className="font-mono text-[13px] font-medium shrink-0">
                          {cmd.cmd}
                        </span>
                        <span className="text-[12px] text-slate-500 dark:text-zinc-400 truncate">
                          {cmd.description}
                        </span>
                      </div>
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          {/* Optional tool permission popover */}
          {showToolMenu && (
            <div className="absolute left-0 bottom-full mb-2 w-64 rounded-xl border border-slate-200 dark:border-zinc-700 bg-white dark:bg-[#161922] shadow-xl p-3 space-y-2 z-20">
              <div className="flex items-center justify-between text-[12px] font-medium text-slate-700 dark:text-zinc-200 pb-1 border-b border-slate-100 dark:border-zinc-800">
                <span>本次允许工具</span>
                <button
                  type="button"
                  onClick={() => setShowToolMenu(false)}
                  className="text-slate-400 hover:text-slate-700 dark:hover:text-zinc-200 cursor-pointer"
                  aria-label="关闭工具菜单"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              </div>
              <label className="flex items-center justify-between text-[13px] text-slate-700 dark:text-zinc-300 cursor-pointer">
                <span>联网搜索</span>
                <input
                  type="checkbox"
                  checked={enableSearch}
                  onChange={(e) => setEnableSearch(e.target.checked)}
                  className="rounded border-slate-300 dark:border-zinc-600 text-blue-600"
                />
              </label>
              <label className="flex items-center justify-between text-[13px] text-slate-700 dark:text-zinc-300 cursor-pointer">
                <span>隔离 JS 沙箱</span>
                <input
                  type="checkbox"
                  checked={enableCode}
                  onChange={(e) => setEnableCode(e.target.checked)}
                  className="rounded border-slate-300 dark:border-zinc-600 text-blue-600"
                />
              </label>
              <label className="flex items-center justify-between text-[13px] text-slate-700 dark:text-zinc-300 cursor-pointer">
                <span>
                  长期记忆（<span className="tabular-nums">{authorizedMemories.length}</span>）
                </span>
                <input
                  type="checkbox"
                  checked={enableMemory}
                  onChange={(e) => setEnableMemory(e.target.checked)}
                  className="rounded border-slate-300 dark:border-zinc-600 text-blue-600"
                />
              </label>
              <label className="flex items-center justify-between text-[13px] text-slate-700 dark:text-zinc-300 cursor-pointer">
                <span>
                  外部 API（<span className="tabular-nums">{enabledExternalCount}</span>）
                </span>
                <input
                  type="checkbox"
                  checked={enableExternalApis}
                  onChange={(e) => setEnableExternalApis(e.target.checked)}
                  className="rounded border-slate-300 dark:border-zinc-600 text-blue-600"
                />
              </label>
            </div>
          )}

          {/* Elevated Composer Box */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              handleSubmit();
            }}
            className="rounded-2xl border border-slate-300 dark:border-zinc-700/90 bg-slate-50/70 dark:bg-[#161922] focus-within:border-blue-500/70 dark:focus-within:border-blue-500/70 focus-within:bg-white dark:focus-within:bg-[#161A24] transition-colors shadow-xs"
          >
            <textarea
              ref={textareaRef}
              value={input}
              onChange={(e) => {
                setInput(e.target.value);
                setSlashDismissed(false);
              }}
              onKeyDown={(e) => {
                if (e.nativeEvent.isComposing) return;

                if (isSlashOpen) {
                  if (e.key === "ArrowDown") {
                    e.preventDefault();
                    setSlashIndex((i) => (i + 1) % filteredCommands.length);
                    return;
                  }
                  if (e.key === "ArrowUp") {
                    e.preventDefault();
                    setSlashIndex((i) => (i - 1 + filteredCommands.length) % filteredCommands.length);
                    return;
                  }
                  if (e.key === "Enter" || e.key === "Tab") {
                    e.preventDefault();
                    const picked = filteredCommands[slashIndex];
                    if (picked) executeSlashCommand(picked);
                    return;
                  }
                  if (e.key === "Escape") {
                    e.preventDefault();
                    setSlashDismissed(true);
                    return;
                  }
                }

                if (e.key === "Enter" && !e.shiftKey) {
                  e.preventDefault();
                  handleSubmit();
                }
              }}
              rows={1}
              placeholder="输入指令，按 / 呼出快捷 Agent 菜单，Enter 发送 · Shift + Enter 换行…"
              className="w-full max-h-[200px] resize-none bg-transparent px-4 pt-3.5 pb-2 text-[15px] leading-relaxed text-slate-900 dark:text-zinc-100 placeholder:text-slate-400 dark:placeholder:text-zinc-500 focus:outline-none"
            />

            {/* Bottom toolbar inside composer */}
            <div className="px-3 pb-2.5 pt-1 flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 min-w-0">
                <select
                  value={selectedAgent}
                  onChange={(e) => setSelectedAgent(e.target.value as AgentId)}
                  aria-label="选择执行智能体"
                  className="h-7 rounded-lg bg-slate-200/70 dark:bg-zinc-800/90 px-2 text-[12px] font-medium text-slate-700 dark:text-zinc-200 border border-transparent hover:border-slate-300 dark:hover:border-zinc-700 focus:outline-none cursor-pointer max-w-[140px]"
                >
                  {agents.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name}
                    </option>
                  ))}
                </select>

                <button
                  type="button"
                  onClick={() => setShowToolMenu((v) => !v)}
                  className="h-7 inline-flex items-center gap-1 px-2 rounded-lg text-[12px] text-slate-600 dark:text-zinc-400 hover:bg-slate-200/70 dark:hover:bg-zinc-800 transition-colors whitespace-nowrap cursor-pointer"
                >
                  工具 <span className="font-mono tabular-nums">{activeToolCount}/4</span>
                </button>

                <button
                  type="button"
                  onClick={() => {
                    setInput("/");
                    setSlashDismissed(false);
                    textareaRef.current?.focus();
                  }}
                  className="hidden sm:inline-flex h-7 items-center px-2 rounded-lg font-mono text-[12px] text-slate-500 dark:text-zinc-400 hover:bg-slate-200/70 dark:hover:bg-zinc-800 transition-colors whitespace-nowrap cursor-pointer"
                  title="打开快捷指令菜单"
                >
                  / 指令
                </button>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                {!loading && input.trim().length > 8 && (
                  <button
                    type="button"
                    onClick={() => onJumpToPlanner(input.trim())}
                    className="hidden sm:inline-flex h-8 items-center px-2.5 rounded-lg text-[12px] text-slate-500 dark:text-zinc-400 hover:text-slate-900 dark:hover:text-zinc-100 hover:bg-slate-200/60 dark:hover:bg-zinc-800 transition-colors whitespace-nowrap cursor-pointer"
                  >
                    拆解计划
                  </button>
                )}

                {loading ? (
                  <button
                    type="button"
                    onClick={handleStopGeneration}
                    className="h-8 inline-flex items-center justify-center gap-1.5 rounded-lg bg-slate-900 dark:bg-zinc-100 text-white dark:text-zinc-900 px-3 text-[12px] font-medium hover:opacity-90 transition-opacity whitespace-nowrap cursor-pointer"
                  >
                    <Square className="w-3 h-3 fill-current" />
                    停止生成
                  </button>
                ) : (
                  <button
                    type="submit"
                    disabled={input.trim().length === 0}
                    aria-label="发送消息"
                    className="h-8 w-8 inline-flex items-center justify-center rounded-lg bg-slate-900 dark:bg-zinc-100 text-white dark:text-zinc-900 hover:opacity-90 disabled:opacity-30 disabled:cursor-not-allowed transition-opacity cursor-pointer"
                  >
                    <ArrowUp className="w-4 h-4" />
                  </button>
                )}
              </div>
            </div>
          </form>

          <div className="mt-1.5 px-1 flex items-center justify-between text-[11px] text-slate-400 dark:text-zinc-500">
            <span className="truncate">
              当前：{activeAgentObj?.name || selectedAgent}
            </span>
            <span className="hidden sm:inline whitespace-nowrap">
              输出可能包含待核验信息，重要结论请结合引用与沙箱验证
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}
