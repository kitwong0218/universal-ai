import { createAbortError } from "../gemini.ts";
import {
  generateWithFallback,
  parseModelRef,
  type FallbackConfig,
} from "../llmProvider.ts";
import type { Dispatcher } from "undici";
import { isBlockedIpAddress, sanitizeString } from "../security.ts";
import { buildBuiltinTools, resolveExternalToolPolicy, type ExternalToolConfig } from "../tools/definitions.ts";
import { callExternalApi } from "../tools/externalApi.ts";
import {
  assertValidIdempotencyScope,
  generateIdempotencyKey,
  type ExecutionLedger,
  type SideEffectExecutionTrace,
} from "../tools/executionLedger.ts";
import { executeInSandbox } from "../tools/sandbox.ts";
import {
  listWorkspaceFiles,
  readWorkspaceFile,
  writeWorkspaceFile,
  deleteWorkspaceFile,
  workspaceFileExists,
} from "../tools/workspaceFiles.ts";
import { readWebpageArticle } from "../tools/webReader.ts";
import {
  createScheduledTaskForOwner,
  listScheduledTasksForOwner,
  deleteScheduledTaskForOwner,
} from "../tools/scheduler.ts";
import {
  saveSkillPlaybook,
  recordLesson,
  retrieveRelevantEvolutionContext,
} from "../evolution.ts";
import {
  openBrowserUrl,
  launchWhitelistedApp,
  captureDesktopScreenshot,
  executeDesktopGuiAction,
  isDesktopGuiEnabled,
  type DesktopGuiActionInput,
} from "../tools/desktopControl.ts";
import {
  enqueuePendingConfirmation,
  formatConfirmationPrompt,
  type PendingConfirmation,
} from "../tools/confirmationLock.ts";
import {
  scanAndEvaluateOpportunities,
  verifyOpportunitySource,
} from "../tools/opportunityScanner.ts";
import { saveStoredOpportunitiesForOwner } from "../storage/localStore.ts";
import { getAgentById, type AgentId } from "./registry.ts";

import { detectHighRiskCommitment } from "../tools/confirmationLock.ts";
export { detectHighRiskCommitment };

export interface MemoryItemPayload {
  id: string;
  title: string;
  category: "knowledge" | "project" | "progress";
  content: string;
  tags: string[];
  authorized: boolean;
  updatedAt: string;
}

export interface ChatHistoryTurn {
  role: "user" | "assistant";
  content: string;
}

export interface CitationItem {
  url: string;
  title: string;
}

export interface TraceStepItem {
  id: string;
  kind: "thought" | "tool_call" | "tool_result" | "search" | "memory_proposal" | "error";
  label: string;
  status: "ok" | "error" | "pending";
  detail?: string;
  durationMs?: number;
  timestamp: string;
}

export interface MemoryProposal {
  id: string;
  title: string;
  category: "knowledge" | "project" | "progress";
  content: string;
  tags: string[];
  reason: string;
}

export interface MediaInputBlock {
  type: "image" | "audio";
  mime_type: string;
  data: string; // base64
}

export interface OrchestratorExecutionContext {
  sessionId?: string;
  workflowId?: string;
  taskId?: string;
  confirmedIdempotencyKeys?: string[];
  ledger?: ExecutionLedger;
  /** When true, external API write ops require secondary confirmation lock */
  requireWriteConfirmation?: boolean;
  /** Marks call as low-priority background scheduled task for daily quota shield */
  isScheduled?: boolean;
}

export interface OrchestratorRequest {
  prompt: string;
  mediaBlocks?: MediaInputBlock[];
  agentId?: AgentId;
  model?: string;
  fallbackConfig?: FallbackConfig;
  history?: ChatHistoryTurn[];
  memories?: MemoryItemPayload[];
  externalTools?: ExternalToolConfig[];
  toolToggles?: {
    search?: boolean;
    codeExecution?: boolean;
    memory?: boolean;
    externalApis?: boolean;
    workspace?: boolean;
    webReader?: boolean;
    scheduler?: boolean;
    evolution?: boolean;
    desktop?: boolean;
  };
  signal?: AbortSignal;
  executionContext?: OrchestratorExecutionContext;
  sideEffectLog?: SideEffectExecutionTrace[];
  externalApiDispatcher?: Dispatcher;
  /** Optional hook invoked when capture_desktop_screenshot succeeds */
  onScreenshotReady?: (shot: {
    base64: string;
    mimeType: string;
    sizeBytes: number;
  }) => Promise<void> | void;
  geminiClientOverride?: {
    interactions: {
      create: (payload: any, opts?: any) => Promise<any>;
    };
  };
  ollamaCallerOverride?: (params: {
    modelName: string;
    messages: Array<{ role: "system" | "user" | "assistant"; content: string }>;
    jsonMode?: boolean;
    signal?: AbortSignal;
  }) => Promise<string>;
  openAiCompatCallerOverride?: (params: {
    modelName: string;
    messages: Array<{ role: "system" | "user" | "assistant"; content: string }>;
    jsonMode?: boolean;
    signal?: AbortSignal;
  }) => Promise<string>;
}

export interface OrchestratorResponse {
  reply: string;
  agentId: AgentId;
  agentName: string;
  model: string;
  usedModel: string;
  requestedModel: string;
  fallbackUsed: boolean;
  fallbackReason?: string;
  trace: TraceStepItem[];
  citations: CitationItem[];
  memoryProposals: MemoryProposal[];
  sideEffects: SideEffectExecutionTrace[];
  pendingConfirmations?: PendingConfirmation[];
  durationMs: number;
}

const MAX_TOOL_ROUNDS = 4;

function isSafeHttpUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return false;
    if (parsed.username || parsed.password) return false;
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
    if (
      !host ||
      host === "localhost" ||
      host === "localhost.localdomain" ||
      host === "metadata.google.internal" ||
      host === "metadata" ||
      host === "instance-data" ||
      host.endsWith(".local") ||
      host.endsWith(".localhost") ||
      host.endsWith(".internal") ||
      host.endsWith(".onion")
    ) {
      return false;
    }
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(":")) {
      if (isBlockedIpAddress(host)) return false;
    }
    return true;
  } catch {
    return false;
  }
}

function searchMemories(
  memories: MemoryItemPayload[],
  query: string,
  category?: string
): Array<{ id: string; title: string; category: string; content: string; tags: string[] }> {
  const authorized = memories.filter((m) => m.authorized);
  const q = query.trim().toLowerCase();
  const cat = category && category !== "all" ? category : "";

  const matched = authorized.filter((item) => {
    if (cat && item.category !== cat) return false;
    if (!q) return true;
    return (
      item.title.toLowerCase().includes(q) ||
      item.content.toLowerCase().includes(q) ||
      item.tags.some((t) => t.toLowerCase().includes(q))
    );
  });

  return matched.slice(0, 8).map(({ id, title, category: c, content, tags }) => ({
    id,
    title,
    category: c,
    content: content.slice(0, 800),
    tags,
  }));
}

function formatAuthorizedMemoryContext(memories: MemoryItemPayload[]): string {
  const authorized = memories.filter((m) => m.authorized).slice(0, 12);
  if (authorized.length === 0) {
    return "【已授权长期记忆】当前无已授权记忆条目。";
  }
  const lines = authorized.map((item, idx) => {
    const catLabel =
      item.category === "knowledge" ? "知识" : item.category === "project" ? "项目资料" : "任务进度";
    return `${idx + 1}. [${catLabel}] ${item.title}：${item.content.slice(0, 400)}`;
  });
  return `【已授权长期记忆（仅用户明确授权内容）】\n${lines.join("\n")}`;
}

function formatHistoryContext(history: ChatHistoryTurn[]): string {
  const recent = history.slice(-8);
  if (recent.length === 0) return "";
  const lines = recent.map((turn) =>
    `${turn.role === "user" ? "用户" : "助手"}：${turn.content.slice(0, 1200)}`
  );
  return `【近期对话上下文】\n${lines.join("\n")}`;
}

interface InteractionStepLike {
  type?: string;
  id?: string;
  name?: string;
  arguments?: unknown;
  summary?: Array<{ type?: string; text?: string }>;
  content?: Array<{
    type?: string;
    text?: string;
    annotations?: Array<{ type?: string; url?: string; title?: string }>;
  }>;
}

function parseCallArgs(rawArgs: unknown): Record<string, unknown> {
  if (!rawArgs) return {};
  if (typeof rawArgs === "object" && !Array.isArray(rawArgs)) {
    return rawArgs as Record<string, unknown>;
  }
  if (typeof rawArgs === "string") {
    try {
      const parsed = JSON.parse(rawArgs);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return parsed as Record<string, unknown>;
      }
    } catch {
      return {};
    }
  }
  return {};
}

function extractCitationsAndThoughts(
  steps: InteractionStepLike[],
  citationMap: Map<string, CitationItem>,
  trace: TraceStepItem[],
  nowIso: () => string
) {
  for (const step of steps) {
    if (step.type === "thought" && Array.isArray(step.summary)) {
      const summaryText = step.summary
        .filter((c) => c.type === "text" && typeof c.text === "string")
        .map((c) => c.text ?? "")
        .join("")
        .trim();
      if (summaryText) {
        trace.push({
          id: `th-${trace.length + 1}`,
          kind: "thought",
          label: "推理摘要",
          status: "ok",
          detail: summaryText.slice(0, 600),
          timestamp: nowIso(),
        });
      }
    }

    if (step.type === "model_output" && Array.isArray(step.content)) {
      for (const block of step.content) {
        if (block.type === "text" && Array.isArray(block.annotations)) {
          for (const ann of block.annotations) {
            if (ann.type === "url_citation" && ann.url && isSafeHttpUrl(ann.url)) {
              if (!citationMap.has(ann.url)) {
                citationMap.set(ann.url, {
                  url: ann.url,
                  title: sanitizeString(ann.title || ann.url, 120),
                });
              }
            }
          }
        }
      }
    }
  }
}

export async function executeConfirmedStewardAction(
  action: PendingConfirmation
): Promise<string> {
  const payload = action.payload ?? {};
  if (action.actionType === "workspace_overwrite") {
    const rel = String(payload.relativePath ?? "");
    const content = String(payload.content ?? "");
    const res = writeWorkspaceFile(rel, content);
    return `已覆盖写入工作区文件 ./workspace/${res.relativePath}（${res.bytesWritten} 字节）。`;
  }
  if (action.actionType === "workspace_delete") {
    const rel = String(payload.relativePath ?? "");
    const res = deleteWorkspaceFile(rel);
    return res.deleted
      ? `已删除工作区文件 ./workspace/${res.relativePath}。`
      : `文件 ./workspace/${res.relativePath} 不存在，无需删除。`;
  }
  if (action.actionType === "external_api_write") {
    const url = String(payload.url ?? "");
    const method = String(payload.method ?? "POST") as "POST" | "PUT" | "PATCH" | "DELETE";
    const headers =
      payload.headers && typeof payload.headers === "object"
        ? (payload.headers as Record<string, string>)
        : undefined;
    const body = payload.body;
    const apiRes = await callExternalApi({
      url,
      method,
      headers,
      body,
      sideEffect: "write",
      allowAutoRetry: false,
      idempotencyContext: {
        sessionId: action.sessionId,
        workflowId: "confirmed-action",
        taskId: action.id,
        toolName: String(payload.toolName ?? "external_api"),
        args: { url, method, body: body ?? null },
        userConfirmedUncertainRetry: true,
      },
    });
    if (!apiRes.ok) {
      throw new Error(apiRes.error || `HTTP ${apiRes.status} ${apiRes.statusText}`);
    }
    return `外部 API 写操作成功（HTTP ${apiRes.status}）：${JSON.stringify(apiRes.data).slice(0, 600)}`;
  }
  if (action.actionType === "desktop_gui_action") {
    const res = await executeDesktopGuiAction(payload as unknown as DesktopGuiActionInput);
    if (!res.ok) {
      throw new Error(res.error || "桌面操作失败");
    }
    return res.message || "桌面操作已执行。";
  }
  throw new Error(`不支持的待确认操作类型：${String(action.actionType)}`);
}

export function resolveAuthorizedAgentTools(
  agentId: AgentId | string | undefined,
  clientToggles?: OrchestratorRequest["toolToggles"],
  externalTools?: ExternalToolConfig[]
) {
  const agent = getAgentById(agentId);
  // Security: Client tool toggles can only DISABLE authorized tools, NEVER escalate privileges
  const enableSearch = Boolean(agent.defaultTools.search && (clientToggles?.search ?? true));
  const enableCodeExecution = Boolean(
    agent.defaultTools.codeExecution && (clientToggles?.codeExecution ?? true)
  );
  const enableMemoryTools = Boolean(agent.defaultTools.memory && (clientToggles?.memory ?? true));
  const enableExternalApis = Boolean(
    agent.defaultTools.externalApis && (clientToggles?.externalApis ?? true)
  );
  const enableWorkspace = Boolean(agent.defaultTools.workspace && (clientToggles?.workspace ?? true));
  const enableWebReader = Boolean(agent.defaultTools.webReader && (clientToggles?.webReader ?? true));
  const enableScheduler = Boolean(agent.defaultTools.scheduler && (clientToggles?.scheduler ?? true));
  const enableEvolution = Boolean(agent.defaultTools.evolution && (clientToggles?.evolution ?? true));
  const enableDesktop = Boolean(agent.defaultTools.desktop && (clientToggles?.desktop ?? true));

  const built = buildBuiltinTools({
    enableSearch,
    enableCodeExecution,
    enableMemoryTools,
    enableWorkspace,
    enableWebReader,
    enableScheduler,
    enableEvolution,
    enableDesktop,
    externalTools: enableExternalApis ? externalTools : [],
  });

  return {
    agent,
    enableSearch,
    enableCodeExecution,
    enableMemoryTools,
    enableExternalApis,
    enableWorkspace,
    enableWebReader,
    enableScheduler,
    enableEvolution,
    enableDesktop,
    ...built,
  };
}

export async function runOrchestrator(req: OrchestratorRequest): Promise<OrchestratorResponse> {
  const startedAt = Date.now();
  const prompt = sanitizeString(req.prompt, 8000);
  if (!prompt) {
    const err = new Error("请输入有效指令。");
    (err as Error & { statusCode?: number }).statusCode = 400;
    throw err;
  }

  if (req.signal?.aborted) {
    throw createAbortError();
  }

  const requestedModelRef = parseModelRef(req.model);
  let activeModel = requestedModelRef.id;
  let fallbackUsed = false;
  let fallbackReason: string | undefined;
  const memories = Array.isArray(req.memories) ? req.memories : [];
  const history = Array.isArray(req.history) ? req.history : [];

  const {
    agent,
    enableCodeExecution,
    enableMemoryTools,
    enableExternalApis,
    enableWorkspace,
    enableWebReader,
    enableScheduler,
    enableEvolution,
    enableDesktop,
    tools,
    externalToolMap,
  } = resolveAuthorizedAgentTools(req.agentId, req.toolToggles, req.externalTools);

  const externalSummary =
    externalToolMap.size > 0
      ? `【已注册且启用的外部 API 工具】\n${Array.from(externalToolMap.entries())
          .map(([fnName, cfg]) => {
            const pol = resolveExternalToolPolicy(cfg);
            return `- ${fnName}（${cfg.name}）：${pol.method} [${pol.sideEffect}] ${cfg.url}`;
          })
          .join("\n")}`
      : "【已注册且启用的外部 API 工具】暂无。";

  const evolutionContext = enableEvolution ? retrieveRelevantEvolutionContext(prompt) : "";

  const systemInstruction = [
    agent.systemInstruction,
    formatAuthorizedMemoryContext(memories),
    evolutionContext,
    externalSummary,
    formatHistoryContext(history),
  ]
    .filter(Boolean)
    .join("\n\n");

  const trace: TraceStepItem[] = [];
  const citationMap = new Map<string, CitationItem>();
  const memoryProposals: MemoryProposal[] = [];
  const pendingConfirmations: PendingConfirmation[] = [];
  const sideEffects: SideEffectExecutionTrace[] = req.sideEffectLog ?? [];
  const confirmedKeys = new Set(req.executionContext?.confirmedIdempotencyKeys ?? []);
  const sessionId = req.executionContext?.sessionId?.trim() || "";
  const nowIso = () => new Date().toISOString();

  const mediaBlocks = Array.isArray(req.mediaBlocks) ? req.mediaBlocks : [];
  const initialUserContent: Array<Record<string, unknown>> = [
    ...mediaBlocks.map((m) => ({
      type: m.type,
      mime_type: m.mime_type,
      data: m.data,
    })),
    { type: "text", text: prompt },
  ];

  // Replay steps statelessly with store: false to avoid retaining prompts server-side
  const accumulatedSteps: unknown[] = [
    {
      type: "user_input",
      content: initialUserContent,
    },
  ];

  let finalOutputText = "";

  for (let round = 0; round < MAX_TOOL_ROUNDS; round += 1) {
    if (req.signal?.aborted) {
      throw createAbortError();
    }

    const roundInput =
      round === 0
        ? mediaBlocks.length > 0
          ? initialUserContent
          : prompt
        : (accumulatedSteps as never);

    const genResult = await generateWithFallback({
      model: activeModel,
      fallbackConfig: req.fallbackConfig,
      input: roundInput,
      system_instruction: systemInstruction,
      tools: tools.length > 0 ? (tools as unknown[]) : undefined,
      signal: req.signal,
      isScheduled: req.executionContext?.isScheduled,
      maxGeminiRetries: 2,
      geminiClientOverride: req.geminiClientOverride,
      ollamaCallerOverride: req.ollamaCallerOverride,
      openAiCompatCallerOverride: req.openAiCompatCallerOverride,
    });
    const interaction = genResult.interaction;
    if (genResult.fallbackUsed) {
      fallbackUsed = true;
      fallbackReason = genResult.fallbackReason;
      activeModel = genResult.usedModel;
      trace.push({
        id: `fb-${trace.length + 1}`,
        kind: "thought",
        label: `模型自动降级切换至 ${genResult.usedModel}`,
        status: "ok",
        detail: genResult.fallbackReason ?? "主模型触发额度限制或暂不可用，已切换至备用模型。",
        timestamp: nowIso(),
      });
    } else {
      activeModel = genResult.usedModel;
    }
    const steps = ((interaction.steps ?? []) as unknown) as InteractionStepLike[];

    extractCitationsAndThoughts(steps, citationMap, trace, nowIso);

    if (typeof interaction.output_text === "string" && interaction.output_text.trim().length > 0) {
      finalOutputText = interaction.output_text.trim();
    }

    const functionCalls = steps.filter(
      (s) => s.type === "function_call" && typeof s.name === "string" && typeof s.id === "string"
    );

    if (functionCalls.length === 0) {
      break;
    }

    // Preserve prior model steps for stateless continuation
    for (const s of steps) {
      accumulatedSteps.push(s);
    }

    for (const call of functionCalls) {
      if (req.signal?.aborted) {
        throw createAbortError();
      }

      const fnName = call.name ?? "";
      const callId = call.id ?? "";
      const args = parseCallArgs(call.arguments);

      trace.push({
        id: `tc-${trace.length + 1}`,
        kind: "tool_call",
        label: `调用工具：${fnName}`,
        status: "ok",
        detail: JSON.stringify(args).slice(0, 600),
        timestamp: nowIso(),
      });

      let resultPayload: Record<string, unknown>;
      const t0 = Date.now();

      if (fnName === "execute_javascript") {
        if (!enableCodeExecution) {
          resultPayload = {
            success: false,
            error: `权限越权拦截：当前 Agent [${agent.name}] 无权执行 JavaScript 沙箱代码。`,
          };
          trace.push({
            id: `tr-${trace.length + 1}`,
            kind: "tool_result",
            label: "沙箱权限校验拦截",
            status: "error",
            durationMs: Date.now() - t0,
            detail: "未授权代码执行调用已被系统安全机制拦截。",
            timestamp: nowIso(),
          });
        } else {
          const code = typeof args.code === "string" ? args.code : "";
          const execResult = await executeInSandbox(code, req.signal);
          resultPayload = execResult as unknown as Record<string, unknown>;
          trace.push({
            id: `tr-${trace.length + 1}`,
            kind: "tool_result",
            label: execResult.success ? "JS 沙箱执行成功" : "JS 沙箱执行出错",
            status: execResult.success ? "ok" : "error",
            durationMs: execResult.durationMs,
            detail: execResult.success
              ? [
                  execResult.stdout.length ? `stdout:\n${execResult.stdout.join("\n")}` : "",
                  `return: ${execResult.returnValue}`,
                ]
                  .filter(Boolean)
                  .join("\n")
              : execResult.error ?? "未知执行错误",
            timestamp: nowIso(),
          });
        }
      } else if (fnName === "search_long_term_memory") {
        if (!enableMemoryTools) {
          resultPayload = { count: 0, matches: [], error: "权限越权拦截：当前 Agent 无权检索长期记忆。" };
          trace.push({
            id: `tr-${trace.length + 1}`,
            kind: "tool_result",
            label: "记忆权限校验拦截",
            status: "error",
            durationMs: Date.now() - t0,
            detail: "未授权记忆检索调用已被系统安全机制拦截。",
            timestamp: nowIso(),
          });
        } else {
          const query = typeof args.query === "string" ? args.query : "";
          const category = typeof args.category === "string" ? args.category : "all";
          const hits = searchMemories(memories, query, category);
          resultPayload = { count: hits.length, matches: hits };
          trace.push({
            id: `tr-${trace.length + 1}`,
            kind: "tool_result",
            label: `记忆检索完成（命中 ${hits.length} 条）`,
            status: "ok",
            durationMs: Date.now() - t0,
            detail: hits.length > 0 ? hits.map((h) => h.title).join("、") : "未命中已授权记忆",
            timestamp: nowIso(),
          });
        }
      } else if (fnName === "propose_memory_save") {
        if (!enableMemoryTools) {
          resultPayload = { status: "rejected", message: "权限越权拦截：当前 Agent 无权发起记忆提议。" };
          trace.push({
            id: `tr-${trace.length + 1}`,
            kind: "tool_result",
            label: "记忆提议权限拦截",
            status: "error",
            durationMs: Date.now() - t0,
            detail: "未授权记忆提议已被系统安全机制拦截。",
            timestamp: nowIso(),
          });
        } else {
          const rawCategory = String(args.category ?? "knowledge");
          const category: MemoryProposal["category"] =
            rawCategory === "project" || rawCategory === "progress" ? rawCategory : "knowledge";
          const proposal: MemoryProposal = {
            id: `mem-prop-${Date.now()}-${memoryProposals.length + 1}`,
            title: sanitizeString(args.title || "未命名记忆提议", 80),
            category,
            content: sanitizeString(args.content || "", 2000),
            tags: Array.isArray(args.tags)
              ? args.tags
                  .map((t) => sanitizeString(t, 20))
                  .filter(Boolean)
                  .slice(0, 4)
              : [],
            reason: sanitizeString(args.reason || "与当前任务高度相关", 240),
          };
          if (proposal.content) {
            memoryProposals.push(proposal);
            resultPayload = {
              status: "pending_user_authorization",
              message: "已生成记忆保存提议，等待用户在界面明确点击授权后写入。",
              proposalId: proposal.id,
            };
            trace.push({
              id: `mp-${trace.length + 1}`,
              kind: "memory_proposal",
              label: `已发起记忆授权提议：${proposal.title}`,
              status: "pending",
              detail: proposal.reason,
              timestamp: nowIso(),
            });
          } else {
            resultPayload = { status: "rejected", message: "提议内容为空，未生成提议。" };
          }
        }
      } else if (externalToolMap.has(fnName)) {
        if (!enableExternalApis) {
          resultPayload = { ok: false, error: "权限越权拦截：当前 Agent 无权调用外部 API。" };
          trace.push({
            id: `tr-${trace.length + 1}`,
            kind: "tool_result",
            label: "外部 API 权限拦截",
            status: "error",
            durationMs: Date.now() - t0,
            detail: "未授权外部接口调用已被系统安全机制拦截。",
            timestamp: nowIso(),
          });
        } else {
          const extConfig = externalToolMap.get(fnName)!;
          const policy = resolveExternalToolPolicy(extConfig);
          let targetUrl = extConfig.url;
          if (policy.method === "GET" && args.queryParams && typeof args.queryParams === "object") {
            try {
              const urlObj = new URL(targetUrl);
              for (const [k, v] of Object.entries(args.queryParams as Record<string, unknown>)) {
                if (k && v !== undefined && v !== null) {
                  urlObj.searchParams.set(k, String(v).slice(0, 200));
                }
              }
              targetUrl = urlObj.toString();
            } catch {
              // Keep base URL if invalid queryParams construction
            }
          }
          const isWriteMethod = policy.sideEffect === "write";
          const bodyPayload = isWriteMethod ? args.jsonBody : undefined;
          const highRiskCommitmentReason = isWriteMethod
            ? detectHighRiskCommitment({
                url: targetUrl,
                toolName: fnName,
                description: extConfig.description,
                body: bodyPayload,
              })
            : null;

          if (
            isWriteMethod &&
            (req.executionContext?.requireWriteConfirmation || highRiskCommitmentReason)
          ) {
            if (!sessionId) {
              const msg = "IDEMPOTENCY_CONTEXT_INVALID: 外部写操作缺少有效的 sessionId，已拒绝创建待确认请求或执行。";
              resultPayload = {
                ok: false,
                status: 400,
                error: msg,
                code: "IDEMPOTENCY_CONTEXT_INVALID",
              };
              trace.push({
                id: `tr-${trace.length + 1}`,
                kind: "tool_result",
                label: `外部 API 写操作因缺少 sessionId 被拦截`,
                status: "error",
                durationMs: Date.now() - t0,
                detail: msg,
                timestamp: nowIso(),
              });
              break;
            }
            const warningPrefix = highRiskCommitmentReason
              ? `【高危资金/签约/法律承诺拦截：${highRiskCommitmentReason}，必须人工明确授权】`
              : "";
            const pending = enqueuePendingConfirmation({
              sessionId,
              actionType: "external_api_write",
              summary: `${warningPrefix}向外部 API「${extConfig.name}」发送 ${policy.method} 写请求：${targetUrl}`,
              payload: {
                toolName: fnName,
                url: targetUrl,
                method: policy.method,
                headers: extConfig.headers,
                body: bodyPayload ?? null,
              },
            });
            pendingConfirmations.push(pending);
            resultPayload = {
              ok: false,
              requiresConfirmation: true,
              confirmationId: pending.id,
              message: formatConfirmationPrompt(pending),
            };
            trace.push({
              id: `tr-${trace.length + 1}`,
              kind: "tool_result",
              label: `外部 API 写操作等待二次确认（${pending.id}）`,
              status: "pending",
              durationMs: Date.now() - t0,
              detail: pending.summary,
              timestamp: nowIso(),
            });
          } else {
            const logicalArgs = {
              queryParams: policy.method === "GET" ? (args.queryParams ?? null) : null,
              jsonBody: bodyPayload ?? null,
            };

            let writeScope:
              | { sessionId: string; workflowId: string; taskId: string; toolName: string }
              | null = null;
            let expectedIdempotencyKey = "";
            if (isWriteMethod) {
              try {
                writeScope = assertValidIdempotencyScope({
                  sessionId,
                  workflowId: req.executionContext?.workflowId,
                  taskId: req.executionContext?.taskId,
                  toolName: fnName,
                });
                expectedIdempotencyKey = generateIdempotencyKey({
                  sessionId: writeScope.sessionId,
                  workflowId: writeScope.workflowId,
                  taskId: writeScope.taskId,
                  toolName: writeScope.toolName,
                  method: policy.method,
                  url: targetUrl,
                  args: logicalArgs,
                });
              } catch (scopeErr) {
                const msg =
                  scopeErr instanceof Error
                    ? scopeErr.message
                    : "外部写操作缺少合法的 sessionId/workflowId/taskId/toolName，已拒绝执行。";
                resultPayload = {
                  ok: false,
                  status: 400,
                  error: msg,
                  code: "IDEMPOTENCY_CONTEXT_INVALID",
                };
                trace.push({
                  id: `tr-${trace.length + 1}`,
                  kind: "tool_result",
                  label: `外部 API 写操作因幂等上下文无效被拦截`,
                  status: "error",
                  durationMs: Date.now() - t0,
                  detail: msg,
                  timestamp: nowIso(),
                });
                break;
              }
            }

            const apiRes = await callExternalApi(
              {
                url: targetUrl,
                method: policy.method,
                headers: extConfig.headers,
                body: bodyPayload,
                sideEffect: policy.sideEffect,
                allowAutoRetry: policy.allowAutoRetry,
                ...(writeScope
                  ? {
                      idempotencyContext: {
                        sessionId: writeScope.sessionId,
                        workflowId: writeScope.workflowId,
                        taskId: writeScope.taskId,
                        toolName: writeScope.toolName,
                        args: logicalArgs,
                        userConfirmedUncertainRetry: Boolean(
                          expectedIdempotencyKey && confirmedKeys.has(expectedIdempotencyKey)
                        ),
                        ledger: req.executionContext?.ledger,
                      },
                    }
                  : {}),
              },
              req.signal,
              req.externalApiDispatcher
            );

            if (isWriteMethod && apiRes.idempotencyKey && apiRes.ledgerStatus) {
              sideEffects.push({
                toolName: fnName,
                method: policy.method,
                sideEffect: "write",
                idempotencyKey: apiRes.idempotencyKey,
                status: apiRes.ledgerStatus,
                replayedFromCache: apiRes.replayedFromCache,
                requiresUserConfirmation: apiRes.requiresUserConfirmation,
                timestamp: nowIso(),
              });
            }

            resultPayload = {
              ok: apiRes.ok,
              status: apiRes.status,
              statusText: apiRes.statusText,
              truncated: apiRes.truncated,
              data: apiRes.data,
              error: apiRes.error,
              sideEffect: apiRes.sideEffect,
              idempotencyKey: apiRes.idempotencyKey,
              ledgerStatus: apiRes.ledgerStatus,
              replayedFromCache: apiRes.replayedFromCache,
              requiresUserConfirmation: apiRes.requiresUserConfirmation,
            };
            trace.push({
              id: `tr-${trace.length + 1}`,
              kind: "tool_result",
              label: apiRes.ok
                ? `外部 API ${extConfig.name} 返回 ${apiRes.status}${apiRes.replayedFromCache ? "（幂等缓存命中）" : ""}`
                : `外部 API ${extConfig.name} 调用失败`,
              status: apiRes.ok ? "ok" : "error",
              durationMs: apiRes.durationMs,
              detail: apiRes.error
                ? apiRes.error
                : JSON.stringify(apiRes.data).slice(0, 500),
              timestamp: nowIso(),
            });
          }
        }
      } else if (fnName === "list_workspace_files") {
        if (!enableWorkspace) {
          resultPayload = { ok: false, error: `权限越权拦截：当前 Agent [${agent.name}] 无权访问本地工作区。` };
          trace.push({ id: `tr-${trace.length + 1}`, kind: "tool_result", label: "工作区权限拦截", status: "error", durationMs: Date.now() - t0, detail: "未授权工作区调用已拦截。", timestamp: nowIso() });
        } else {
          try {
            resultPayload = listWorkspaceFiles(typeof args.subPath === "string" ? args.subPath : ".") as unknown as Record<string, unknown>;
            trace.push({ id: `tr-${trace.length + 1}`, kind: "tool_result", label: "工作区目录读取完成", status: "ok", durationMs: Date.now() - t0, detail: `条目数: ${(resultPayload.entries as unknown[] | undefined)?.length ?? 0}`, timestamp: nowIso() });
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            resultPayload = { ok: false, error: msg };
            trace.push({ id: `tr-${trace.length + 1}`, kind: "tool_result", label: "工作区目录读取被拦截/失败", status: "error", durationMs: Date.now() - t0, detail: msg, timestamp: nowIso() });
          }
        }
      } else if (fnName === "read_workspace_file") {
        if (!enableWorkspace) {
          resultPayload = { ok: false, error: `权限越权拦截：当前 Agent [${agent.name}] 无权读取本地工作区。` };
          trace.push({ id: `tr-${trace.length + 1}`, kind: "tool_result", label: "工作区读取权限拦截", status: "error", durationMs: Date.now() - t0, detail: "未授权工作区读取已拦截。", timestamp: nowIso() });
        } else {
          try {
            resultPayload = readWorkspaceFile(String(args.relativePath ?? "")) as unknown as Record<string, unknown>;
            trace.push({ id: `tr-${trace.length + 1}`, kind: "tool_result", label: `读取工作区文件：${String(resultPayload.relativePath)}`, status: "ok", durationMs: Date.now() - t0, detail: `${String(resultPayload.size)} 字节`, timestamp: nowIso() });
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            resultPayload = { ok: false, error: msg };
            trace.push({ id: `tr-${trace.length + 1}`, kind: "tool_result", label: "工作区文件读取被拦截/失败", status: "error", durationMs: Date.now() - t0, detail: msg, timestamp: nowIso() });
          }
        }
      } else if (fnName === "write_workspace_file") {
        if (!enableWorkspace) {
          resultPayload = { ok: false, error: `权限越权拦截：当前 Agent [${agent.name}] 无权写入本地工作区。` };
          trace.push({ id: `tr-${trace.length + 1}`, kind: "tool_result", label: "工作区写入权限拦截", status: "error", durationMs: Date.now() - t0, detail: "未授权工作区写入已拦截。", timestamp: nowIso() });
        } else {
          try {
            const rel = String(args.relativePath ?? "");
            const content = String(args.content ?? "");
            if (workspaceFileExists(rel)) {
              const pending = enqueuePendingConfirmation({
                sessionId,
                actionType: "workspace_overwrite",
                summary: `覆盖写入已存在的工作区文件：./workspace/${rel}（新内容 ${Buffer.byteLength(content, "utf8")} 字节）`,
                payload: { relativePath: rel, content },
              });
              pendingConfirmations.push(pending);
              resultPayload = {
                ok: false,
                requiresConfirmation: true,
                confirmationId: pending.id,
                message: formatConfirmationPrompt(pending),
              };
              trace.push({ id: `tr-${trace.length + 1}`, kind: "tool_result", label: `覆盖文件等待二次确认（${pending.id}）`, status: "pending", durationMs: Date.now() - t0, detail: pending.summary, timestamp: nowIso() });
            } else {
              resultPayload = writeWorkspaceFile(rel, content) as unknown as Record<string, unknown>;
              trace.push({ id: `tr-${trace.length + 1}`, kind: "tool_result", label: `写入工作区新文件：${String(resultPayload.relativePath)}`, status: "ok", durationMs: Date.now() - t0, detail: `${String(resultPayload.bytesWritten)} 字节`, timestamp: nowIso() });
            }
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            resultPayload = { ok: false, error: msg };
            trace.push({ id: `tr-${trace.length + 1}`, kind: "tool_result", label: "工作区文件写入被拦截/失败", status: "error", durationMs: Date.now() - t0, detail: msg, timestamp: nowIso() });
          }
        }
      } else if (fnName === "delete_workspace_file") {
        if (!enableWorkspace) {
          resultPayload = { ok: false, error: `权限越权拦截：当前 Agent [${agent.name}] 无权删除本地工作区文件。` };
          trace.push({ id: `tr-${trace.length + 1}`, kind: "tool_result", label: "工作区删除权限拦截", status: "error", durationMs: Date.now() - t0, detail: "未授权删除调用已拦截。", timestamp: nowIso() });
        } else {
          const rel = String(args.relativePath ?? "");
          const pending = enqueuePendingConfirmation({
            sessionId,
            actionType: "workspace_delete",
            summary: `删除工作区文件：./workspace/${rel}`,
            payload: { relativePath: rel },
          });
          pendingConfirmations.push(pending);
          resultPayload = {
            ok: false,
            requiresConfirmation: true,
            confirmationId: pending.id,
            message: formatConfirmationPrompt(pending),
          };
          trace.push({ id: `tr-${trace.length + 1}`, kind: "tool_result", label: `删除文件等待二次确认（${pending.id}）`, status: "pending", durationMs: Date.now() - t0, detail: pending.summary, timestamp: nowIso() });
        }
      } else if (fnName === "read_webpage_article") {
        if (!enableWebReader) {
          resultPayload = { ok: false, error: `权限越权拦截：当前 Agent [${agent.name}] 无权读取外部网页正文。` };
          trace.push({ id: `tr-${trace.length + 1}`, kind: "tool_result", label: "网页提取权限拦截", status: "error", durationMs: Date.now() - t0, detail: "未授权网页提取已拦截。", timestamp: nowIso() });
        } else {
          const art = await readWebpageArticle(String(args.url ?? ""), {
            maxChars: typeof args.maxChars === "number" ? args.maxChars : undefined,
            signal: req.signal,
            dispatcher: req.externalApiDispatcher,
          });
          resultPayload = art as unknown as Record<string, unknown>;
          trace.push({ id: `tr-${trace.length + 1}`, kind: "tool_result", label: art.ok ? `已提取网页正文（${art.charCount} 字）` : "网页正文提取失败", status: art.ok ? "ok" : "error", durationMs: art.durationMs, detail: art.ok ? (art.title || art.url) : (art.error ?? ""), timestamp: nowIso() });
        }
      } else if (fnName === "scan_earning_opportunities") {
        if (!enableWebReader) {
          resultPayload = { ok: false, error: `权限越权拦截：当前 Agent [${agent.name}] 无权扫描外部赚钱机会。` };
          trace.push({ id: `tr-${trace.length + 1}`, kind: "tool_result", label: "机会扫描权限拦截", status: "error", durationMs: Date.now() - t0, detail: "未授权机会扫描已拦截。", timestamp: nowIso() });
        } else {
          const scanReport = await scanAndEvaluateOpportunities({
            query: typeof args.query === "string" ? args.query : "",
            verifyLiveUrls: args.verifyLiveUrls !== false,
            signal: req.signal,
            dispatcher: req.externalApiDispatcher,
          });
          if (req.executionContext?.sessionId) {
            try {
              saveStoredOpportunitiesForOwner(
                req.executionContext.sessionId,
                scanReport.items.map((item) => ({
                  ...item.opportunity,
                  discovery: item.discovery,
                  credibility: item.credibility,
                }))
              );
            } catch {
              // Non-fatal if caller sessionId is synthetic in unit test
            }
          }
          resultPayload = scanReport as unknown as Record<string, unknown>;
          trace.push({
            id: `tr-${trace.length + 1}`,
            kind: "tool_result",
            label: `完成 RM 0 机会扫描（发现 ${scanReport.totalDiscovered} 条 / 可审 ${scanReport.acceptedForReviewCount} 条）`,
            status: "ok",
            durationMs: Date.now() - t0,
            detail: `可达链接 ${scanReport.verifiedReachableCount} 条，拦截 ${scanReport.rejectedCount} 条`,
            timestamp: nowIso(),
          });
        }
      } else if (fnName === "verify_opportunity_source") {
        if (!enableWebReader) {
          resultPayload = { ok: false, error: `权限越权拦截：当前 Agent [${agent.name}] 无权核验外部机会链接。` };
          trace.push({ id: `tr-${trace.length + 1}`, kind: "tool_result", label: "机会核验权限拦截", status: "error", durationMs: Date.now() - t0, detail: "未授权机会核验已拦截。", timestamp: nowIso() });
        } else {
          const cred = await verifyOpportunitySource({
            sourceUrl: String(args.sourceUrl ?? ""),
            title: typeof args.title === "string" ? args.title : undefined,
            signal: req.signal,
            dispatcher: req.externalApiDispatcher,
          });
          resultPayload = cred as unknown as Record<string, unknown>;
          trace.push({
            id: `tr-${trace.length + 1}`,
            kind: "tool_result",
            label: cred.sourceReachable ? "机会来源链接核验可达" : "机会来源链接不可达或受限",
            status: cred.sourceReachable ? "ok" : "error",
            durationMs: Date.now() - t0,
            detail: cred.evidenceSummary,
            timestamp: nowIso(),
          });
        }
      } else if (fnName === "create_scheduled_task") {
        if (!enableScheduler) {
          resultPayload = { ok: false, error: `权限越权拦截：当前 Agent [${agent.name}] 无权创建定时任务。` };
          trace.push({ id: `tr-${trace.length + 1}`, kind: "tool_result", label: "定时任务权限拦截", status: "error", durationMs: Date.now() - t0, detail: "未授权定时任务创建已拦截。", timestamp: nowIso() });
        } else {
          const ownerSessionId = req.executionContext?.sessionId?.trim() || "";
          if (!ownerSessionId) {
            resultPayload = { ok: false, error: "缺少可信会话身份（sessionId），禁止创建无归属定时任务。" };
            trace.push({ id: `tr-${trace.length + 1}`, kind: "tool_result", label: "定时任务归属校验失败", status: "error", durationMs: Date.now() - t0, detail: "缺少 ownerSessionId", timestamp: nowIso() });
          } else {
            try {
              const task = createScheduledTaskForOwner({
                ownerSessionId,
                name: String(args.name ?? ""),
                prompt: String(args.prompt ?? ""),
                intervalMinutes: typeof args.intervalMinutes === "number" ? args.intervalMinutes : undefined,
                dailyTime: typeof args.dailyTime === "string" ? args.dailyTime : undefined,
              });
              resultPayload = { ok: true, task };
              trace.push({ id: `tr-${trace.length + 1}`, kind: "tool_result", label: `已创建定时任务：${task.name}`, status: "ok", durationMs: Date.now() - t0, detail: `ID: ${task.id} · 下次执行: ${task.nextRunAt}`, timestamp: nowIso() });
            } catch (err) {
              const msg = err instanceof Error ? err.message : String(err);
              resultPayload = { ok: false, error: msg };
              trace.push({ id: `tr-${trace.length + 1}`, kind: "tool_result", label: "创建定时任务失败", status: "error", durationMs: Date.now() - t0, detail: msg, timestamp: nowIso() });
            }
          }
        }
      } else if (fnName === "list_scheduled_tasks") {
        if (!enableScheduler) {
          resultPayload = { ok: false, error: `权限越权拦截：当前 Agent [${agent.name}] 无权查看定时任务。` };
        } else {
          const ownerSessionId = req.executionContext?.sessionId?.trim() || "";
          if (!ownerSessionId) {
            resultPayload = { ok: false, error: "缺少可信会话身份（sessionId），禁止查看定时任务。" };
          } else {
            const tasks = listScheduledTasksForOwner(ownerSessionId);
            resultPayload = { ok: true, count: tasks.length, tasks };
            trace.push({ id: `tr-${trace.length + 1}`, kind: "tool_result", label: `已查询定时任务（${tasks.length} 项）`, status: "ok", durationMs: Date.now() - t0, detail: tasks.map((t) => t.name).join("、").slice(0, 300), timestamp: nowIso() });
          }
        }
      } else if (fnName === "delete_scheduled_task") {
        if (!enableScheduler) {
          resultPayload = { ok: false, error: `权限越权拦截：当前 Agent [${agent.name}] 无权删除定时任务。` };
        } else {
          const ownerSessionId = req.executionContext?.sessionId?.trim() || "";
          if (!ownerSessionId) {
            resultPayload = { ok: false, error: "缺少可信会话身份（sessionId），禁止删除定时任务。" };
          } else {
            const deleted = deleteScheduledTaskForOwner(String(args.taskId ?? ""), ownerSessionId);
            resultPayload = { ok: deleted, taskId: String(args.taskId ?? ""), message: deleted ? "已删除定时任务。" : "未找到当前会话下的指定任务 ID。" };
            trace.push({ id: `tr-${trace.length + 1}`, kind: "tool_result", label: deleted ? "已删除定时任务" : "定时任务不存在", status: deleted ? "ok" : "error", durationMs: Date.now() - t0, detail: String(args.taskId ?? ""), timestamp: nowIso() });
          }
        }
      } else if (fnName === "save_skill_playbook") {
        if (!enableEvolution) {
          resultPayload = { ok: false, error: `权限越权拦截：当前 Agent [${agent.name}] 无权写入技能进化库。` };
        } else {
          try {
            const saved = saveSkillPlaybook({
              slug: String(args.slug ?? ""),
              title: String(args.title ?? ""),
              description: typeof args.description === "string" ? args.description : undefined,
              instructions: String(args.instructions ?? ""),
            });
            resultPayload = { ok: true, skill: saved };
            trace.push({ id: `tr-${trace.length + 1}`, kind: "tool_result", label: `已沉淀技能手册：${saved.slug}`, status: "ok", durationMs: Date.now() - t0, detail: `./workspace/${saved.relativePath}`, timestamp: nowIso() });
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            resultPayload = { ok: false, error: msg };
            trace.push({ id: `tr-${trace.length + 1}`, kind: "tool_result", label: "技能手册保存失败", status: "error", durationMs: Date.now() - t0, detail: msg, timestamp: nowIso() });
          }
        }
      } else if (fnName === "record_lesson") {
        if (!enableEvolution) {
          resultPayload = { ok: false, error: `权限越权拦截：当前 Agent [${agent.name}] 无权写入反思经验库。` };
        } else {
          try {
            const saved = recordLesson({
              title: String(args.title ?? ""),
              lesson: String(args.lesson ?? ""),
              tags: Array.isArray(args.tags) ? args.tags.map(String) : undefined,
            });
            resultPayload = { ok: true, lesson: saved };
            trace.push({ id: `tr-${trace.length + 1}`, kind: "tool_result", label: `已记录避坑经验：${saved.title}`, status: "ok", durationMs: Date.now() - t0, detail: saved.id, timestamp: nowIso() });
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            resultPayload = { ok: false, error: msg };
            trace.push({ id: `tr-${trace.length + 1}`, kind: "tool_result", label: "经验记录失败", status: "error", durationMs: Date.now() - t0, detail: msg, timestamp: nowIso() });
          }
        }
      } else if (fnName === "open_browser_url") {
        if (!enableDesktop) {
          resultPayload = { ok: false, error: `权限越权拦截：当前 Agent [${agent.name}] 无权控制桌面浏览器。` };
        } else {
          const res = await openBrowserUrl(String(args.url ?? ""));
          resultPayload = res as unknown as Record<string, unknown>;
          trace.push({ id: `tr-${trace.length + 1}`, kind: "tool_result", label: res.ok ? "已安全打开系统浏览器" : "浏览器打开被拦截/失败", status: res.ok ? "ok" : "error", durationMs: Date.now() - t0, detail: res.ok ? res.url : (res.error ?? ""), timestamp: nowIso() });
        }
      } else if (fnName === "launch_whitelisted_app") {
        if (!enableDesktop) {
          resultPayload = { ok: false, error: `权限越权拦截：当前 Agent [${agent.name}] 无权启动本地应用。` };
        } else {
          const res = await launchWhitelistedApp(String(args.appId ?? ""));
          resultPayload = res as unknown as Record<string, unknown>;
          trace.push({ id: `tr-${trace.length + 1}`, kind: "tool_result", label: res.ok ? `已启动白名单应用：${res.appName ?? res.appId}` : "应用启动被拦截/失败", status: res.ok ? "ok" : "error", durationMs: Date.now() - t0, detail: res.ok ? (res.message ?? "") : (res.error ?? ""), timestamp: nowIso() });
        }
      } else if (fnName === "capture_desktop_screenshot") {
        if (!enableDesktop) {
          resultPayload = { ok: false, error: `权限越权拦截：当前 Agent [${agent.name}] 无权截取桌面屏幕。` };
        } else {
          const shot = await captureDesktopScreenshot();
          try {
            if (shot.ok && shot.base64) {
              if (req.onScreenshotReady) {
                await req.onScreenshotReady({
                  base64: shot.base64,
                  mimeType: shot.mimeType,
                  sizeBytes: shot.sizeBytes ?? 0,
                });
              }
              resultPayload = {
                ok: true,
                mimeType: shot.mimeType,
                sizeBytes: shot.sizeBytes,
                message: req.onScreenshotReady
                  ? "已完成桌面截屏并推送至当前管理员通道。"
                  : "已完成桌面截屏。",
              };
              trace.push({ id: `tr-${trace.length + 1}`, kind: "tool_result", label: "桌面截屏成功", status: "ok", durationMs: Date.now() - t0, detail: `${shot.sizeBytes ?? 0} 字节`, timestamp: nowIso() });
            } else {
              resultPayload = { ok: false, error: shot.error ?? "截屏失败" };
              trace.push({ id: `tr-${trace.length + 1}`, kind: "tool_result", label: "桌面截屏失败", status: "error", durationMs: Date.now() - t0, detail: shot.error ?? "", timestamp: nowIso() });
            }
          } finally {
            shot.cleanup?.();
          }
        }
      } else if (fnName === "desktop_gui_action") {
        if (!enableDesktop) {
          resultPayload = { ok: false, error: `权限越权拦截：当前 Agent [${agent.name}] 无权执行桌面键鼠操作。` };
        } else if (!isDesktopGuiEnabled()) {
          resultPayload = {
            ok: false,
            error: "桌面鼠标/键盘遥控默认关闭（需设置环境变量 ENABLE_DESKTOP_GUI=true 后方可启用）。",
          };
          trace.push({ id: `tr-${trace.length + 1}`, kind: "tool_result", label: "桌面键鼠遥控未启用", status: "error", durationMs: Date.now() - t0, detail: "ENABLE_DESKTOP_GUI 未开启", timestamp: nowIso() });
        } else {
          const guiPayload: DesktopGuiActionInput = {
            action: String(args.action ?? "") as DesktopGuiActionInput["action"],
            x: typeof args.x === "number" ? args.x : undefined,
            y: typeof args.y === "number" ? args.y : undefined,
            scrollDelta: typeof args.scrollDelta === "number" ? args.scrollDelta : undefined,
            keyCombo: typeof args.keyCombo === "string" ? args.keyCombo : undefined,
            text: typeof args.text === "string" ? args.text : undefined,
          };
          const pending = enqueuePendingConfirmation({
            sessionId,
            actionType: "desktop_gui_action",
            summary: `执行桌面遥控动作：${guiPayload.action} ${JSON.stringify({ x: guiPayload.x, y: guiPayload.y, scrollDelta: guiPayload.scrollDelta, keyCombo: guiPayload.keyCombo, textLen: guiPayload.text?.length })}`,
            payload: guiPayload as unknown as Record<string, unknown>,
          });
          pendingConfirmations.push(pending);
          resultPayload = {
            ok: false,
            requiresConfirmation: true,
            confirmationId: pending.id,
            message: formatConfirmationPrompt(pending),
          };
          trace.push({ id: `tr-${trace.length + 1}`, kind: "tool_result", label: `桌面动作等待二次确认（${pending.id}）`, status: "pending", durationMs: Date.now() - t0, detail: pending.summary, timestamp: nowIso() });
        }
      } else {
        resultPayload = { error: `未注册或未启用的工具：${fnName}` };
        trace.push({
          id: `tr-${trace.length + 1}`,
          kind: "error",
          label: `未知或未授权工具：${fnName}`,
          status: "error",
          detail: "系统已拒绝调用未授权的工具。",
          timestamp: nowIso(),
        });
      }

      accumulatedSteps.push({
        type: "function_result",
        call_id: callId,
        name: fnName,
        result: JSON.stringify(resultPayload),
      });
    }
  }

  if (citationMap.size > 0) {
    trace.unshift({
      id: `sr-${Date.now()}`,
      kind: "search",
      label: `已完成联网检索并获取 ${citationMap.size} 条来源引用`,
      status: "ok",
      detail: Array.from(citationMap.values())
        .map((c) => c.title)
        .join(" / ")
        .slice(0, 400),
      timestamp: nowIso(),
    });
  }

  if (!finalOutputText) {
    finalOutputText =
      "已完成工具调用步骤，但模型未返回额外的总结文本。请展开上方执行轨迹查看真实工具输出，或继续追问。";
  }

  return {
    reply: finalOutputText,
    agentId: agent.id,
    agentName: agent.name,
    model: activeModel,
    usedModel: activeModel,
    requestedModel: requestedModelRef.id,
    fallbackUsed,
    ...(fallbackReason ? { fallbackReason } : {}),
    trace,
    citations: Array.from(citationMap.values()),
    memoryProposals,
    sideEffects,
    ...(pendingConfirmations.length > 0 ? { pendingConfirmations } : {}),
    durationMs: Date.now() - startedAt,
  };
}
