import { createAbortError } from "../gemini.ts";
import { generateWithFallback, type FallbackConfig } from "../llmProvider.ts";
import { sanitizeString } from "../security.ts";
import type { AgentId } from "./registry.ts";
import { runOrchestrator, type MemoryItemPayload, type TraceStepItem, type CitationItem } from "./orchestrator.ts";
import type { ExternalToolConfig } from "../tools/definitions.ts";

export interface PlannedStep {
  id: string;
  title: string;
  description: string;
  assignedAgent: AgentId;
  toolHint: "none" | "search" | "code" | "memory" | "external_api";
  dependsOn: string[];
}

export interface TaskPlanDraft {
  summary: string;
  steps: PlannedStep[];
  model: string;
  usedModel?: string;
  fallbackReason?: string;
}

const VALID_AGENTS = new Set<AgentId>(["orchestrator", "research", "coding", "data", "executor"]);
const VALID_TOOLS = new Set<PlannedStep["toolHint"]>([
  "none",
  "search",
  "code",
  "memory",
  "external_api",
]);

export async function decomposeTaskGoal(params: {
  goal: string;
  model?: string;
  fallbackConfig?: FallbackConfig;
  memories?: MemoryItemPayload[];
  signal?: AbortSignal;
}): Promise<TaskPlanDraft> {
  if (params.signal?.aborted) {
    throw createAbortError();
  }

  const goal = sanitizeString(params.goal, 2000);
  if (!goal) {
    const err = new Error("请填写要拆解的任务目标。");
    (err as Error & { statusCode?: number }).statusCode = 400;
    throw err;
  }

  const authorizedSummary = (params.memories ?? [])
    .filter((m) => m.authorized)
    .slice(0, 6)
    .map((m) => `- ${m.title}: ${m.content.slice(0, 120)}`)
    .join("\n");

  const prompt = [
    `请将以下用户目标拆解为 3 到 6 个清晰、可顺序执行的具体步骤：`,
    `目标：${goal}`,
    authorizedSummary ? `\n已授权项目背景记忆：\n${authorizedSummary}` : "",
    `\n可用的执行 Agent：`,
    `- orchestrator（主协调 Agent：综合分析、任务汇总、决策）`,
    `- research（研究 Agent：联网检索、事实核查、资料综述）`,
    `- coding（编程 Agent：算法设计、JS 沙箱代码验证）`,
    `- data（数据分析 Agent：数值统计、JSON/CSV 计算）`,
    `- executor（执行 Agent：外部 API 扩展调用）`,
  ]
    .filter(Boolean)
    .join("\n");

  const genResult = await generateWithFallback({
    model: params.model,
    fallbackConfig: params.fallbackConfig,
    input: prompt,
    system_instruction:
      "你是 Universal AI 的任务规划器，只返回符合 JSON Schema 的中文结构化执行计划，步骤必须切实可行、粒度适中。",
    response_format: {
      type: "text",
      mime_type: "application/json",
      schema: {
        type: "object",
        properties: {
          summary: {
            type: "string",
            description: "对该任务拆解策略的一句话中文总结。",
          },
          steps: {
            type: "array",
            items: {
              type: "object",
              properties: {
                id: { type: "string", description: "步骤编号，如 step-1" },
                title: { type: "string", description: "简短步骤标题（8-18字）" },
                description: { type: "string", description: "步骤的具体执行内容与验收标准" },
                assignedAgent: {
                  type: "string",
                  description: "orchestrator | research | coding | data | executor",
                },
                toolHint: {
                  type: "string",
                  description: "none | search | code | memory | external_api",
                },
                dependsOn: {
                  type: "array",
                  items: { type: "string" },
                  description: "依赖的前置步骤 id 列表",
                },
              },
              required: ["id", "title", "description", "assignedAgent", "toolHint", "dependsOn"],
            },
          },
        },
        required: ["summary", "steps"],
      },
    },
    signal: params.signal,
    maxGeminiRetries: 2,
  });

  const rawJson = genResult.interaction.output_text?.trim() ?? "{}";
  let parsed: { summary?: string; steps?: Array<Record<string, unknown>> };
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    throw new Error("任务规划模型未返回合法 JSON，请重试。");
  }

  const rawSteps = Array.isArray(parsed.steps) ? parsed.steps.slice(0, 8) : [];
  if (rawSteps.length === 0) {
    throw new Error("任务规划器未能生成有效步骤，请补充更清晰的目标描述。");
  }

  const steps: PlannedStep[] = rawSteps.map((s, idx) => {
    const agentRaw = String(s.assignedAgent ?? "orchestrator") as AgentId;
    const toolRaw = String(s.toolHint ?? "none") as PlannedStep["toolHint"];
    return {
      id: sanitizeString(s.id || `step-${idx + 1}`, 32) || `step-${idx + 1}`,
      title: sanitizeString(s.title || `步骤 ${idx + 1}`, 80),
      description: sanitizeString(s.description || "", 500),
      assignedAgent: VALID_AGENTS.has(agentRaw) ? agentRaw : "orchestrator",
      toolHint: VALID_TOOLS.has(toolRaw) ? toolRaw : "none",
      dependsOn: Array.isArray(s.dependsOn)
        ? s.dependsOn.map((d) => sanitizeString(d, 32)).filter(Boolean)
        : [],
    };
  });

  return {
    summary: sanitizeString(parsed.summary || "已完成目标拆解。", 300),
    steps,
    model: genResult.usedModel,
    usedModel: genResult.usedModel,
    ...(genResult.fallbackReason ? { fallbackReason: genResult.fallbackReason } : {}),
  };
}

export async function executePlanStep(params: {
  goal: string;
  step: PlannedStep;
  previousResults: Array<{ title: string; result: string }>;
  sessionId?: string;
  planId?: string;
  model?: string;
  fallbackConfig?: FallbackConfig;
  memories?: MemoryItemPayload[];
  externalTools?: ExternalToolConfig[];
  requireWriteConfirmation?: boolean;
  signal?: AbortSignal;
}): Promise<{
  output: string;
  agentId: AgentId;
  agentName: string;
  usedModel?: string;
  fallbackReason?: string;
  trace: TraceStepItem[];
  citations: CitationItem[];
  durationMs: number;
}> {
  if (params.signal?.aborted) {
    throw createAbortError();
  }

  const contextLines =
    params.previousResults.length > 0
      ? `\n\n【前置已完成步骤结果】\n${params.previousResults
          .map((item, idx) => `${idx + 1}. ${item.title}\n${item.result.slice(0, 1200)}`)
          .join("\n\n")}`
      : "";

  const prompt = [
    `总体目标：${sanitizeString(params.goal, 1000)}`,
    `当前执行步骤：${params.step.title}`,
    `步骤说明与验收标准：${params.step.description}`,
    contextLines,
    `\n请实际完成该步骤并输出可交付的阶段性结论。如需联网查证或运行代码计算，请直接调用真实工具。`,
  ]
    .filter(Boolean)
    .join("\n");

  const res = await runOrchestrator({
    prompt,
    agentId: params.step.assignedAgent,
    model: params.model,
    fallbackConfig: params.fallbackConfig,
    memories: params.memories,
    externalTools: params.externalTools,
    toolToggles: {
      search: params.step.toolHint === "search" || params.step.assignedAgent === "research",
      codeExecution:
        params.step.toolHint === "code" ||
        params.step.assignedAgent === "coding" ||
        params.step.assignedAgent === "data",
      memory: true,
      externalApis:
        params.step.toolHint === "external_api" || params.step.assignedAgent === "executor",
    },
    signal: params.signal,
    executionContext: {
      sessionId: params.sessionId || "default-session",
      workflowId: params.planId || "planner",
      taskId: params.step.id || "step",
      requireWriteConfirmation: params.requireWriteConfirmation ?? true,
    },
  });

  return {
    output: res.reply,
    agentId: res.agentId,
    agentName: res.agentName,
    usedModel: res.usedModel,
    ...(res.fallbackReason ? { fallbackReason: res.fallbackReason } : {}),
    trace: res.trace,
    citations: res.citations,
    durationMs: res.durationMs,
  };
}
