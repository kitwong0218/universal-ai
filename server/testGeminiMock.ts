import { abortableSleep, createAbortError } from "./gemini.ts";
import type { GeminiClientLike } from "./llmProvider.ts";

const DEFAULT_MOCK_DELAY_MS = 160;
const MAX_MOCK_DELAY_MS = 2000;

/**
 * Strictly reads server-side test flag ONLY from process.env.
 * Never reads HTTP headers, query parameters, or request body.
 */
export function isGeminiTestMockEnabled(): boolean {
  return process.env.UNIVERSAL_AI_MOCK_GEMINI === "1";
}

function resolveMockDelayMs(): number {
  const raw = Number(process.env.UNIVERSAL_AI_MOCK_GEMINI_DELAY_MS);
  if (Number.isFinite(raw) && raw >= 0) {
    return Math.min(MAX_MOCK_DELAY_MS, Math.floor(raw));
  }
  return DEFAULT_MOCK_DELAY_MS;
}

function extractPromptText(input: unknown): string {
  if (typeof input === "string") return input;
  if (Array.isArray(input)) {
    return input
      .map((item) => {
        if (!item || typeof item !== "object") return "";
        const rec = item as Record<string, unknown>;
        if (typeof rec.text === "string") return rec.text;
        if (Array.isArray(rec.content)) {
          return rec.content
            .map((c) => (c && typeof c === "object" && typeof (c as Record<string, unknown>).text === "string"
              ? String((c as Record<string, unknown>).text)
              : ""))
            .join("\n");
        }
        return "";
      })
      .filter(Boolean)
      .join("\n");
  }
  return "";
}

function buildJsonMockResponse(schemaProps: Record<string, unknown>): string {
  // 1. Task Planner: decomposeTaskGoal -> { summary, steps }
  if ("steps" in schemaProps) {
    return JSON.stringify({
      summary: "[MOCK_GEMINI] 已生成确定性任务拆解方案。",
      steps: [
        {
          id: "step-1",
          title: "资料核查",
          description: "收集并核查基础事实与参考依据。",
          assignedAgent: "research",
          toolHint: "search",
          dependsOn: [],
        },
        {
          id: "step-2",
          title: "数据验证",
          description: "对关键指标进行计算与校验。",
          assignedAgent: "data",
          toolHint: "code",
          dependsOn: ["step-1"],
        },
        {
          id: "step-3",
          title: "综合结论",
          description: "整合前置输出并给出最终结论。",
          assignedAgent: "orchestrator",
          toolHint: "none",
          dependsOn: ["step-2"],
        },
      ],
    });
  }

  // 2. Collaborative Multi-Agent: decomposeCollaborativeTasks -> { summary, tasks }
  if ("tasks" in schemaProps) {
    return JSON.stringify({
      summary: "[MOCK_GEMINI] 已生成确定性多 Agent 协同 DAG 计划。",
      tasks: [
        {
          taskId: "task-1",
          agentId: "research",
          goal: "执行基础资料检索与事实验证（确定性测试任务）",
          dependsOn: [],
        },
        {
          taskId: "task-2",
          agentId: "data",
          goal: "基于研究结果完成指标汇总（确定性测试任务）",
          dependsOn: ["task-1"],
        },
      ],
    });
  }

  // 3. Collaborative Dynamic Replanning -> { reason, newTasks }
  if ("newTasks" in schemaProps) {
    return JSON.stringify({
      reason: "[MOCK_GEMINI] 当前现有子任务结果完整，无需追加动态任务。",
      newTasks: [],
    });
  }

  // 4. Collaborative Cross-Agent Consistency Verification -> { consistent, conflicts, synthesis }
  if ("consistent" in schemaProps && "conflicts" in schemaProps) {
    return JSON.stringify({
      consistent: true,
      conflicts: [],
      synthesis: "[MOCK_GEMINI] 各 Agent 输出总体一致，未发现跨任务事实冲突。",
    });
  }

  return JSON.stringify({ ok: true, mock: true });
}

/**
 * Creates a deterministic, abort-aware local Gemini client adapter for CI & security testing.
 * Keeps real routing, auth, CSRF, session ownership, tool authorization, and AbortSignal intact.
 */
export function getDeterministicMockGeminiClient(options?: {
  delayMs?: number;
}): GeminiClientLike {
  const delayMs = options?.delayMs ?? resolveMockDelayMs();

  return {
    interactions: {
      create: async (payload: any, opts?: any) => {
        const signal = opts?.signal as AbortSignal | undefined;
        if (signal?.aborted) {
          throw createAbortError();
        }

        if (delayMs > 0) {
          await abortableSleep(delayMs, signal);
        }

        if (signal?.aborted) {
          throw createAbortError();
        }

        const schemaProps =
          payload?.response_format?.mime_type === "application/json" &&
          payload?.response_format?.schema?.properties &&
          typeof payload.response_format.schema.properties === "object"
            ? (payload.response_format.schema.properties as Record<string, unknown>)
            : null;

        if (schemaProps) {
          const jsonText = buildJsonMockResponse(schemaProps);
          return {
            id: "mock-interaction-json",
            status: "completed",
            output_text: jsonText,
            steps: [
              {
                type: "model_output",
                content: [{ type: "text", text: jsonText }],
              },
            ],
          };
        }

        const promptText = extractPromptText(payload?.input);
        const toolsList = Array.isArray(payload?.tools) ? payload.tools : [];
        const hasCodeExecTool = toolsList.some(
          (t: any) => t && typeof t === "object" && t.name === "execute_javascript"
        );

        let replyText = "[MOCK_GEMINI] 1, 2, 3（确定性测试响应：5）";
        if (/NO_CODE_TOOL|execute_javascript/i.test(promptText) && !hasCodeExecTool) {
          replyText = "[MOCK_GEMINI] NO_CODE_TOOL（当前 Agent 未获授代码执行或外部 API 工具权限）";
        }

        return {
          id: "mock-interaction-text",
          status: "completed",
          output_text: replyText,
          steps: [
            {
              type: "model_output",
              content: [{ type: "text", text: replyText }],
            },
          ],
        };
      },
    },
  };
}
