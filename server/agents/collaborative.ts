import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  abortableSleep,
  createAbortError,
  isAbortLikeError,
} from "../gemini.ts";
import { generateWithFallback, type FallbackConfig } from "../llmProvider.ts";
import { sanitizeString } from "../security.ts";
import { getAgentById, type AgentId } from "./registry.ts";
import { runOrchestrator, type MemoryItemPayload } from "./orchestrator.ts";
import type { ExternalToolConfig } from "../tools/definitions.ts";
import type { ExecutionLedger, SideEffectExecutionTrace } from "../tools/executionLedger.ts";
import type { Dispatcher } from "undici";

export type CollaborativeTaskStatus =
  | "pending"
  | "running"
  | "completed"
  | "failed"
  | "cancelled"
  | "blocked";

export interface TaskEvaluation {
  completeness: "complete" | "partial" | "insufficient_data" | "needs_supplement";
  issues: string[];
  needsDynamicTask: boolean;
  suggestedNextAction?: string;
}

export interface TaskVerification {
  status: "verified" | "unverified" | "disputed";
  notes: string;
  citations?: string[];
  hasCodeExecution?: boolean;
  testsPassed?: boolean;
}

export interface SubAgentTaskRecord {
  taskId: string;
  agentId: AgentId;
  agentName: string;
  goal: string;
  status: CollaborativeTaskStatus;
  dependsOn: string[];
  output?: string;
  error?: string;
  blockedReason?: string;
  durationMs?: number;
  retryCount: number;
  maxRetries: number;
  isDynamic?: boolean;
  roundAdded?: number;
  evaluation?: TaskEvaluation;
  verification?: TaskVerification;
  sideEffectRecords?: SideEffectExecutionTrace[];
  requiresUserConfirmation?: boolean;
  createdAt: string;
  executedAt?: string;
}

export interface CollaborativePlanResponse {
  workflowId: string;
  summary: string;
  tasks: SubAgentTaskRecord[];
}

export interface CrossVerificationConflict {
  sourceTask: string;
  targetTask: string;
  issue: string;
}

export interface CrossVerificationReport {
  evaluated: boolean;
  consistent: boolean;
  conflicts: CrossVerificationConflict[];
  synthesis: string;
}

export interface DynamicReplanningResult {
  needsNewTasks: boolean;
  reason: string;
  newTasks: SubAgentTaskRecord[];
}

const VALID_AGENTS = new Set<AgentId>(["orchestrator", "research", "coding", "data", "executor"]);
const MAX_DYNAMIC_TASKS = 4;
const MAX_PLANNING_ROUNDS = 2;

export class WorkflowSecurityError extends Error {
  statusCode: number;
  code: string;

  constructor(statusCode: number, code: string, message: string) {
    super(message);
    this.name = "WorkflowSecurityError";
    this.statusCode = statusCode;
    this.code = code;
  }
}

export interface ActiveTaskRegistration {
  executionId: string;
  controller: AbortController;
  sessionId: string;
  workflowId: string;
  taskId: string;
  createdAt: number;
}

export interface WorkflowOwnershipRecord {
  workflowId: string;
  ownerSessionId: string;
  createdAt: number;
  lastAccessedAt: number;
  expiresAt: number;
}

export const DEFAULT_WORKFLOW_TTL_MS =
  Number(process.env.WORKFLOW_OWNERSHIP_TTL_MS) > 0
    ? Number(process.env.WORKFLOW_OWNERSHIP_TTL_MS)
    : 2 * 60 * 60 * 1000; // 2 hours

function getWorkflowStorePath(): string {
  return (
    process.env.WORKFLOW_OWNERSHIP_STORE_PATH?.trim() ||
    path.join(os.tmpdir(), "uai-workflow-ownership-v1.json")
  );
}

function shortSessionTag(sessionId: string): string {
  if (!sessionId) return "none";
  return crypto.createHash("sha256").update(sessionId).digest("hex").slice(0, 10);
}

// Active running sub-agent task abort controllers isolated by trustedSessionId::workflowId::taskId
export const activeTaskAbortControllers = new Map<string, ActiveTaskRegistration>();
// Single-owner workflowId -> WorkflowOwnershipRecord
export const workflowSessionOwnership = new Map<string, WorkflowOwnershipRecord>();

function persistWorkflowOwnership(): void {
  const storePath = getWorkflowStorePath();
  try {
    const dir = path.dirname(storePath);
    fs.mkdirSync(dir, { recursive: true });
    const records = Array.from(workflowSessionOwnership.values());
    const tmpPath = `${storePath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(records), { encoding: "utf-8", mode: 0o600 });
    fs.renameSync(tmpPath, storePath);
  } catch {
    // Best-effort persistence; in-memory ownership enforcement stays active
  }
}

export function reloadWorkflowOwnershipFromDisk(nowMs = Date.now()): void {
  workflowSessionOwnership.clear();
  const storePath = getWorkflowStorePath();
  try {
    if (!fs.existsSync(storePath)) return;
    const raw = fs.readFileSync(storePath, "utf-8");
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return;
    let droppedExpired = false;
    for (const item of parsed) {
      if (
        item &&
        typeof item.workflowId === "string" &&
        typeof item.ownerSessionId === "string" &&
        typeof item.createdAt === "number" &&
        typeof item.expiresAt === "number"
      ) {
        if (item.expiresAt <= nowMs) {
          droppedExpired = true;
          continue;
        }
        workflowSessionOwnership.set(item.workflowId, {
          workflowId: item.workflowId,
          ownerSessionId: item.ownerSessionId,
          createdAt: item.createdAt,
          lastAccessedAt: typeof item.lastAccessedAt === "number" ? item.lastAccessedAt : item.createdAt,
          expiresAt: item.expiresAt,
        });
      }
    }
    if (droppedExpired) {
      persistWorkflowOwnership();
    }
  } catch {
    // Ignore corrupt state file rather than crashing startup
  }
}

reloadWorkflowOwnershipFromDisk();

/**
 * Purges expired workflow ownership entries and aborts/cleans any linked active task controllers.
 */
export function purgeExpiredWorkflows(nowMs = Date.now()): number {
  let purgedCount = 0;
  for (const [wfId, record] of workflowSessionOwnership.entries()) {
    if (record.expiresAt <= nowMs) {
      let abortedTasks = 0;
      for (const [taskKey, taskReg] of activeTaskAbortControllers.entries()) {
        if (taskReg.workflowId === wfId) {
          try {
            taskReg.controller.abort();
          } catch {
            // Ignore
          }
          activeTaskAbortControllers.delete(taskKey);
          abortedTasks++;
        }
      }
      workflowSessionOwnership.delete(wfId);
      purgedCount++;
      console.log(
        `[workflow-audit] expired workflowId=${wfId} owner=${shortSessionTag(record.ownerSessionId)} abortedTasks=${abortedTasks}`
      );
    }
  }
  if (purgedCount > 0) {
    persistWorkflowOwnership();
  }
  return purgedCount;
}

const cleanupInterval = setInterval(() => {
  purgeExpiredWorkflows();
}, 60_000);
cleanupInterval.unref?.();

export function makeTaskControlKey(sessionId: string, workflowId: string, taskId: string): string {
  return `${sessionId}::${workflowId}::${taskId}`;
}

/**
 * Atomically claims ownership for a new workflow (set-if-absent).
 * Rejects duplicate or cross-session re-registration with 403/409.
 */
export function claimWorkflowOwner(params: {
  sessionId: string;
  workflowId?: string;
  nowMs?: number;
  ttlMs?: number;
}): { workflowId: string; record: WorkflowOwnershipRecord } {
  const sessionId = sanitizeString(params.sessionId, 128);
  if (!sessionId || sessionId === "anonymous") {
    throw new WorkflowSecurityError(403, "SESSION_REQUIRED", "缺少可信会话身份，无法创建工作流。");
  }

  const nowMs = params.nowMs ?? Date.now();
  const ttlMs = params.ttlMs ?? DEFAULT_WORKFLOW_TTL_MS;
  purgeExpiredWorkflows(nowMs);

  const requestedWf = sanitizeString(params.workflowId, 64);
  const wf = !requestedWf || requestedWf === "default" ? `wf-${crypto.randomUUID()}` : requestedWf;

  const existing = workflowSessionOwnership.get(wf);
  if (existing) {
    if (existing.ownerSessionId !== sessionId) {
      console.warn(
        `[workflow-audit] conflict action=claim workflowId=${wf} requester=${shortSessionTag(sessionId)} owner=${shortSessionTag(existing.ownerSessionId)}`
      );
      throw new WorkflowSecurityError(
        403,
        "WORKFLOW_OWNERSHIP_CONFLICT",
        "权限拒绝：该工作流 ID 已被其他会话持有，禁止重新注册或覆盖。"
      );
    }
    console.warn(
      `[workflow-audit] duplicate_claim workflowId=${wf} owner=${shortSessionTag(sessionId)}`
    );
    throw new WorkflowSecurityError(
      409,
      "WORKFLOW_ALREADY_EXISTS",
      "工作流 ID 已存在，不允许重复注册。"
    );
  }

  const record: WorkflowOwnershipRecord = {
    workflowId: wf,
    ownerSessionId: sessionId,
    createdAt: nowMs,
    lastAccessedAt: nowMs,
    expiresAt: nowMs + ttlMs,
  };
  workflowSessionOwnership.set(wf, record);
  persistWorkflowOwnership();

  console.log(
    `[workflow-audit] created workflowId=${wf} owner=${shortSessionTag(sessionId)} ttlMs=${ttlMs}`
  );
  return { workflowId: wf, record };
}

/**
 * Verifies that an existing named workflow is valid, unexpired, and exclusively owned by sessionId.
 * Never auto-registers missing or restarted workflows.
 */
export function verifyWorkflowOwner(params: {
  sessionId: string;
  workflowId: string;
  nowMs?: number;
}): WorkflowOwnershipRecord {
  const sessionId = sanitizeString(params.sessionId, 128);
  const wf = sanitizeString(params.workflowId, 64);
  if (!sessionId || sessionId === "anonymous") {
    throw new WorkflowSecurityError(403, "SESSION_REQUIRED", "缺少可信会话身份。");
  }
  if (!wf || wf === "default") {
    throw new WorkflowSecurityError(400, "WORKFLOW_ID_REQUIRED", "缺少有效的工作流 ID。");
  }

  const nowMs = params.nowMs ?? Date.now();
  purgeExpiredWorkflows(nowMs);

  const existing = workflowSessionOwnership.get(wf);
  if (!existing) {
    console.warn(
      `[workflow-audit] missing_ownership workflowId=${wf} requester=${shortSessionTag(sessionId)}`
    );
    throw new WorkflowSecurityError(
      403,
      "WORKFLOW_NOT_FOUND_OR_EXPIRED",
      "权限拒绝：未找到有效的工作流所有权记录（可能未创建、已过期或服务已重启），禁止自动接管。"
    );
  }

  if (existing.ownerSessionId !== sessionId) {
    console.warn(
      `[workflow-audit] conflict action=access workflowId=${wf} requester=${shortSessionTag(sessionId)} owner=${shortSessionTag(existing.ownerSessionId)}`
    );
    throw new WorkflowSecurityError(
      403,
      "WORKFLOW_OWNERSHIP_FORBIDDEN",
      "权限拒绝：无权访问、执行或取消其他会话所属的工作流。"
    );
  }

  existing.lastAccessedAt = nowMs;
  return existing;
}

export function cancelActiveTask(params: {
  sessionId: string;
  workflowId: string;
  taskId: string;
}): { stopped: boolean; forbidden: boolean; error?: string } {
  const sessionId = sanitizeString(params.sessionId, 128);
  const workflowId = sanitizeString(params.workflowId, 64) || "default";
  const taskId = sanitizeString(params.taskId, 64);
  if (!sessionId || !taskId) {
    return { stopped: false, forbidden: true, error: "缺少可信会话身份或任务 ID。" };
  }

  if (workflowId !== "default") {
    try {
      verifyWorkflowOwner({ sessionId, workflowId });
    } catch (err) {
      return {
        stopped: false,
        forbidden: true,
        error: err instanceof Error ? err.message : "权限拒绝：工作流所有权校验失败。",
      };
    }
  }

  const key = makeTaskControlKey(sessionId, workflowId, taskId);
  const entry = activeTaskAbortControllers.get(key);
  if (entry) {
    if (entry.sessionId !== sessionId || entry.workflowId !== workflowId) {
      return { stopped: false, forbidden: true, error: "权限拒绝：工作流或任务所有权校验失败。" };
    }
    entry.controller.abort();
    activeTaskAbortControllers.delete(key);
    return { stopped: true, forbidden: false };
  }

  return { stopped: false, forbidden: false };
}

export function cancelAllTasks(params: {
  sessionId: string;
  workflowId: string;
  taskIds?: string[];
}): { cancelledCount: number; forbidden: boolean; error?: string } {
  const sessionId = sanitizeString(params.sessionId, 128);
  const workflowId = sanitizeString(params.workflowId, 64) || "default";
  if (!sessionId) {
    return { cancelledCount: 0, forbidden: true, error: "缺少可信会话身份。" };
  }

  if (workflowId !== "default") {
    try {
      verifyWorkflowOwner({ sessionId, workflowId });
    } catch (err) {
      return {
        cancelledCount: 0,
        forbidden: true,
        error: err instanceof Error ? err.message : "权限拒绝：无权取消其他会话所属的工作流。",
      };
    }
  }

  const taskIdFilter =
    Array.isArray(params.taskIds) && params.taskIds.length > 0
      ? new Set(params.taskIds.map((id) => sanitizeString(id, 64)))
      : null;

  let count = 0;
  for (const [key, entry] of activeTaskAbortControllers.entries()) {
    if (entry.sessionId === sessionId && entry.workflowId === workflowId) {
      if (!taskIdFilter || taskIdFilter.has(entry.taskId)) {
        entry.controller.abort();
        activeTaskAbortControllers.delete(key);
        count++;
      }
    }
  }
  return { cancelledCount: count, forbidden: false };
}

export function cancelAllActiveTasksOnShutdown(): number {
  let count = 0;
  for (const [key, entry] of activeTaskAbortControllers.entries()) {
    try {
      entry.controller.abort();
    } catch {
      // Ignore single abort failure
    }
    activeTaskAbortControllers.delete(key);
    count++;
  }
  return count;
}

/**
 * Validates DAG for cycles and self-dependencies using DFS.
 */
export function checkDagCycles(
  tasks: Array<{ taskId: string; dependsOn: string[] }>
): { valid: boolean; cycle?: string[]; error?: string } {
  const taskMap = new Map<string, string[]>();
  for (const t of tasks) {
    taskMap.set(t.taskId, Array.isArray(t.dependsOn) ? t.dependsOn : []);
  }

  // Check self-dependency
  for (const [id, deps] of taskMap.entries()) {
    if (deps.includes(id)) {
      return {
        valid: false,
        cycle: [id, id],
        error: `检测到任务 [${id}] 自我依赖产生死锁闭环。`,
      };
    }
  }

  // DFS cycle detection
  const visited = new Map<string, "visiting" | "visited">();
  const path: string[] = [];

  function dfs(curr: string): string[] | null {
    visited.set(curr, "visiting");
    path.push(curr);

    const deps = taskMap.get(curr) ?? [];
    for (const dep of deps) {
      if (!taskMap.has(dep)) {
        continue;
      }
      const state = visited.get(dep);
      if (state === "visiting") {
        const cycleStartIdx = path.indexOf(dep);
        return [...path.slice(cycleStartIdx), dep];
      }
      if (!state) {
        const foundCycle = dfs(dep);
        if (foundCycle) return foundCycle;
      }
    }

    path.pop();
    visited.set(curr, "visited");
    return null;
  }

  for (const taskId of taskMap.keys()) {
    if (!visited.has(taskId)) {
      const cycle = dfs(taskId);
      if (cycle) {
        return {
          valid: false,
          cycle,
          error: `检测到任务间存在循环依赖闭环: ${cycle.join(" -> ")}`,
        };
      }
    }
  }

  return { valid: true };
}

/**
 * Extracts and tags verification attributes based on agent role and output evidence.
 */
export function extractVerification(
  agentId: AgentId,
  output: string,
  trace: Array<{ kind?: string; label?: string; status?: string }> = [],
  citations: Array<{ url: string; title?: string }> = []
): TaskVerification {
  if (agentId === "research") {
    const validCitations = citations
      .map((c) => c.url)
      .filter((u) => typeof u === "string" && /^https?:\/\//i.test(u));
    if (validCitations.length > 0) {
      return {
        status: "verified",
        notes: `已核实真实联网检索证据（来自工具 citations），包含 ${validCitations.length} 处来源引用。`,
        citations: Array.from(new Set(validCitations)).slice(0, 8),
      };
    }
    return {
      status: "unverified",
      notes: "未检测到真实的联网检索工具引用（citations），仅凭正文文本链接不可标记为已核验。",
      citations: [],
    };
  }

  if (agentId === "coding") {
    const hasRealSandboxRun = trace.some(
      (step) =>
        step.kind === "tool_result" &&
        step.status === "ok" &&
        /(沙箱|代码执行|execute_javascript)/i.test(String(step.label ?? ""))
    );
    const hasSandboxError = trace.some(
      (step) =>
        step.kind === "tool_result" &&
        step.status === "error" &&
        /(沙箱|代码执行|execute_javascript)/i.test(String(step.label ?? ""))
    );

    if (hasRealSandboxRun && !hasSandboxError) {
      return {
        status: "verified",
        notes: "已核验真实工具轨迹中的沙箱执行成功记录。",
        hasCodeExecution: true,
        testsPassed: true,
      };
    }
    return {
      status: "unverified",
      notes: hasSandboxError
        ? "沙箱执行轨迹存在错误，未通过验证。"
        : "工具执行轨迹中未检测到真实沙箱运行记录，拒绝仅凭文本代码块标记为已验证。",
      hasCodeExecution: false,
      testsPassed: false,
    };
  }

  if (agentId === "data") {
    const hasNaNorDivZero =
      output.includes("NaN") || output.includes("Infinity") || output.includes("除以零错误");
    if (hasNaNorDivZero) {
      return {
        status: "disputed",
        notes: "计算结果中包含 NaN 或除以零异常，存在数值争议。",
      };
    }
    const hasRealCalcRun = trace.some(
      (step) =>
        step.kind === "tool_result" &&
        step.status === "ok" &&
        /(沙箱|代码执行|execute_javascript|外部 API)/i.test(String(step.label ?? ""))
    );
    if (hasRealCalcRun) {
      return {
        status: "verified",
        notes: "已核验真实沙箱/数据工具执行轨迹且无异常数值。",
      };
    }
    return {
      status: "unverified",
      notes: "未检测到真实计算工具执行轨迹，拒绝仅凭正文中包含数字标记为已核验。",
    };
  }

  if (agentId === "executor") {
    const hasRealApiOk = trace.some(
      (step) =>
        step.kind === "tool_result" &&
        step.status === "ok" &&
        /(外部|API|HTTP|工作区|定时|技能)/i.test(String(step.label ?? ""))
    );
    return {
      status: hasRealApiOk ? "verified" : "unverified",
      notes: hasRealApiOk
        ? "已核验真实工具执行轨迹并得到成功响应。"
        : "工具执行轨迹中未检测到成功执行的外部调用记录，拒绝仅凭文本关键词标记为已验证。",
    };
  }

  const hasAnyRealToolOk = trace.some((step) => step.kind === "tool_result" && step.status === "ok");
  return {
    status: hasAnyRealToolOk ? "verified" : "unverified",
    notes: hasAnyRealToolOk
      ? "主协调任务已结合真实工具轨迹完成。"
      : "主协调任务仅生成综合文本（未附带工具实测证据），标记为待核实。",
  };
}

/**
 * Evaluates completeness and detects if supplementary tasks are needed.
 */
function evaluateTaskCompleteness(
  output: string,
  verificationStatus: "verified" | "unverified" | "disputed"
): TaskEvaluation {
  const issues: string[] = [];

  if (
    output.includes("资料不足") ||
    output.includes("未检索到") ||
    output.includes("信息缺失") ||
    output.includes("数据不足")
  ) {
    issues.push("基础资料或检索数据不足");
  }
  if (
    output.includes("部分完成") ||
    output.includes("尚未完全") ||
    output.includes("未覆盖全部")
  ) {
    issues.push("任务目标仅部分达成");
  }
  if (verificationStatus === "disputed") {
    issues.push("计算或数据结果存在争议/异常");
  }
  if (verificationStatus === "unverified") {
    issues.push("结论缺少明确来源或未在沙箱中完成执行验证");
  }

  if (issues.some((i) => i.includes("资料不足"))) {
    return {
      completeness: "insufficient_data",
      issues,
      needsDynamicTask: true,
      suggestedNextAction: "建议动态追加针对缺失关键信息的专项补充检索任务",
    };
  }

  if (issues.some((i) => i.includes("部分完成") || i.includes("争议"))) {
    return {
      completeness: "partial",
      issues,
      needsDynamicTask: true,
      suggestedNextAction: "建议动态追加纠错或二次验证子任务",
    };
  }

  if (issues.length > 0) {
    return {
      completeness: "needs_supplement",
      issues,
      needsDynamicTask: false,
      suggestedNextAction: "可由主协调 Agent 在最终阶段汇总核验",
    };
  }

  return {
    completeness: "complete",
    issues: [],
    needsDynamicTask: false,
    suggestedNextAction: undefined,
  };
}

export async function decomposeCollaborativeTasks(params: {
  userGoal: string;
  sessionId?: string;
  workflowId?: string;
  model?: string;
  fallbackConfig?: FallbackConfig;
  memories?: MemoryItemPayload[];
  signal?: AbortSignal;
}): Promise<CollaborativePlanResponse> {
  if (params.signal?.aborted) {
    throw createAbortError();
  }

  const goal = sanitizeString(params.userGoal, 2000);
  if (!goal) {
    const err = new Error("目标指令不能为空。");
    (err as Error & { statusCode?: number }).statusCode = 400;
    throw err;
  }

  // Atomically claim workflow ownership BEFORE invoking Gemini if sessionId is provided
  let assignedWorkflowId = sanitizeString(params.workflowId, 64) || `wf-${crypto.randomUUID()}`;
  let newlyClaimedWorkflowId: string | null = null;
  if (params.sessionId) {
    const claimed = claimWorkflowOwner({
      sessionId: params.sessionId,
      workflowId: params.workflowId,
    });
    assignedWorkflowId = claimed.workflowId;
    newlyClaimedWorkflowId = assignedWorkflowId;
  }

  try {

    const authorizedSummary = (params.memories ?? [])
      .filter((m) => m.authorized)
      .slice(0, 6)
      .map((m) => `- ${m.title}: ${m.content.slice(0, 120)}`)
      .join("\n");

    const prompt = [
      `请将以下用户任务目标自动拆解并分配给合适的专业 Agent 进行协同：`,
      `用户目标：${goal}`,
      authorizedSummary ? `\n已授权项目背景记忆：\n${authorizedSummary}` : "",
      `\n可用专业 Agent 列表：`,
      `- research（研究 Agent：联网检索、事实核查、网页综合）`,
      `- coding（编程 Agent：算法实现、JS 沙箱代码验证）`,
      `- data（数据分析 Agent：数值统计、指标计算、JSON/CSV 分析）`,
      `- executor（执行 Agent：受控外部 API 调用）`,
      `- orchestrator（主协调 Agent：综合统筹与决策）`,
      `\n请按依赖关系合理编排 2 到 5 个子任务。互不依赖的任务设为空依赖数组并行执行。`,
    ]
      .filter(Boolean)
      .join("\n");

    const genResult = await generateWithFallback({
      model: params.model,
      fallbackConfig: params.fallbackConfig,
      input: prompt,
      system_instruction:
        "你是 Universal AI 的多 Agent 协同调度器。只返回符合 JSON Schema 的中文结构化协作计划，杜绝循环依赖。",
      response_format: {
        type: "text",
        mime_type: "application/json",
        schema: {
          type: "object",
          properties: {
            summary: {
              type: "string",
              description: "协作计划的总述（中文）。",
            },
            tasks: {
              type: "array",
              items: {
                type: "object",
                properties: {
                  taskId: { type: "string", description: "任务唯一编号，如 task-1" },
                  agentId: {
                    type: "string",
                    description: "research | coding | data | executor | orchestrator",
                  },
                  goal: { type: "string", description: "该子任务的具体执行目标与要求（中文）" },
                  dependsOn: {
                    type: "array",
                    items: { type: "string" },
                    description: "依赖的前置任务 taskId 列表，无依赖则为空数组",
                  },
                },
                required: ["taskId", "agentId", "goal", "dependsOn"],
              },
            },
          },
          required: ["summary", "tasks"],
        },
      },
      signal: params.signal,
      maxGeminiRetries: 2,
    });

    const rawJson = genResult.interaction.output_text?.trim() ?? "{}";
    let parsed: { summary?: string; tasks?: Array<Record<string, unknown>> };
    try {
      parsed = JSON.parse(rawJson);
    } catch {
      throw new Error("多 Agent 任务规划模型返回的 JSON 解析失败，请重试。");
    }

  const rawTasks = Array.isArray(parsed.tasks) ? parsed.tasks.slice(0, 6) : [];
  if (rawTasks.length === 0) {
    throw new Error("未能生成有效的多 Agent 协作子任务。");
  }

  const nowIso = new Date().toISOString();
  const seenTaskIds = new Set<string>();
  const tasks: SubAgentTaskRecord[] = rawTasks.map((t, idx) => {
    const agentRaw = String(t.agentId ?? "orchestrator") as AgentId;
    const resolvedAgentId = VALID_AGENTS.has(agentRaw) ? agentRaw : "orchestrator";
    const agentDef = getAgentById(resolvedAgentId);

    let candidateId = sanitizeString(t.taskId || `task-${idx + 1}`, 32) || `task-${idx + 1}`;
    if (seenTaskIds.has(candidateId)) {
      candidateId = `${candidateId}-${idx + 1}`;
    }
    seenTaskIds.add(candidateId);

    return {
      taskId: candidateId,
      agentId: resolvedAgentId,
      agentName: agentDef.name,
      goal: sanitizeString(t.goal || `子任务 ${idx + 1}`, 1000),
      status: "pending",
      dependsOn: Array.isArray(t.dependsOn)
        ? t.dependsOn.map((d) => sanitizeString(d, 32)).filter((d) => d && d !== candidateId)
        : [],
      retryCount: 0,
      maxRetries: 2,
      createdAt: nowIso,
    };
  });

  // Verify DAG immediately
  const dagCheck = checkDagCycles(tasks);
  if (!dagCheck.valid) {
    // Break cycle by resetting dependencies of offending tasks
    for (const t of tasks) {
      if (dagCheck.cycle?.includes(t.taskId)) {
        t.dependsOn = [];
      }
    }
  }

  return {
    workflowId: assignedWorkflowId,
    summary: sanitizeString(parsed.summary || "已生成多 Agent 自动协作计划。", 400),
    tasks,
  };
  } catch (err) {
    if (newlyClaimedWorkflowId && params.sessionId) {
      const owner = workflowSessionOwnership.get(newlyClaimedWorkflowId);
      if (owner && owner.ownerSessionId === sanitizeString(params.sessionId, 128)) {
        workflowSessionOwnership.delete(newlyClaimedWorkflowId);
        persistWorkflowOwnership();
      }
    }
    throw err;
  }
}

export async function executeSubAgentTask(params: {
  task: SubAgentTaskRecord;
  priorOutputs: Record<string, string>;
  sessionId?: string;
  workflowId?: string;
  model?: string;
  fallbackConfig?: FallbackConfig;
  memories?: MemoryItemPayload[];
  externalTools?: ExternalToolConfig[];
  signal?: AbortSignal;
  confirmedIdempotencyKeys?: string[];
  requireWriteConfirmation?: boolean;
  ledger?: ExecutionLedger;
  externalApiDispatcher?: Dispatcher;
  geminiClientOverride?: {
    interactions: {
      create: (payload: any, opts?: any) => Promise<any>;
    };
  };
}): Promise<SubAgentTaskRecord> {
  const startedAt = Date.now();
  const taskId = sanitizeString(params.task.taskId, 64) || "task";
  const sessionId = sanitizeString(params.sessionId, 128);
  if (!sessionId) {
    throw new WorkflowSecurityError(403, "SESSION_REQUIRED", "缺少可信会话身份。");
  }
  const workflowId = sanitizeString(params.workflowId, 64) || "default";
  const controlKey = makeTaskControlKey(sessionId, workflowId, taskId);
  const safeMaxRetries = Math.min(2, Math.max(0, Number(params.task.maxRetries ?? 2) || 0));

  // Strictly verify existing workflow ownership for named workflows; NEVER unconditionally register caller
  if (workflowId !== "default") {
    verifyWorkflowOwner({ sessionId, workflowId });
  }

  // Reject concurrent duplicate execution on the same (sessionId, workflowId, taskId) key
  if (activeTaskAbortControllers.has(controlKey)) {
    console.warn(
      `[task-audit] concurrent_conflict workflowId=${workflowId} taskId=${taskId} owner=${shortSessionTag(sessionId)}`
    );
    throw new WorkflowSecurityError(
      409,
      "TASK_ALREADY_RUNNING",
      "同一工作流下的相同任务 ID 正在执行中，禁止重复并发执行。"
    );
  }

  const executionId = crypto.randomUUID();
  const controller = new AbortController();
  activeTaskAbortControllers.set(controlKey, {
    executionId,
    controller,
    sessionId,
    workflowId,
    taskId,
    createdAt: startedAt,
  });

  const onExternalAbort = () => controller.abort();
  if (params.signal) {
    if (params.signal.aborted) {
      controller.abort();
    } else {
      params.signal.addEventListener("abort", onExternalAbort, { once: true });
    }
  }

  const priorContext =
    Object.keys(params.priorOutputs).length > 0
      ? `\n\n【前置已完成协作任务结果】\n${Object.entries(params.priorOutputs)
          .map(([id, out]) => `任务 [${id}]：\n${out.slice(0, 1000)}`)
          .join("\n\n")}`
      : "";

  const prompt = [
    `子任务目标：${params.task.goal}`,
    priorContext,
    `\n请严格在你的专业权限范围内独立完成该子任务，并返回结构化输出。若发现资料不足、数据缺失或无法验证，请在输出中明确指明。`,
  ]
    .filter(Boolean)
    .join("\n");

  const agentDef = getAgentById(params.task.agentId);
  const sideEffectLog: SideEffectExecutionTrace[] = [];

  let attempt = 0;
  let lastError = "";

  try {
    while (attempt <= safeMaxRetries) {
      if (controller.signal.aborted) {
        return {
          ...params.task,
          status: "cancelled",
          error: "任务已被用户取消。",
          durationMs: Date.now() - startedAt,
          retryCount: attempt,
          ...(sideEffectLog.length > 0 ? { sideEffectRecords: sideEffectLog } : {}),
          executedAt: new Date().toISOString(),
        };
      }

      try {
        const res = await runOrchestrator({
          prompt,
          agentId: params.task.agentId,
          model: params.model,
          fallbackConfig: params.fallbackConfig,
          memories: params.memories,
          externalTools: params.externalTools,
          toolToggles: {
            search: agentDef.defaultTools.search,
            codeExecution: agentDef.defaultTools.codeExecution,
            memory: agentDef.defaultTools.memory,
            externalApis: agentDef.defaultTools.externalApis,
          },
          signal: controller.signal,
          executionContext: {
            sessionId,
            workflowId,
            taskId,
            confirmedIdempotencyKeys: params.confirmedIdempotencyKeys,
            requireWriteConfirmation: params.requireWriteConfirmation,
            ledger: params.ledger,
          },
          sideEffectLog,
          externalApiDispatcher: params.externalApiDispatcher,
          geminiClientOverride: params.geminiClientOverride,
        });

        if (controller.signal.aborted) {
          return {
            ...params.task,
            status: "cancelled",
            error: "任务已被用户取消。",
            durationMs: Date.now() - startedAt,
            retryCount: attempt,
            ...(sideEffectLog.length > 0 ? { sideEffectRecords: sideEffectLog } : {}),
            executedAt: new Date().toISOString(),
          };
        }

        // Run validation strictly grounded in real tool trace & citations
        const verification = extractVerification(
          params.task.agentId,
          res.reply,
          res.trace,
          res.citations
        );
        const evaluation = evaluateTaskCompleteness(res.reply, verification.status);

        return {
          ...params.task,
          status: "completed",
          output: res.reply,
          error: undefined,
          durationMs: Date.now() - startedAt,
          retryCount: attempt,
          evaluation,
          verification,
          ...(sideEffectLog.length > 0 ? { sideEffectRecords: sideEffectLog } : {}),
          executedAt: new Date().toISOString(),
        };
      } catch (err) {
        if (controller.signal.aborted || isAbortLikeError(err, controller.signal)) {
          return {
            ...params.task,
            status: "cancelled",
            error: "任务已被用户取消，后端执行已安全终止。",
            durationMs: Date.now() - startedAt,
            retryCount: attempt,
            ...(sideEffectLog.length > 0 ? { sideEffectRecords: sideEffectLog } : {}),
            executedAt: new Date().toISOString(),
          };
        }

        lastError = err instanceof Error ? err.message : String(err);

        // Guard: Never automatically retry the sub-task if a non-idempotent external write
        // has already succeeded, is still pending, or entered uncertain_side_effect!
        const nonRetryableWrite = sideEffectLog.find(
          (traceItem) =>
            traceItem.sideEffect === "write" &&
            (traceItem.status === "succeeded" ||
              traceItem.status === "pending" ||
              traceItem.status === "uncertain_side_effect")
        );

        if (nonRetryableWrite) {
          const reason =
            nonRetryableWrite.status === "succeeded"
              ? `外部写操作（${nonRetryableWrite.method} ${nonRetryableWrite.toolName}）已完成执行，后续总结阶段失败（${lastError}），已阻止整步重放以避免重复写副作用。`
              : `外部写操作（${nonRetryableWrite.method} ${nonRetryableWrite.toolName}）处于 ${nonRetryableWrite.status} 状态，禁止自动重试，需用户确认后处理。`;

          return {
            ...params.task,
            status: "failed",
            error: reason,
            durationMs: Date.now() - startedAt,
            retryCount: attempt,
            sideEffectRecords: sideEffectLog,
            requiresUserConfirmation: nonRetryableWrite.status === "uncertain_side_effect",
            evaluation: {
              completeness: "partial",
              issues: [reason],
              needsDynamicTask: false,
            },
            verification: {
              status: "unverified",
              notes: "外部写操作已受幂等账本拦截保护，未自动重复执行。",
            },
            executedAt: new Date().toISOString(),
          };
        }

        attempt += 1;
        if (attempt <= safeMaxRetries && !controller.signal.aborted) {
          try {
            await abortableSleep(400 * attempt, controller.signal);
          } catch {
            return {
              ...params.task,
              status: "cancelled",
              error: "任务在重试等待期间被用户取消，已停止后续尝试。",
              durationMs: Date.now() - startedAt,
              retryCount: attempt,
              ...(sideEffectLog.length > 0 ? { sideEffectRecords: sideEffectLog } : {}),
              executedAt: new Date().toISOString(),
            };
          }
        }
      }
    }

    return {
      ...params.task,
      status: "failed",
      error: `重试 ${safeMaxRetries} 次后仍然失败：${lastError}`,
      durationMs: Date.now() - startedAt,
      retryCount: attempt,
      ...(sideEffectLog.length > 0 ? { sideEffectRecords: sideEffectLog } : {}),
      evaluation: {
        completeness: "partial",
        issues: [`执行失败: ${lastError}`],
        needsDynamicTask: false,
      },
      verification: {
        status: "unverified",
        notes: "执行失败，无法完成结果验证。",
      },
      executedAt: new Date().toISOString(),
    };
  } finally {
    if (params.signal) {
      params.signal.removeEventListener("abort", onExternalAbort);
    }
    // Only delete controller if the entry in the Map is still THIS exact execution's controller
    const current = activeTaskAbortControllers.get(controlKey);
    if (current && current.controller === controller && current.executionId === executionId) {
      activeTaskAbortControllers.delete(controlKey);
    }
  }
}

/**
 * Dynamic Replanning: Evaluates whether new sub-tasks should be inserted into the DAG.
 */
export async function evaluateDynamicReplanning(params: {
  userGoal: string;
  tasks: SubAgentTaskRecord[];
  dynamicRounds: number;
  dynamicTasksCount: number;
  model?: string;
  fallbackConfig?: FallbackConfig;
  memories?: MemoryItemPayload[];
  signal?: AbortSignal;
}): Promise<DynamicReplanningResult> {
  if (params.signal?.aborted) {
    throw createAbortError();
  }

  if (params.dynamicRounds >= MAX_PLANNING_ROUNDS) {
    return {
      needsNewTasks: false,
      reason: `已达到动态重规划最大轮数限制（${MAX_PLANNING_ROUNDS} 轮），停止追加以防无限循环。`,
      newTasks: [],
    };
  }

  if (params.dynamicTasksCount >= MAX_DYNAMIC_TASKS) {
    return {
      needsNewTasks: false,
      reason: `已达到动态任务最大追加数量限制（累计最多 ${MAX_DYNAMIC_TASKS} 个），停止追加。`,
      newTasks: [],
    };
  }

  // Check completed tasks with gaps AND failed tasks (excluding user-confirmation blocks)
  const tasksNeedingAction = params.tasks.filter(
    (t) =>
      (t.status === "completed" &&
        t.evaluation &&
        t.evaluation.needsDynamicTask &&
        t.evaluation.issues.length > 0) ||
      (t.status === "failed" && !t.requiresUserConfirmation)
  );

  if (tasksNeedingAction.length === 0) {
    return {
      needsNewTasks: false,
      reason: "当前已完成任务均已达到完整交付标准，无需追加新子任务。",
      newTasks: [],
    };
  }

  const issueDescriptions = tasksNeedingAction
    .map((t) => {
      if (t.status === "failed") {
        return `- 失败任务 [${t.taskId}]（${t.agentName}）：错误 = ${t.error || "执行失败"}；建议 = 调整策略或拆解为更小替代步骤`;
      }
      return `- 任务 [${t.taskId}]（${t.agentName}）：问题 = ${t.evaluation?.issues.join("，")}；建议 = ${t.evaluation?.suggestedNextAction}`;
    })
    .join("\n");

  const prompt = [
    `用户总目标：${params.userGoal}`,
    `\n以下子任务执行后报告了资料不足或需补充验证的问题：`,
    issueDescriptions,
    `\n现有任务编号列表：${params.tasks.map((t) => t.taskId).join(", ")}`,
    `\n请为 Universal AI 编排 1 到 2 个针对性的补充子任务。`,
    `注意：`,
    `1. 新任务的 agentId 只能从 research、coding、data、executor、orchestrator 中选择；`,
    `2. 新任务的 dependsOn 必须为现有相关任务的 ID，严禁产生循环依赖；`,
    `3. 目标明确解决报告中的不足。`,
  ].join("\n");

  try {
    const genResult = await generateWithFallback({
      model: params.model,
      fallbackConfig: params.fallbackConfig,
      input: prompt,
      system_instruction:
        "你是 Universal AI 的动态重规划器。只输出严格符合 JSON 规范的追加子任务方案。",
      response_format: {
        type: "text",
        mime_type: "application/json",
        schema: {
          type: "object",
          properties: {
            reason: { type: "string", description: "追加新任务的理由说明（中文）" },
            newTasks: {
              type: "array",
              items: {
                type: "object",
                properties: {
                  agentId: {
                    type: "string",
                    description: "research | coding | data | executor | orchestrator",
                  },
                  goal: { type: "string", description: "补充子任务的具体目标" },
                  dependsOn: {
                    type: "array",
                    items: { type: "string" },
                    description: "依赖的前置任务 ID 列表",
                  },
                },
                required: ["agentId", "goal", "dependsOn"],
              },
            },
          },
          required: ["reason", "newTasks"],
        },
      },
      signal: params.signal,
      maxGeminiRetries: 2,
    });

    const raw = genResult.interaction.output_text?.trim() ?? "{}";
    const parsed = JSON.parse(raw);
    const rawList = Array.isArray(parsed.newTasks) ? parsed.newTasks : [];

    // Calculate allowance
    const remainingSlots = MAX_DYNAMIC_TASKS - params.dynamicTasksCount;
    const allowed = rawList.slice(0, Math.min(2, remainingSlots));

    if (allowed.length === 0) {
      return {
        needsNewTasks: false,
        reason: "模型判断当前问题可通过现有成果综合解决，无需追加独立新任务。",
        newTasks: [],
      };
    }

    const nowIso = new Date().toISOString();
    const existingIds = new Set(params.tasks.map((t) => t.taskId));

    const newTasks: SubAgentTaskRecord[] = allowed.map((t: Record<string, unknown>, idx: number) => {
      const agentRaw = String(t.agentId ?? "orchestrator") as AgentId;
      const resolvedAgentId = VALID_AGENTS.has(agentRaw) ? agentRaw : "orchestrator";
      const agentDef = getAgentById(resolvedAgentId);
      const newTaskId = `task-dyn-${params.dynamicTasksCount + idx + 1}`;

      const rawDeps = Array.isArray(t.dependsOn)
        ? t.dependsOn.map((d) => sanitizeString(d, 32)).filter((d) => existingIds.has(d))
        : [];

      return {
        taskId: newTaskId,
        agentId: resolvedAgentId,
        agentName: agentDef.name,
        goal: sanitizeString(t.goal || `动态补充任务 ${idx + 1}`, 1000),
        status: "pending",
        dependsOn: rawDeps,
        retryCount: 0,
        maxRetries: 2,
        isDynamic: true,
        roundAdded: params.dynamicRounds + 1,
        createdAt: nowIso,
      };
    });

    // Check DAG cycle with existing tasks + new tasks
    const allCombined = [...params.tasks, ...newTasks];
    const dagCheck = checkDagCycles(allCombined);
    if (!dagCheck.valid) {
      // Clear circular dependency
      for (const nt of newTasks) {
        nt.dependsOn = [];
      }
    }

    return {
      needsNewTasks: true,
      reason: sanitizeString(parsed.reason || "根据 Agent 报告的资料不足情况自动补充子任务。", 400),
      newTasks,
    };
  } catch (err) {
    if (isAbortLikeError(err, params.signal)) {
      throw createAbortError();
    }
    return {
      needsNewTasks: false,
      reason: `动态重规划调用异常：${err instanceof Error ? err.message : String(err)}`,
      newTasks: [],
    };
  }
}

/**
 * Cross-Agent Consistency and Contradiction Verification.
 */
export async function verifyCrossAgentConsistency(params: {
  userGoal: string;
  tasks: SubAgentTaskRecord[];
  model?: string;
  fallbackConfig?: FallbackConfig;
  signal?: AbortSignal;
}): Promise<CrossVerificationReport> {
  if (params.signal?.aborted) {
    throw createAbortError();
  }

  const completedTasks = params.tasks.filter((t) => t.status === "completed" && t.output);
  if (completedTasks.length < 2) {
    return {
      evaluated: true,
      consistent: true,
      conflicts: [],
      synthesis: "已完成子任务数少于 2 项，未检测到多 Agent 跨域输出冲突。",
    };
  }

  const taskDumps = completedTasks
    .map(
      (t) =>
        `### [${t.taskId}] ${t.agentName}（目标：${t.goal}）\n${t.output?.slice(0, 1500) ?? "无输出"}`
    )
    .join("\n\n");

  const prompt = [
    `请审查以下多个不同专业 Agent 的实际输出，核验是否存在事实矛盾、数值对立或逻辑冲突：`,
    `用户总目标：${params.userGoal}`,
    `\n各 Agent 实际执行成果：\n${taskDumps}`,
    `\n审查要求：`,
    `1. 仔细对比各 Agent 的结论、量化指标和推论；`,
    `2. 如果存在矛盾，指出具体矛盾双方的 taskId 和争议焦点；`,
    `3. 给出客观、公允的中文综合研判；无法验证的内容必须明确标记。`,
  ].join("\n");

  try {
    const genResult = await generateWithFallback({
      model: params.model,
      fallbackConfig: params.fallbackConfig,
      input: prompt,
      system_instruction:
        "你是 Universal AI 的跨 Agent 成果矛盾审核器。只输出严格符合 JSON 规范的核验报告。",
      response_format: {
        type: "text",
        mime_type: "application/json",
        schema: {
          type: "object",
          properties: {
            consistent: {
              type: "boolean",
              description: "各 Agent 成果是否总体一致且无根本性事实冲突",
            },
            conflicts: {
              type: "array",
              items: {
                type: "object",
                properties: {
                  sourceTask: { type: "string", description: "发生冲突的任务 ID 1" },
                  targetTask: { type: "string", description: "发生冲突的任务 ID 2" },
                  issue: { type: "string", description: "具体的矛盾焦点说明（中文）" },
                },
                required: ["sourceTask", "targetTask", "issue"],
              },
            },
            synthesis: {
              type: "string",
              description: "跨 Agent 综合研判与成果提炼（中文，需标明未核实事项）",
            },
          },
          required: ["consistent", "conflicts", "synthesis"],
        },
      },
      signal: params.signal,
      maxGeminiRetries: 2,
    });

    const raw = genResult.interaction.output_text?.trim() ?? "{}";
    const parsed = JSON.parse(raw);

    return {
      evaluated: true,
      consistent: Boolean(parsed.consistent),
      conflicts: Array.isArray(parsed.conflicts) ? parsed.conflicts : [],
      synthesis: sanitizeString(parsed.synthesis || "跨 Agent 成果核验完成。", 2000),
    };
  } catch (err) {
    if (isAbortLikeError(err, params.signal)) {
      throw createAbortError();
    }
    return {
      evaluated: false,
      consistent: false,
      conflicts: [
        {
          sourceTask: "system",
          targetTask: "cross-verification",
          issue: "跨 Agent 一致性核验异常，按 fail-closed 策略标记为未确认一致。",
        },
      ],
      synthesis: `跨 Agent 核验未完成（fail-closed，请人工复核）：${err instanceof Error ? err.message : String(err)}`,
    };
  }
}
