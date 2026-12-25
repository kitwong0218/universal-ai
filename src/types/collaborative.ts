import type { AgentId, ModelId } from "./universal";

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
  sideEffectRecords?: Array<{
    toolName: string;
    method: string;
    sideEffect: "read" | "write";
    idempotencyKey: string;
    status: "pending" | "succeeded" | "failed" | "uncertain_side_effect" | "not_applicable";
    replayedFromCache?: boolean;
    requiresUserConfirmation?: boolean;
    timestamp: string;
  }>;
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

export interface CollaborativeSessionPlan {
  id: string;
  userGoal: string;
  summary: string;
  model: ModelId;
  tasks: SubAgentTaskRecord[];
  dynamicRounds: number;
  maxDynamicRounds: number;
  dynamicTasksCount: number;
  maxDynamicTasks: number;
  crossVerification?: CrossVerificationReport;
  createdAt: string;
  updatedAt: string;
}

export interface DynamicReplanningResult {
  needsNewTasks: boolean;
  reason: string;
  newTasks: SubAgentTaskRecord[];
}

export interface DagValidationResult {
  valid: boolean;
  cycle?: string[];
  error?: string;
}

export function checkDagCycles(tasks: Array<{ taskId: string; dependsOn: string[] }>): DagValidationResult {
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
        // Unknown dependency, not a cycle, but skip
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

