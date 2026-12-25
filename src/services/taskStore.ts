import type { AgentId, ChatSession, TaskPlan } from "../types/universal";
import type { CollaborativeSessionPlan } from "../types/collaborative";

const SESSIONS_KEY = "universal_ai_sessions_v1";
const PLANS_KEY = "universal_ai_plans_v1";
const COLLAB_PLANS_KEY = "universal_ai_collab_plans_v1";

export function createNewSession(agentId: AgentId = "orchestrator"): ChatSession {
  const now = new Date().toISOString();
  return {
    id: `sess-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`,
    title: "新对话",
    agentId,
    createdAt: now,
    updatedAt: now,
    messages: [],
  };
}

export function loadSessions(): ChatSession[] {
  try {
    const raw = localStorage.getItem(SESSIONS_KEY);
    if (!raw) return [createNewSession()];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed) || parsed.length === 0) return [createNewSession()];
    return parsed;
  } catch {
    return [createNewSession()];
  }
}

export function saveSessions(sessions: ChatSession[]): void {
  try {
    localStorage.setItem(SESSIONS_KEY, JSON.stringify(sessions.slice(0, 30)));
  } catch {
    // Ignore quota errors gracefully
  }
}

export function loadPlans(): TaskPlan[] {
  try {
    const raw = localStorage.getItem(PLANS_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.map((plan: TaskPlan) => ({
      ...plan,
      steps: Array.isArray(plan.steps)
        ? plan.steps.map((step) =>
            step.status === "running"
              ? {
                  ...step,
                  status: "error",
                  error:
                    step.error ||
                    "页面刷新或连接中断，执行已中止。若步骤涉及外部调用，请确认状态后再手动重试。",
                }
              : step
          )
        : [],
    }));
  } catch {
    return [];
  }
}

export function savePlans(plans: TaskPlan[]): void {
  try {
    localStorage.setItem(PLANS_KEY, JSON.stringify(plans.slice(0, 40)));
  } catch {
    // Ignore quota errors gracefully
  }
}

export function loadCollaborativePlans(): CollaborativeSessionPlan[] {
  try {
    const raw = localStorage.getItem(COLLAB_PLANS_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.map((plan: CollaborativeSessionPlan) => ({
      ...plan,
      dynamicRounds: Number(plan.dynamicRounds) || 0,
      maxDynamicRounds: Number(plan.maxDynamicRounds) || 2,
      dynamicTasksCount: Number(plan.dynamicTasksCount) || 0,
      maxDynamicTasks: Number(plan.maxDynamicTasks) || 4,
      tasks: Array.isArray(plan.tasks)
        ? plan.tasks.map((task) =>
            task.status === "running"
              ? {
                  ...task,
                  status: "cancelled",
                  error:
                    task.error ||
                    "页面刷新或连接中断，任务已中止。若涉及外部副作用请核实后再手动重试。",
                }
              : task
          )
        : [],
    }));
  } catch {
    return [];
  }
}

export function saveCollaborativePlans(plans: CollaborativeSessionPlan[]): void {
  try {
    localStorage.setItem(COLLAB_PLANS_KEY, JSON.stringify(plans.slice(0, 40)));
  } catch {
    // Ignore quota errors
  }
}
