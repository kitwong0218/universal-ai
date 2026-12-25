import type {
  AgentDefinition,
  AgentId,
  AuthenticatedUser,
  CitationItem,
  ExternalApiResult,
  ExternalToolConfig,
  FallbackConfig,
  MemoryItem,
  MemoryProposal,
  ModelCatalogInfo,
  ModelId,
  PlatformHealth,
  SandboxExecutionResult,
  TaskStep,
  TraceStepItem,
} from "../types/universal";
import type {
  CollaborativePlanResponse,
  CrossVerificationReport,
  DagValidationResult,
  DynamicReplanningResult,
  SubAgentTaskRecord,
} from "../types/collaborative";

async function postJson<T>(url: string, body: unknown, signal?: AbortSignal): Promise<T> {
  const response = await fetch(url, {
    method: "POST",
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/json",
      "X-Requested-With": "UniversalAI",
    },
    body: JSON.stringify(body),
    signal,
  });

  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    const message =
      payload && typeof payload.error === "string"
        ? payload.error
        : `请求失败（HTTP ${response.status}）`;
    throw new Error(message);
  }
  return payload as T;
}

export async function fetchHealth(): Promise<PlatformHealth> {
  const res = await fetch("/api/health", { credentials: "same-origin" });
  if (!res.ok) {
    throw new Error("无法连接到后端服务。");
  }
  return (await res.json()) as PlatformHealth;
}

export async function fetchAgents(): Promise<AgentDefinition[]> {
  const res = await fetch("/api/agents", { credentials: "same-origin" });
  if (!res.ok) {
    throw new Error("无法加载 Agent 注册表。");
  }
  const data = (await res.json()) as { agents: AgentDefinition[] };
  return data.agents;
}

export async function fetchModelCatalog(): Promise<ModelCatalogInfo> {
  const res = await fetch("/api/models", {
    credentials: "same-origin",
    headers: { "X-Requested-With": "UniversalAI" },
  });
  if (!res.ok) {
    throw new Error("无法加载可用模型列表。");
  }
  return (await res.json()) as ModelCatalogInfo;
}

export interface AgentChatResponse {
  reply: string;
  agentId: AgentId;
  agentName: string;
  model: string;
  usedModel?: string;
  requestedModel?: string;
  fallbackUsed?: boolean;
  fallbackReason?: string;
  trace: TraceStepItem[];
  citations: CitationItem[];
  memoryProposals: MemoryProposal[];
  durationMs: number;
}

export async function sendAgentChat(params: {
  prompt: string;
  agentId: AgentId;
  model: ModelId;
  fallbackConfig?: FallbackConfig;
  history: Array<{ role: "user" | "assistant"; content: string }>;
  memories: MemoryItem[];
  externalTools: ExternalToolConfig[];
  toolToggles: {
    search: boolean;
    codeExecution: boolean;
    memory: boolean;
    externalApis: boolean;
  };
  signal?: AbortSignal;
}): Promise<AgentChatResponse> {
  const { signal, ...payload } = params;
  return postJson<AgentChatResponse>("/api/agent/chat", payload, signal);
}

export async function decomposeGoal(params: {
  goal: string;
  model: ModelId;
  fallbackConfig?: FallbackConfig;
  memories: MemoryItem[];
  signal?: AbortSignal;
}): Promise<{
  summary: string;
  steps: Array<{
    id: string;
    title: string;
    description: string;
    assignedAgent: AgentId;
    toolHint: TaskStep["toolHint"];
    dependsOn: string[];
  }>;
  model: string;
}> {
  const { signal, ...payload } = params;
  return postJson("/api/planner/decompose", payload, signal);
}

export async function executeTaskStep(params: {
  goal: string;
  step: TaskStep;
  previousResults: Array<{ title: string; result: string }>;
  planId?: string;
  model: ModelId;
  fallbackConfig?: FallbackConfig;
  memories: MemoryItem[];
  externalTools: ExternalToolConfig[];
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
  const { signal, ...payload } = params;
  return postJson("/api/planner/execute-step", payload, signal);
}

export async function runSandboxCode(code: string, signal?: AbortSignal): Promise<SandboxExecutionResult> {
  return postJson<SandboxExecutionResult>("/api/tools/code-exec", { code }, signal);
}

export async function invokeExternalApiTool(params: {
  url: string;
  method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  headers?: Record<string, string>;
  body?: unknown;
  workflowId?: string;
  taskId?: string;
  authorizationId?: string;
  userConfirmedUncertainRetry?: boolean;
  signal?: AbortSignal;
}): Promise<ExternalApiResult> {
  const { signal, ...payload } = params;
  return postJson<ExternalApiResult>("/api/tools/external-api", payload, signal);
}

export async function authorizeExternalWrite(params: {
  authorizationId: string;
  decision: "confirm" | "cancel";
}): Promise<{ ok: boolean; code: string; authorization?: { id: string; status: string } }> {
  return postJson("/api/tools/external-api/authorize", params);
}

export async function decomposeCollaborativeGoal(params: {
  workflowId?: string;
  userGoal: string;
  model: ModelId;
  fallbackConfig?: FallbackConfig;
  memories: MemoryItem[];
  signal?: AbortSignal;
}): Promise<CollaborativePlanResponse> {
  const { signal, ...payload } = params;
  return postJson<CollaborativePlanResponse>("/api/collaborative/decompose", payload, signal);
}

export async function executeSubAgentTaskApi(params: {
  workflowId: string;
  task: SubAgentTaskRecord;
  priorOutputs: Record<string, string>;
  model: ModelId;
  fallbackConfig?: FallbackConfig;
  memories: MemoryItem[];
  externalTools: ExternalToolConfig[];
  confirmedIdempotencyKeys?: string[];
  signal?: AbortSignal;
}): Promise<SubAgentTaskRecord> {
  const { signal, ...payload } = params;
  return postJson<SubAgentTaskRecord>("/api/collaborative/execute-task", payload, signal);
}

export async function evaluateDynamicReplanningApi(params: {
  workflowId?: string;
  userGoal: string;
  tasks: SubAgentTaskRecord[];
  dynamicRounds: number;
  dynamicTasksCount: number;
  model: ModelId;
  fallbackConfig?: FallbackConfig;
  memories: MemoryItem[];
  signal?: AbortSignal;
}): Promise<DynamicReplanningResult> {
  const { signal, ...payload } = params;
  return postJson<DynamicReplanningResult>("/api/collaborative/dynamic-replanning", payload, signal);
}

export async function verifyCrossAgentConsistencyApi(params: {
  workflowId?: string;
  userGoal: string;
  tasks: SubAgentTaskRecord[];
  model: ModelId;
  fallbackConfig?: FallbackConfig;
  signal?: AbortSignal;
}): Promise<CrossVerificationReport> {
  const { signal, ...payload } = params;
  return postJson<CrossVerificationReport>("/api/collaborative/verify-consistency", payload, signal);
}

export async function cancelSubAgentTaskApi(
  workflowId: string,
  taskId: string
): Promise<{ ok: boolean; taskId: string; workflowId: string; stopped: boolean }> {
  return postJson("/api/collaborative/cancel-task", { workflowId, taskId });
}

export async function cancelCollaborativeWorkflowApi(
  workflowId: string,
  taskIds: string[]
): Promise<{ ok: boolean; workflowId: string; cancelledCount: number }> {
  return postJson("/api/collaborative/cancel-workflow", { workflowId, taskIds });
}

export async function validateDagApi(tasks: Array<{ taskId: string; dependsOn: string[] }>): Promise<DagValidationResult> {
  return postJson<DagValidationResult>("/api/collaborative/validate-dag", { tasks });
}

export async function fetchStoredSessions(): Promise<import("../types/universal").ChatSession[]> {
  const res = await fetch("/api/storage/sessions", {
    credentials: "same-origin",
    headers: { "X-Requested-With": "UniversalAI" },
  });
  if (!res.ok) {
    throw new Error("无法加载本地历史会话。");
  }
  const data = (await res.json()) as { sessions?: import("../types/universal").ChatSession[] };
  return Array.isArray(data.sessions) ? data.sessions : [];
}

export async function fetchStoredSession(
  id: string
): Promise<import("../types/universal").ChatSession | null> {
  const res = await fetch(`/api/storage/sessions/${encodeURIComponent(id)}`, {
    credentials: "same-origin",
    headers: { "X-Requested-With": "UniversalAI" },
  });
  if (res.status === 404) return null;
  if (!res.ok) {
    throw new Error("无法读取目标历史会话。");
  }
  const data = (await res.json()) as { session?: import("../types/universal").ChatSession };
  return data.session ?? null;
}

export async function saveSessionToDisk(
  session: import("../types/universal").ChatSession
): Promise<import("../types/universal").ChatSession> {
  const data = await postJson<{ ok: boolean; session: import("../types/universal").ChatSession }>(
    "/api/storage/sessions/save",
    { session }
  );
  return data.session;
}

export async function renameSessionOnDisk(
  id: string,
  title: string
): Promise<import("../types/universal").ChatSession | null> {
  const data = await postJson<{ ok: boolean; session?: import("../types/universal").ChatSession }>(
    "/api/storage/sessions/rename",
    { id, title }
  );
  return data.session ?? null;
}

export async function deleteSessionOnDisk(id: string): Promise<boolean> {
  const data = await postJson<{ ok: boolean; deleted: boolean }>(
    "/api/storage/sessions/delete",
    { id }
  );
  return Boolean(data.deleted);
}

export async function fetchStoredMemories(): Promise<MemoryItem[]> {
  const res = await fetch("/api/storage/memories", {
    credentials: "same-origin",
    headers: { "X-Requested-With": "UniversalAI" },
  });
  if (!res.ok) {
    throw new Error("无法加载本地长期记忆。");
  }
  const data = (await res.json()) as { items?: MemoryItem[] };
  return Array.isArray(data.items) ? data.items : [];
}

export async function saveMemoriesToDisk(items: MemoryItem[]): Promise<MemoryItem[]> {
  const data = await postJson<{ ok: boolean; items: MemoryItem[] }>(
    "/api/storage/memories/save",
    { items }
  );
  return Array.isArray(data.items) ? data.items : items;
}

export async function authorizeMemoryOnDisk(
  id: string,
  authorized: boolean
): Promise<MemoryItem | null> {
  const data = await postJson<{ ok: boolean; item?: MemoryItem }>(
    "/api/storage/memories/authorize",
    { id, authorized }
  );
  return data.item ?? null;
}

export async function fetchStoredExternalTools(): Promise<ExternalToolConfig[]> {
  const res = await fetch("/api/storage/external-tools", {
    credentials: "same-origin",
    headers: { "X-Requested-With": "UniversalAI" },
  });
  if (!res.ok) {
    throw new Error("无法加载本地外部工具配置。");
  }
  const data = (await res.json()) as { tools?: ExternalToolConfig[] };
  return Array.isArray(data.tools) ? data.tools : [];
}

export async function saveExternalToolsToDisk(
  tools: ExternalToolConfig[]
): Promise<ExternalToolConfig[]> {
  const data = await postJson<{ ok: boolean; tools: ExternalToolConfig[] }>(
    "/api/storage/external-tools/save",
    { tools }
  );
  return Array.isArray(data.tools) ? data.tools : tools;
}

export interface AuthStateResponse {
  ok: boolean;
  authModel: "anonymous_hmac_session" | "authenticated_account";
  authLevel?: string;
  isAuthenticatedUser: boolean;
  user: AuthenticatedUser | null;
}

export async function fetchAuthMe(): Promise<AuthStateResponse> {
  const res = await fetch("/api/auth/me", {
    credentials: "same-origin",
    headers: { "X-Requested-With": "UniversalAI" },
  });
  if (!res.ok) {
    throw new Error("无法获取当前账户登录状态。");
  }
  return (await res.json()) as AuthStateResponse;
}

export async function registerAccountApi(params: {
  username: string;
  password: string;
  claimAnonymousData?: boolean;
}): Promise<{
  ok: boolean;
  user: AuthenticatedUser;
  recoveryCode: string;
  migratedCounts: { migratedSessions: number; migratedMemories: number; migratedTools: number };
}> {
  return postJson("/api/auth/register", params);
}

export async function loginAccountApi(params: {
  username: string;
  password: string;
  claimAnonymousData?: boolean;
}): Promise<{
  ok: boolean;
  user: AuthenticatedUser;
  migratedCounts: { migratedSessions: number; migratedMemories: number; migratedTools: number };
}> {
  return postJson("/api/auth/login", params);
}

export async function recoverAccountApi(params: {
  username: string;
  recoveryCode: string;
  newPassword: string;
}): Promise<{
  ok: boolean;
  user: AuthenticatedUser;
  newRecoveryCode: string;
}> {
  return postJson("/api/auth/recover", params);
}

export async function logoutAccountApi(): Promise<AuthStateResponse> {
  return postJson("/api/auth/logout", {});
}

export async function scanOpportunitiesApi(params?: {
  query?: string;
  verifyLiveUrls?: boolean;
}): Promise<{ ok: boolean; report: Record<string, unknown> }> {
  return postJson("/api/opportunities/scan", params ?? {});
}

