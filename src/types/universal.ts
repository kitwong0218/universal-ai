export type AgentId = "orchestrator" | "research" | "coding" | "data" | "executor";
export type AgentStatus = "active" | "extensible";
export type FreeModelId = "gemini-helium" | "gemini-3.5-flash-lite";
export type ModelId = FreeModelId | `ollama:${string}` | `openai:${string}` | string;
export type ModelProviderId = "gemini" | "ollama" | "openai_compat";
export type FallbackProviderKey = "gemini-3.5-flash-lite" | "openai_compat" | "ollama";

export interface FallbackConfig {
  enabled: boolean;
  order: FallbackProviderKey[];
}

export interface ModelCatalogInfo {
  defaultModel: string;
  gemini: {
    configured: boolean;
    models: Array<{ id: FreeModelId; label: string; description: string }>;
  };
  ollama: {
    configured: boolean;
    reachable: boolean;
    endpointLabel: string;
    defaultModel: string;
    models: string[];
  };
  openaiCompat: {
    configured: boolean;
    endpointLabel: string;
    defaultModel: string;
  };
  defaultFallbackConfig: FallbackConfig;
}

export type WorkspaceView = "chat" | "planner" | "collab" | "memory" | "tools" | "agents" | "guide";

export interface AgentDefinition {
  id: AgentId;
  name: string;
  role: string;
  description: string;
  status: AgentStatus;
  capabilities: string[];
  defaultTools: {
    search: boolean;
    codeExecution: boolean;
    memory: boolean;
    externalApis: boolean;
  };
  inputContract: string;
  outputContract: string;
  futureExtensions: string[];
}

export type MemoryCategory = "knowledge" | "project" | "progress";

export interface MemoryItem {
  id: string;
  schemaVersion?: number;
  title: string;
  category: MemoryCategory;
  content: string;
  tags: string[];
  authorized: boolean;
  source: "manual" | "agent_proposed";
  verified?: boolean;
  confidence?: "verified" | "provisional" | "user_asserted";
  conflictWarning?: string;
  createdAt: string;
  updatedAt: string;
}

export interface MemoryProposal {
  id: string;
  title: string;
  category: MemoryCategory;
  content: string;
  tags: string[];
  reason: string;
  decision?: "accepted" | "rejected";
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

export interface ChatMessage {
  id: string;
  role: "user" | "assistant";
  content: string;
  timestamp: string;
  agentId?: AgentId;
  agentName?: string;
  model?: string;
  usedModel?: string;
  requestedModel?: string;
  fallbackUsed?: boolean;
  fallbackReason?: string;
  trace?: TraceStepItem[];
  citations?: CitationItem[];
  memoryProposals?: MemoryProposal[];
  durationMs?: number;
  error?: string;
}

export interface ChatSession {
  id: string;
  title: string;
  agentId: AgentId;
  createdAt: string;
  updatedAt: string;
  messages: ChatMessage[];
}

export type PlanStepStatus = "pending" | "running" | "done" | "error";
export type ToolHint = "none" | "search" | "code" | "memory" | "external_api";

export interface TaskStep {
  id: string;
  title: string;
  description: string;
  assignedAgent: AgentId;
  toolHint: ToolHint;
  dependsOn: string[];
  status: PlanStepStatus;
  output?: string;
  trace?: TraceStepItem[];
  citations?: CitationItem[];
  error?: string;
  durationMs?: number;
  executedAt?: string;
}

export interface TaskPlan {
  id: string;
  goal: string;
  summary: string;
  model: string;
  steps: TaskStep[];
  createdAt: string;
  updatedAt: string;
}

export interface ExternalToolConfig {
  id: string;
  name: string;
  description: string;
  url: string;
  method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  enabled: boolean;
  headers?: Record<string, string>;
  sideEffect?: "read" | "write";
  allowAutoRetry?: boolean;
}

export interface SandboxExecutionResult {
  success: boolean;
  stdout: string[];
  returnValue: string;
  durationMs: number;
  error?: string;
}

export interface ExternalApiResult {
  ok: boolean;
  status: number;
  statusText: string;
  url: string;
  contentType: string;
  data: unknown;
  truncated: boolean;
  durationMs: number;
  error?: string;
  sideEffect?: "read" | "write";
  idempotencyKey?: string;
  ledgerStatus?: "pending" | "succeeded" | "failed" | "uncertain_side_effect";
  replayedFromCache?: boolean;
  requiresUserConfirmation?: boolean;
}

export interface AuthenticatedUser {
  id: string;
  username: string;
  role: "user";
  createdAt: string;
  updatedAt: string;
}

export interface PlatformHealth {
  ok: boolean;
  platform: string;
  authModel?: "anonymous_hmac_session" | "authenticated_account";
  authLevel?: "anonymous_session" | "authenticated_user" | "admin_token";
  isAuthenticatedUser?: boolean;
  user?: AuthenticatedUser | null;
  geminiConfigured: boolean;
  defaultModel: FreeModelId;
  availableModels: FreeModelId[];
  defaultFallbackOrder?: FallbackProviderKey[];
}
