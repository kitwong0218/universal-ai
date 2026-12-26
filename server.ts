import "dotenv/config";
import crypto from "node:crypto";
import express from "express";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DEFAULT_MODEL, FREE_MODELS, formatGeminiError, isAbortLikeError, isGeminiConfigured } from "./server/gemini.ts";
import { DEFAULT_FALLBACK_ORDER, getModelCatalog } from "./server/llmProvider.ts";
import { isGeminiTestMockEnabled } from "./server/testGeminiMock.ts";
import { getPublicAgentRegistry } from "./server/agents/registry.ts";
import { executeConfirmedStewardAction, runOrchestrator } from "./server/agents/orchestrator.ts";
import { decomposeTaskGoal, executePlanStep } from "./server/agents/planner.ts";
import {
  WorkflowSecurityError,
  decomposeCollaborativeTasks,
  executeSubAgentTask,
  evaluateDynamicReplanning,
  verifyCrossAgentConsistency,
  cancelActiveTask,
  cancelAllTasks,
  cancelAllActiveTasksOnShutdown,
  checkDagCycles,
  verifyWorkflowOwner,
} from "./server/agents/collaborative.ts";
import {
  configureSandboxShutdownHooks,
  executeInSandbox,
  isSandboxShuttingDown,
  shutdownAllSandboxes,
} from "./server/tools/sandbox.ts";
import { callExternalApi } from "./server/tools/externalApi.ts";
import { resolveExternalToolPolicy, type ExternalToolConfig } from "./server/tools/definitions.ts";
import {
  consumeWriteAuthorization,
  decideWriteAuthorization,
  issueWriteAuthorizationResult,
} from "./server/tools/writeAuthorization.ts";
import { validateIdempotencyScopeField } from "./server/tools/executionLedger.ts";
import { createBoundedRateLimiter } from "./server/rateLimiter.ts";
import { sanitizeString } from "./server/security.ts";
import {
  LocalStorageSecurityError,
  authorizeStoredMemoryForOwner,
  deleteStoredExternalToolForOwner,
  deleteStoredMemoryForOwner,
  deleteStoredSessionForOwner,
  getStoredSessionForOwner,
  listStoredExternalToolsForOwner,
  listStoredMemoriesForOwner,
  listStoredOpportunitiesForOwner,
  listStoredSessionsForOwner,
  migrateAnonymousOwnerDataToUser,
  renameStoredSessionForOwner,
  sanitizeExternalToolConfig,
  sanitizeUntrustedMemories,
  saveStoredExternalToolsForOwner,
  saveStoredMemoriesForOwner,
  saveStoredOpportunitiesForOwner,
  saveStoredSessionForOwner,
  verifyStoredMemoryByServer,
} from "./server/storage/localStore.ts";
import {
  AccountAuthError,
  type PublicUserIdentity,
  authenticateUserAccount,
  getVerifiedUserByTokenVersion,
  recoverUserAccount,
  registerUserAccount,
  revokeUserSessions,
  toOwnerStorageId,
} from "./server/auth/accountStore.ts";
import {
  requestOpportunityActionAuthorization,
  scanAndEvaluateOpportunities,
  verifyOpportunitySource,
} from "./server/tools/opportunityScanner.ts";
import { cleanupOldLogs, getHostHealthMetrics, writeAppLog } from "./server/logger.ts";
import { cleanupOldInboxFiles } from "./server/tools/workspaceFiles.ts";
import { setSecurityAlertPushHandler } from "./server/securityAlert.ts";
import {
  listBackups,
  startDailyBackupScheduler,
  stopDailyBackupScheduler,
} from "./server/backupManager.ts";
import {
  AUTH_COOKIE_NAME,
  AUTH_TTL_SECONDS,
  SESSION_COOKIE_NAME,
  SESSION_TTL_SECONDS,
  apiCsrfAndCorsMiddleware,
  createSessionManager,
  isTrustedHttpsRequest,
  resolveSessionSigningKey,
  resolveTrustProxyConfig,
} from "./server/sessionSecurity.ts";
import {
  isWhatsAppConnected,
  sendWhatsAppOwnerText,
  startWhatsAppBot,
  stopWhatsAppBot,
} from "./server/whatsappBot.ts";
import {
  listPendingConfirmations,
  resolvePendingConfirmation,
  setConfirmationExecutor,
} from "./server/tools/confirmationLock.ts";
import { getUsageSnapshot } from "./server/tools/usageQuota.ts";
import {
  getSchedulerCountForOwner,
  isValidSchedulerOwnerId,
  listScheduledTasksForOwner,
  setSchedulerPushHandler,
  setSchedulerTaskRunner,
  startScheduler,
  stopScheduler,
} from "./server/tools/scheduler.ts";
import { listLessons, listSkillPlaybooks } from "./server/evolution.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST?.trim() || "127.0.0.1";
const isProduction = process.env.NODE_ENV === "production";

const SESSION_SIGNING_KEY = resolveSessionSigningKey({ isProduction });
const sessionManager = createSessionManager(SESSION_SIGNING_KEY);

interface RequestWithTrustedSession extends express.Request {
  trustedSessionId?: string;
  authenticatedUser?: PublicUserIdentity | null;
  effectiveOwnerId?: string;
}

function buildCookieHeader(
  req: express.Request,
  name: string,
  value: string,
  maxAgeSeconds: number
): string {
  const isHttps = isTrustedHttpsRequest(req);
  return [
    `${name}=${value}`,
    "Path=/",
    "HttpOnly",
    isHttps ? "SameSite=None; Secure; Partitioned" : "SameSite=Lax",
    `Max-Age=${maxAgeSeconds}`,
  ].join("; ");
}

function sessionMiddleware(
  req: RequestWithTrustedSession,
  res: express.Response,
  next: express.NextFunction
) {
  const verified = sessionManager.parseAndVerifyCookieHeader(req.headers.cookie);
  let sessionId = verified?.sessionId;
  if (!sessionId) {
    sessionId = crypto.randomUUID();
    const signedToken = sessionManager.signSessionToken(sessionId);
    res.append("Set-Cookie", buildCookieHeader(req, SESSION_COOKIE_NAME, signedToken, SESSION_TTL_SECONDS));
  }

  let authenticatedUser: PublicUserIdentity | null = null;
  const verifiedAuth = sessionManager.parseAndVerifyAuthCookieHeader(req.headers.cookie);
  if (verifiedAuth) {
    authenticatedUser = getVerifiedUserByTokenVersion(
      verifiedAuth.userId,
      verifiedAuth.tokenVersion
    );
  }
  if (!authenticatedUser && typeof req.headers.cookie === "string" && req.headers.cookie.includes(`${AUTH_COOKIE_NAME}=`)) {
    res.append("Set-Cookie", buildCookieHeader(req, AUTH_COOKIE_NAME, "", 0));
  }

  req.trustedSessionId = sessionId;
  req.authenticatedUser = authenticatedUser;
  req.effectiveOwnerId = authenticatedUser ? toOwnerStorageId(authenticatedUser.id) : sessionId;
  next();
}

function attachRequestAbortSignal(
  req: express.Request,
  res: express.Response
): { controller: AbortController; dispose: () => void } {
  const controller = new AbortController();
  const onResClose = () => {
    if (!res.writableEnded) {
      controller.abort();
    }
  };
  const onReqAborted = () => {
    controller.abort();
  };
  res.on("close", onResClose);
  req.on("aborted", onReqAborted);

  const dispose = () => {
    res.off("close", onResClose);
    req.off("aborted", onReqAborted);
  };
  return { controller, dispose };
}

function handleServerError(
  res: express.Response,
  error: unknown,
  reqController?: AbortController
): void {
  if (reqController?.signal.aborted || isAbortLikeError(error)) {
    if (!res.headersSent) {
      res.status(499).json({ error: "请求已取消。", code: "CANCELLED" });
    }
    return;
  }
  if (
    error instanceof WorkflowSecurityError ||
    error instanceof LocalStorageSecurityError ||
    error instanceof AccountAuthError
  ) {
    res.status(error.statusCode).json({ error: error.message, code: error.code });
    return;
  }
  const formatted = formatGeminiError(error);
  res.status(formatted.statusCode).json({ error: formatted.message, code: formatted.code });
}

async function startServer() {
  configureSandboxShutdownHooks({ autoExit: false });
  setConfirmationExecutor(executeConfirmedStewardAction);
  setSchedulerPushHandler(sendWhatsAppOwnerText);
  setSecurityAlertPushHandler(sendWhatsAppOwnerText);
  setSchedulerTaskRunner(async (task) => {
    if (!isValidSchedulerOwnerId(task.ownerSessionId)) {
      throw new Error(`定时任务 ${task.id} 缺少合法的 ownerSessionId，已拒绝执行以防跨用户数据泄露。`);
    }
    const ownerSessionId = task.ownerSessionId;
    const { verifiedItems } = listStoredMemoriesForOwner(ownerSessionId);
    const res = await runOrchestrator({
      prompt: task.prompt,
      agentId: "orchestrator",
      memories: verifiedItems.filter((m) => m.authorized),
      externalTools: listStoredExternalToolsForOwner(ownerSessionId),
      executionContext: {
        sessionId: ownerSessionId,
        workflowId: "proactive-schedule",
        taskId: task.id,
        isScheduled: true,
        requireWriteConfirmation: true,
      },
    });
    return {
      reply: res.reply,
      pendingConfirmations: res.pendingConfirmations,
    };
  });

  const app = express();
  app.disable("x-powered-by");
  app.set("trust proxy", resolveTrustProxyConfig());

  // Security headers (intentionally omit X-Frame-Options for AI Studio iframe preview compatibility)
  app.use((req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "same-origin");
    res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    res.setHeader("Cross-Origin-Opener-Policy", "same-origin-allow-popups");
    if (req.path.startsWith("/api")) {
      res.setHeader("Cache-Control", "no-store");
    }
    next();
  });

  // Bounded dual-key (IP + session) sliding-window rate limiters with safe eviction
  const apiRateLimiter = createBoundedRateLimiter({
    scope: "api",
    maxRequests: 180,
    ipMaxRequests: 360,
    maxKeys: 2000,
  });
  const authRateLimiter = createBoundedRateLimiter({
    scope: "auth",
    maxRequests: 25,
    ipMaxRequests: 50,
    maxKeys: 1000,
  });
  const codeExecRateLimiter = createBoundedRateLimiter({
    scope: "code-exec",
    maxRequests: 30,
    ipMaxRequests: 60,
    maxKeys: 1000,
  });
  const externalApiRateLimiter = createBoundedRateLimiter({
    scope: "external-api",
    maxRequests: 45,
    ipMaxRequests: 90,
    maxKeys: 1000,
  });

  const hasValidAdminConfirmToken = (req: express.Request): boolean => {
    const expected = process.env.ADMIN_CONFIRM_TOKEN?.trim();
    if (!expected) return false;
    const providedRaw = req.headers["x-admin-confirm-token"];
    const provided = typeof providedRaw === "string" ? providedRaw.trim() : "";
    if (!provided || provided.length !== expected.length) return false;
    try {
      return crypto.timingSafeEqual(Buffer.from(provided, "utf8"), Buffer.from(expected, "utf8"));
    } catch {
      return false;
    }
  };

  app.use(express.json({ limit: "1mb" }));
  app.use("/api", apiCsrfAndCorsMiddleware);
  app.use("/api", sessionMiddleware);
  app.use("/api", apiRateLimiter.handler);
  app.use("/api/auth", authRateLimiter.handler);
  app.use("/api/tools/code-exec", codeExecRateLimiter.handler);
  app.use("/api/tools/external-api", externalApiRateLimiter.handler);

  // Health & platform status (explicitly distinguishes anonymous HMAC session vs authenticated user account)
  app.get("/api/health", (req: RequestWithTrustedSession, res) => {
    const isAuthenticatedUser = Boolean(req.authenticatedUser);
    res.json({
      ok: true,
      platform: "Universal AI",
      authModel: isAuthenticatedUser ? "authenticated_account" : "anonymous_hmac_session",
      authLevel: isAuthenticatedUser ? "authenticated_user" : "anonymous_session",
      isAuthenticatedUser,
      user: req.authenticatedUser ?? null,
      geminiConfigured: isGeminiConfigured(),
      geminiMockMode: isGeminiTestMockEnabled(),
      defaultModel: DEFAULT_MODEL,
      availableModels: FREE_MODELS,
      defaultFallbackOrder: DEFAULT_FALLBACK_ORDER,
    });
  });

  // Account authentication, session recovery & token revocation routes
  app.get("/api/auth/me", (req: RequestWithTrustedSession, res) => {
    const isAuthenticatedUser = Boolean(req.authenticatedUser);
    res.setHeader("Cache-Control", "no-store");
    res.json({
      ok: true,
      authModel: isAuthenticatedUser ? "authenticated_account" : "anonymous_hmac_session",
      authLevel: isAuthenticatedUser ? "authenticated_user" : "anonymous_session",
      isAuthenticatedUser,
      user: req.authenticatedUser ?? null,
    });
  });

  app.post("/api/auth/register", (req: RequestWithTrustedSession, res) => {
    try {
      const created = registerUserAccount({
        username: req.body?.username,
        password: req.body?.password,
      });
      const signedAuth = sessionManager.signAuthToken(created.user.id, created.tokenVersion);
      res.append("Set-Cookie", buildCookieHeader(req, AUTH_COOKIE_NAME, signedAuth, AUTH_TTL_SECONDS));

      let migratedCounts = { migratedSessions: 0, migratedMemories: 0, migratedTools: 0 };
      // Only migrate from HMAC-verified uai_sid cookie of the current request (NEVER client-supplied IDs)
      if (req.body?.claimAnonymousData === true && req.trustedSessionId) {
        migratedCounts = migrateAnonymousOwnerDataToUser(
          req.trustedSessionId,
          toOwnerStorageId(created.user.id)
        );
      }

      res.status(201).json({
        ok: true,
        authModel: "authenticated_account",
        isAuthenticatedUser: true,
        user: created.user,
        recoveryCode: created.recoveryCode,
        migratedCounts,
      });
    } catch (error) {
      handleServerError(res, error);
    }
  });

  app.post("/api/auth/login", (req: RequestWithTrustedSession, res) => {
    try {
      const verified = authenticateUserAccount({
        username: req.body?.username,
        password: req.body?.password,
      });
      const signedAuth = sessionManager.signAuthToken(verified.user.id, verified.tokenVersion);
      res.append("Set-Cookie", buildCookieHeader(req, AUTH_COOKIE_NAME, signedAuth, AUTH_TTL_SECONDS));

      let migratedCounts = { migratedSessions: 0, migratedMemories: 0, migratedTools: 0 };
      if (req.body?.claimAnonymousData === true && req.trustedSessionId) {
        migratedCounts = migrateAnonymousOwnerDataToUser(
          req.trustedSessionId,
          toOwnerStorageId(verified.user.id)
        );
      }

      res.json({
        ok: true,
        authModel: "authenticated_account",
        isAuthenticatedUser: true,
        user: verified.user,
        migratedCounts,
      });
    } catch (error) {
      handleServerError(res, error);
    }
  });

  app.post("/api/auth/recover", (req: RequestWithTrustedSession, res) => {
    try {
      const recovered = recoverUserAccount({
        username: req.body?.username,
        recoveryCode: req.body?.recoveryCode,
        newPassword: req.body?.newPassword,
      });
      const signedAuth = sessionManager.signAuthToken(recovered.user.id, recovered.tokenVersion);
      res.append("Set-Cookie", buildCookieHeader(req, AUTH_COOKIE_NAME, signedAuth, AUTH_TTL_SECONDS));
      res.json({
        ok: true,
        authModel: "authenticated_account",
        isAuthenticatedUser: true,
        user: recovered.user,
        newRecoveryCode: recovered.newRecoveryCode,
      });
    } catch (error) {
      handleServerError(res, error);
    }
  });

  app.post("/api/auth/logout", (req: RequestWithTrustedSession, res) => {
    if (req.authenticatedUser) {
      revokeUserSessions(req.authenticatedUser.id);
    }
    res.append("Set-Cookie", buildCookieHeader(req, AUTH_COOKIE_NAME, "", 0));
    res.json({
      ok: true,
      authModel: "anonymous_hmac_session",
      authLevel: "anonymous_session",
      isAuthenticatedUser: false,
      user: null,
    });
  });

  // Model catalog & local Ollama discovery (never leaks secrets or API keys)
  app.get("/api/models", async (_req, res) => {
    try {
      res.setHeader("Cache-Control", "no-store");
      const catalog = await getModelCatalog();
      res.json(catalog);
    } catch (error) {
      handleServerError(res, error);
    }
  });

  // Public Multi-Agent Registry
  app.get("/api/agents", (_req, res) => {
    res.json({ agents: getPublicAgentRegistry() });
  });

  // Master Agent & Sub-Agent Execution Endpoint
  app.post("/api/agent/chat", async (req: RequestWithTrustedSession, res) => {
    const { controller: reqController, dispose } = attachRequestAbortSignal(req, res);
    try {
      const ownerId = req.effectiveOwnerId || req.trustedSessionId;
      if (!ownerId) {
        res.status(403).json({ error: "缺少可信会话身份。", code: "SESSION_REQUIRED" });
        return;
      }
      const body = req.body ?? {};
      const inlineTools = Array.isArray(body.externalTools)
        ? body.externalTools
            .map((t: unknown) => sanitizeExternalToolConfig(t))
            .filter((t: ExternalToolConfig | null): t is ExternalToolConfig => t !== null)
        : [];
      const result = await runOrchestrator({
        prompt: String(body.prompt ?? ""),
        agentId: body.agentId,
        model: body.model,
        fallbackConfig: body.fallbackConfig,
        history: Array.isArray(body.history) ? body.history : [],
        memories: sanitizeUntrustedMemories(body.memories, ownerId),
        externalTools: inlineTools,
        toolToggles: body.toolToggles,
        signal: reqController.signal,
        executionContext: {
          sessionId: ownerId,
          workflowId: sanitizeString(body.workflowId, 64) || "chat",
          taskId: sanitizeString(body.taskId, 64) || "chat-turn",
          requireWriteConfirmation: true,
          confirmedIdempotencyKeys: Array.isArray(body.confirmedIdempotencyKeys)
            ? body.confirmedIdempotencyKeys.map(String)
            : undefined,
        },
      });
      res.json(result);
    } catch (error) {
      handleServerError(res, error, reqController);
    } finally {
      dispose();
    }
  });

  // Task Planner: Decompose Goal into Structured Steps
  app.post("/api/planner/decompose", async (req: RequestWithTrustedSession, res) => {
    const { controller: reqController, dispose } = attachRequestAbortSignal(req, res);
    try {
      const ownerId = req.effectiveOwnerId || req.trustedSessionId;
      const body = req.body ?? {};
      const plan = await decomposeTaskGoal({
        goal: String(body.goal ?? ""),
        model: body.model,
        fallbackConfig: body.fallbackConfig,
        memories: sanitizeUntrustedMemories(body.memories, ownerId),
        signal: reqController.signal,
      });
      res.json(plan);
    } catch (error) {
      handleServerError(res, error, reqController);
    } finally {
      dispose();
    }
  });

  // Task Planner: Execute Single Step
  app.post("/api/planner/execute-step", async (req: RequestWithTrustedSession, res) => {
    const { controller: reqController, dispose } = attachRequestAbortSignal(req, res);
    try {
      const ownerId = req.effectiveOwnerId || req.trustedSessionId;
      const body = req.body ?? {};
      if (!body.step || typeof body.step !== "object") {
        res.status(400).json({ error: "缺少待执行的任务步骤。", code: "BAD_REQUEST" });
        return;
      }
      const inlineTools = Array.isArray(body.externalTools)
        ? body.externalTools
            .map((t: unknown) => sanitizeExternalToolConfig(t))
            .filter((t: ExternalToolConfig | null): t is ExternalToolConfig => t !== null)
        : [];
      const result = await executePlanStep({
        goal: String(body.goal ?? ""),
        step: body.step,
        previousResults: Array.isArray(body.previousResults) ? body.previousResults : [],
        sessionId: ownerId,
        planId: sanitizeString(body.planId, 64) || "planner",
        model: body.model,
        fallbackConfig: body.fallbackConfig,
        memories: sanitizeUntrustedMemories(body.memories, ownerId),
        externalTools: inlineTools,
        requireWriteConfirmation: true,
        signal: reqController.signal,
      });
      res.json(result);
    } catch (error) {
      handleServerError(res, error, reqController);
    } finally {
      dispose();
    }
  });

  // Collaborative Multi-Agent: Decompose Goal into Sub-Agent Tasks (atomic owner claim before LLM)
  app.post("/api/collaborative/decompose", async (req: RequestWithTrustedSession, res) => {
    const { controller: reqController, dispose } = attachRequestAbortSignal(req, res);
    try {
      const ownerId = req.effectiveOwnerId || req.trustedSessionId;
      const body = req.body ?? {};
      const plan = await decomposeCollaborativeTasks({
        userGoal: String(body.userGoal ?? ""),
        sessionId: ownerId,
        workflowId: typeof body.workflowId === "string" ? body.workflowId : undefined,
        model: body.model,
        fallbackConfig: body.fallbackConfig,
        memories: sanitizeUntrustedMemories(body.memories, ownerId),
        signal: reqController.signal,
      });
      res.json(plan);
    } catch (error) {
      handleServerError(res, error, reqController);
    } finally {
      dispose();
    }
  });

  // Collaborative Multi-Agent: Execute Single Sub-Agent Task
  app.post("/api/collaborative/execute-task", async (req: RequestWithTrustedSession, res) => {
    const { controller: reqController, dispose } = attachRequestAbortSignal(req, res);
    try {
      const body = req.body ?? {};
      if (!body.task || typeof body.task !== "object") {
        res.status(400).json({ error: "缺少待执行的子任务对象。", code: "BAD_REQUEST" });
        return;
      }
      const workflowId = sanitizeString(body.workflowId, 64) || "default";
      const sessionId = req.effectiveOwnerId || req.trustedSessionId || "";
      const inlineTools = Array.isArray(body.externalTools)
        ? body.externalTools
            .map((t: unknown) => sanitizeExternalToolConfig(t))
            .filter((t: ExternalToolConfig | null): t is ExternalToolConfig => t !== null)
        : [];

      const result = await executeSubAgentTask({
        task: body.task,
        priorOutputs: body.priorOutputs && typeof body.priorOutputs === "object" ? body.priorOutputs : {},
        sessionId,
        workflowId,
        model: body.model,
        fallbackConfig: body.fallbackConfig,
        memories: sanitizeUntrustedMemories(body.memories, sessionId),
        externalTools: inlineTools,
        requireWriteConfirmation: true,
        confirmedIdempotencyKeys: Array.isArray(body.confirmedIdempotencyKeys)
          ? body.confirmedIdempotencyKeys.map(String)
          : undefined,
        signal: reqController.signal,
      });
      res.json(result);
    } catch (error) {
      handleServerError(res, error, reqController);
    } finally {
      dispose();
    }
  });

  // Collaborative Multi-Agent: Dynamic Replanning
  app.post("/api/collaborative/dynamic-replanning", async (req: RequestWithTrustedSession, res) => {
    const { controller: reqController, dispose } = attachRequestAbortSignal(req, res);
    try {
      const ownerId = req.effectiveOwnerId || req.trustedSessionId || "";
      const body = req.body ?? {};
      const workflowId = sanitizeString(body.workflowId, 64);
      if (workflowId && workflowId !== "default") {
        verifyWorkflowOwner({ sessionId: ownerId, workflowId });
      }
      const result = await evaluateDynamicReplanning({
        userGoal: String(body.userGoal ?? ""),
        tasks: Array.isArray(body.tasks) ? body.tasks : [],
        dynamicRounds: Number(body.dynamicRounds) || 0,
        dynamicTasksCount: Number(body.dynamicTasksCount) || 0,
        model: body.model,
        fallbackConfig: body.fallbackConfig,
        memories: sanitizeUntrustedMemories(body.memories, ownerId),
        signal: reqController.signal,
      });
      res.json(result);
    } catch (error) {
      handleServerError(res, error, reqController);
    } finally {
      dispose();
    }
  });

  // Collaborative Multi-Agent: Cross-Agent Consistency & Contradiction Verification
  app.post("/api/collaborative/verify-consistency", async (req: RequestWithTrustedSession, res) => {
    const { controller: reqController, dispose } = attachRequestAbortSignal(req, res);
    try {
      const ownerId = req.effectiveOwnerId || req.trustedSessionId || "";
      const body = req.body ?? {};
      const workflowId = sanitizeString(body.workflowId, 64);
      if (workflowId && workflowId !== "default") {
        verifyWorkflowOwner({ sessionId: ownerId, workflowId });
      }
      const result = await verifyCrossAgentConsistency({
        userGoal: String(body.userGoal ?? ""),
        tasks: Array.isArray(body.tasks) ? body.tasks : [],
        model: body.model,
        fallbackConfig: body.fallbackConfig,
        signal: reqController.signal,
      });
      res.json(result);
    } catch (error) {
      handleServerError(res, error, reqController);
    } finally {
      dispose();
    }
  });

  // Collaborative Multi-Agent: Cancel Active Sub-Agent Task (with session + workflow ownership check)
  app.post("/api/collaborative/cancel-task", (req: RequestWithTrustedSession, res) => {
    const taskId = typeof req.body?.taskId === "string" ? req.body.taskId : "";
    const workflowId = sanitizeString(req.body?.workflowId, 64) || "default";
    const sessionId = req.effectiveOwnerId || req.trustedSessionId || "";

    const result = cancelActiveTask({ sessionId, workflowId, taskId });
    if (result.forbidden) {
      res.status(403).json({
        ok: false,
        taskId,
        workflowId,
        stopped: false,
        error: result.error ?? "无权取消其他会话的任务。",
      });
      return;
    }
    res.json({ ok: true, taskId, workflowId, stopped: result.stopped });
  });

  // Collaborative Multi-Agent: Cancel Entire Active Workflow (with session + workflow ownership check)
  app.post("/api/collaborative/cancel-workflow", (req: RequestWithTrustedSession, res) => {
    const workflowId = sanitizeString(req.body?.workflowId, 64) || "default";
    const taskIds = Array.isArray(req.body?.taskIds) ? req.body.taskIds.map(String) : [];
    const sessionId = req.effectiveOwnerId || req.trustedSessionId || "";

    const result = cancelAllTasks({ sessionId, workflowId, taskIds });
    if (result.forbidden) {
      res.status(403).json({
        ok: false,
        workflowId,
        cancelledCount: 0,
        error: result.error ?? "无权取消其他会话的工作流。",
      });
      return;
    }
    res.json({ ok: true, workflowId, cancelledCount: result.cancelledCount });
  });

  // Collaborative Multi-Agent: Validate DAG for Cycles
  app.post("/api/collaborative/validate-dag", (req, res) => {
    const tasks = Array.isArray(req.body?.tasks) ? req.body.tasks : [];
    const result = checkDagCycles(tasks);
    res.json(result);
  });

  // Direct Tool Test: Sandboxed JavaScript Execution (Controlled internal endpoint)
  app.post("/api/tools/code-exec", async (req: RequestWithTrustedSession, res) => {
    if (!(req.effectiveOwnerId || req.trustedSessionId)) {
      res.status(403).json({ success: false, stdout: [], returnValue: "", durationMs: 0, error: "缺少可信会话身份。", code: "SESSION_REQUIRED" });
      return;
    }
    if (isSandboxShuttingDown()) {
      res.status(503).json({
        success: false,
        stdout: [],
        returnValue: "",
        durationMs: 0,
        error: "服务正在关闭，已停止接收新的沙箱执行任务。",
      });
      return;
    }
    const { controller: reqController, dispose } = attachRequestAbortSignal(req, res);
    try {
      const code = typeof req.body?.code === "string" ? req.body.code : "";
      const result = await executeInSandbox(code, reqController.signal);
      if (reqController.signal.aborted && !res.headersSent) {
        res.status(499).json(result);
        return;
      }
      res.json(result);
    } finally {
      dispose();
    }
  });

  // Explicit approval/revocation endpoint for server-side one-time external write authorizations
  app.post("/api/tools/external-api/authorize", (req: RequestWithTrustedSession, res) => {
    try {
      const ownerId = req.effectiveOwnerId || req.trustedSessionId;
      if (!ownerId) {
        res.status(403).json({ ok: false, error: "缺少可信会话身份。", code: "SESSION_REQUIRED" });
        return;
      }
      const decision = req.body?.decision;
      if (decision !== "confirm" && decision !== "cancel") {
        res.status(400).json({
          ok: false,
          error: "无效的授权决策参数，仅允许 'confirm' 或 'cancel'。",
          code: "INVALID_DECISION",
        });
        return;
      }
      const authorizationId =
        typeof req.body?.authorizationId === "string" ? req.body.authorizationId.trim() : "";
      const result = decideWriteAuthorization({
        authorizationId,
        sessionId: ownerId,
        decision,
      });
      res.status(result.statusCode).json({
        ok: result.ok,
        code: result.code,
        ...(result.error ? { error: result.error } : {}),
        ...(result.record
          ? {
              authorization: {
                id: result.record.id,
                status: result.record.status,
                method: result.record.method,
                url: result.record.url,
                workflowId: result.record.workflowId,
                taskId: result.record.taskId,
                idempotencyKey: result.record.idempotencyKey,
                expiresAt: result.record.expiresAt,
              },
            }
          : {}),
      });
    } catch (error) {
      handleServerError(res, error);
    }
  });

  // Direct Tool Test: SSRF-Safe External API Connector (write methods require one-time server grant)
  app.post("/api/tools/external-api", async (req: RequestWithTrustedSession, res) => {
    const { controller: reqController, dispose } = attachRequestAbortSignal(req, res);
    try {
      const ownerId = req.effectiveOwnerId || req.trustedSessionId;
      const url = sanitizeString(req.body?.url, 2048);
      const policy = resolveExternalToolPolicy({ method: req.body?.method });
      const headers =
        req.body?.headers && typeof req.body.headers === "object" ? req.body.headers : undefined;
      const body = req.body?.body;
      const wfValidation = validateIdempotencyScopeField("workflowId", req.body?.workflowId, 64);
      if (!wfValidation.ok) {
        res.status(400).json({
          ok: false,
          status: 400,
          error: wfValidation.error,
          code: "INVALID_WORKFLOW_ID",
        });
        return;
      }
      const taskValidation = validateIdempotencyScopeField("taskId", req.body?.taskId, 64);
      if (!taskValidation.ok) {
        res.status(400).json({
          ok: false,
          status: 400,
          error: taskValidation.error,
          code: "INVALID_TASK_ID",
        });
        return;
      }
      const workflowId = wfValidation.value;
      const taskId = taskValidation.value;

      let consumedIdempotencyKey: string | undefined;

      if (policy.sideEffect === "write") {
        if (!ownerId) {
          res.status(403).json({
            ok: false,
            status: 403,
            error: "缺少可信会话身份，禁止执行外部写操作。",
            code: "SESSION_REQUIRED",
          });
          return;
        }
        const authorizationId =
          typeof req.body?.authorizationId === "string" ? req.body.authorizationId.trim() : "";

        // Never trust client boolean `explicitWriteConfirmed=true` alone!
        // Require a server-issued, owner-approved, one-time grant bound to session/workflow/task/url/method/bodyHash/idempotencyKey.
        if (!authorizationId) {
          const pendingRes = issueWriteAuthorizationResult({
            sessionId: ownerId,
            workflowId,
            taskId,
            toolName: "direct_external_api",
            method: policy.method,
            url,
            body,
          });
          if (!pendingRes.ok || !pendingRes.record) {
            res.status(pendingRes.statusCode).json({
              ok: false,
              status: pendingRes.statusCode,
              requiresUserConfirmation: pendingRes.statusCode !== 400,
              error: pendingRes.error,
              code: pendingRes.code,
            });
            return;
          }
          const pendingGrant = pendingRes.record;
          res.status(403).json({
            ok: false,
            status: 403,
            requiresUserConfirmation: true,
            error: "外部写操作需要服务端一次性授权确认，不允许仅凭客户端布尔标记放行。",
            code: "WRITE_CONFIRMATION_REQUIRED",
            authorization: {
              id: pendingGrant.id,
              status: pendingGrant.status,
              method: pendingGrant.method,
              url: pendingGrant.url,
              workflowId: pendingGrant.workflowId,
              taskId: pendingGrant.taskId,
              idempotencyKey: pendingGrant.idempotencyKey,
              expiresAt: pendingGrant.expiresAt,
            },
          });
          return;
        }

        const consumed = consumeWriteAuthorization({
          authorizationId,
          sessionId: ownerId,
          workflowId,
          taskId,
          toolName: "direct_external_api",
          method: policy.method,
          url,
          body,
        });
        if (!consumed.ok) {
          res.status(consumed.statusCode).json({
            ok: false,
            status: consumed.statusCode,
            requiresUserConfirmation: consumed.statusCode === 403,
            error: consumed.error,
            code: consumed.code,
          });
          return;
        }
        consumedIdempotencyKey = consumed.idempotencyKey;
      }

      const result = await callExternalApi(
        {
          url,
          method: policy.method,
          headers,
          body,
          sideEffect: policy.sideEffect,
          allowAutoRetry: policy.allowAutoRetry,
              ...(policy.sideEffect === "write"
                ? {
                    idempotencyContext: {
                      sessionId: ownerId!,
                      workflowId,
                      taskId,
                      toolName: "direct_external_api",
                      args: { url, method: policy.method, body: body ?? null },
                      userConfirmedUncertainRetry: Boolean(
                        consumedIdempotencyKey && req.body?.userConfirmedUncertainRetry === true
                      ),
                    },
                  }
                : {}),
        },
        reqController.signal
      );
      if (reqController.signal.aborted && !res.headersSent) {
        res.status(499).json(result);
        return;
      }
      if (!result.ok && result.statusText === "LEDGER_UNAVAILABLE") {
        res.status(503).json(result);
        return;
      }
      if (
        !result.ok &&
        (result.statusText === "IDEMPOTENCY_CONTEXT_REQUIRED" ||
          result.statusText === "IDEMPOTENCY_CONTEXT_INVALID")
      ) {
        res.status(400).json(result);
        return;
      }
      res.status(result.ok || result.status > 0 ? 200 : 400).json(result);
    } finally {
      dispose();
    }
  });

  // Local Disk JSON Storage (protected by existing apiCsrfAndCorsMiddleware, dual-cookie sessionMiddleware & effectiveOwnerId isolation)
  app.get("/api/storage/sessions", (req: RequestWithTrustedSession, res) => {
    try {
      const ownerId = req.effectiveOwnerId || req.trustedSessionId;
      if (!ownerId) {
        res.status(403).json({ error: "缺少可信会话身份。", code: "SESSION_REQUIRED" });
        return;
      }
      res.setHeader("Cache-Control", "no-store");
      const sessions = listStoredSessionsForOwner(ownerId);
      res.json({ ok: true, sessions });
    } catch (error) {
      handleServerError(res, error);
    }
  });

  app.get("/api/storage/sessions/:id", (req: RequestWithTrustedSession, res) => {
    try {
      const ownerId = req.effectiveOwnerId || req.trustedSessionId;
      if (!ownerId) {
        res.status(403).json({ error: "缺少可信会话身份。", code: "SESSION_REQUIRED" });
        return;
      }
      res.setHeader("Cache-Control", "no-store");
      const session = getStoredSessionForOwner(String(req.params.id ?? ""), ownerId);
      if (!session) {
        res.status(404).json({ error: "未找到对应的本地历史会话。", code: "NOT_FOUND" });
        return;
      }
      res.json({ ok: true, session });
    } catch (error) {
      handleServerError(res, error);
    }
  });

  app.post("/api/storage/sessions/save", (req: RequestWithTrustedSession, res) => {
    try {
      const ownerId = req.effectiveOwnerId || req.trustedSessionId;
      if (!ownerId) {
        res.status(403).json({ error: "缺少可信会话身份。", code: "SESSION_REQUIRED" });
        return;
      }
      const saved = saveStoredSessionForOwner(req.body?.session, ownerId);
      res.json({ ok: true, session: saved });
    } catch (error) {
      handleServerError(res, error);
    }
  });

  app.post("/api/storage/sessions/rename", (req: RequestWithTrustedSession, res) => {
    try {
      const ownerId = req.effectiveOwnerId || req.trustedSessionId;
      if (!ownerId) {
        res.status(403).json({ error: "缺少可信会话身份。", code: "SESSION_REQUIRED" });
        return;
      }
      const updated = renameStoredSessionForOwner(
        String(req.body?.id ?? ""),
        req.body?.title,
        ownerId
      );
      if (!updated) {
        res.status(404).json({ error: "未找到对应的本地历史会话。", code: "NOT_FOUND" });
        return;
      }
      res.json({ ok: true, session: updated });
    } catch (error) {
      handleServerError(res, error);
    }
  });

  app.post("/api/storage/sessions/delete", (req: RequestWithTrustedSession, res) => {
    try {
      const ownerId = req.effectiveOwnerId || req.trustedSessionId;
      if (!ownerId) {
        res.status(403).json({ error: "缺少可信会话身份。", code: "SESSION_REQUIRED" });
        return;
      }
      const deleted = deleteStoredSessionForOwner(String(req.body?.id ?? ""), ownerId);
      res.json({ ok: true, deleted });
    } catch (error) {
      handleServerError(res, error);
    }
  });

  app.get("/api/storage/memories", (req: RequestWithTrustedSession, res) => {
    try {
      const ownerId = req.effectiveOwnerId || req.trustedSessionId;
      if (!ownerId) {
        res.status(403).json({ error: "缺少可信会话身份。", code: "SESSION_REQUIRED" });
        return;
      }
      res.setHeader("Cache-Control", "no-store");
      const { items, verifiedItems } = listStoredMemoriesForOwner(ownerId);
      res.json({ ok: true, items, verifiedCount: verifiedItems.length });
    } catch (error) {
      handleServerError(res, error);
    }
  });

  app.post("/api/storage/memories/save", (req: RequestWithTrustedSession, res) => {
    try {
      const ownerId = req.effectiveOwnerId || req.trustedSessionId;
      if (!ownerId) {
        res.status(403).json({ error: "缺少可信会话身份。", code: "SESSION_REQUIRED" });
        return;
      }
      const result = saveStoredMemoriesForOwner(req.body?.items, ownerId);
      res.json({ ok: true, items: result.items, verifiedCount: result.verifiedCount });
    } catch (error) {
      handleServerError(res, error);
    }
  });

  // Explicit user authorization endpoint (cannot be forged via bulk JSON import or /save)
  app.post("/api/storage/memories/authorize", (req: RequestWithTrustedSession, res) => {
    try {
      const ownerId = req.effectiveOwnerId || req.trustedSessionId;
      if (!ownerId) {
        res.status(403).json({ error: "缺少可信会话身份。", code: "SESSION_REQUIRED" });
        return;
      }
      if (typeof req.body?.authorized !== "boolean") {
        res.status(400).json({ error: "缺少合法的 authorized 布尔参数。", code: "BAD_REQUEST" });
        return;
      }
      const updated = authorizeStoredMemoryForOwner(
        String(req.body?.id ?? ""),
        req.body.authorized,
        ownerId
      );
      if (!updated) {
        res.status(404).json({ error: "未找到当前会话下的记忆条目。", code: "NOT_FOUND" });
        return;
      }
      res.json({ ok: true, item: updated });
    } catch (error) {
      handleServerError(res, error);
    }
  });

  // Trusted server-side verification endpoint (requires ADMIN_CONFIRM_TOKEN + http/https evidenceRef)
  app.post("/api/storage/memories/verify", (req: RequestWithTrustedSession, res) => {
    try {
      const ownerId = req.effectiveOwnerId || req.trustedSessionId;
      if (!ownerId) {
        res.status(403).json({ error: "缺少可信会话身份。", code: "SESSION_REQUIRED" });
        return;
      }
      if (!hasValidAdminConfirmToken(req)) {
        res.status(403).json({
          error: "记忆 verified 状态仅允许受信任的服务端核验流程写入。",
          code: "SERVER_VERIFICATION_REQUIRED",
        });
        return;
      }
      const updated = verifyStoredMemoryByServer(
        String(req.body?.id ?? ""),
        ownerId,
        String(req.body?.evidenceRef ?? "")
      );
      if (!updated) {
        res.status(404).json({ error: "未找到当前会话下的记忆条目。", code: "NOT_FOUND" });
        return;
      }
      res.json({ ok: true, item: updated });
    } catch (error) {
      handleServerError(res, error);
    }
  });

  app.post("/api/storage/memories/delete", (req: RequestWithTrustedSession, res) => {
    try {
      const ownerId = req.effectiveOwnerId || req.trustedSessionId;
      if (!ownerId) {
        res.status(403).json({ error: "缺少可信会话身份。", code: "SESSION_REQUIRED" });
        return;
      }
      const deleted = deleteStoredMemoryForOwner(String(req.body?.id ?? ""), ownerId);
      res.json({ ok: true, deleted });
    } catch (error) {
      handleServerError(res, error);
    }
  });

  app.get("/api/storage/external-tools", (req: RequestWithTrustedSession, res) => {
    try {
      const ownerId = req.effectiveOwnerId || req.trustedSessionId;
      if (!ownerId) {
        res.status(403).json({ error: "缺少可信会话身份。", code: "SESSION_REQUIRED" });
        return;
      }
      res.setHeader("Cache-Control", "no-store");
      const tools = listStoredExternalToolsForOwner(ownerId);
      res.json({ ok: true, tools });
    } catch (error) {
      handleServerError(res, error);
    }
  });

  app.post("/api/storage/external-tools/save", (req: RequestWithTrustedSession, res) => {
    try {
      const ownerId = req.effectiveOwnerId || req.trustedSessionId;
      if (!ownerId) {
        res.status(403).json({ error: "缺少可信会话身份。", code: "SESSION_REQUIRED" });
        return;
      }
      const tools = saveStoredExternalToolsForOwner(req.body?.tools, ownerId);
      res.json({ ok: true, tools });
    } catch (error) {
      handleServerError(res, error);
    }
  });

  app.post("/api/storage/external-tools/delete", (req: RequestWithTrustedSession, res) => {
    try {
      const ownerId = req.effectiveOwnerId || req.trustedSessionId;
      if (!ownerId) {
        res.status(403).json({ error: "缺少可信会话身份。", code: "SESSION_REQUIRED" });
        return;
      }
      const deleted = deleteStoredExternalToolForOwner(
        String(req.body?.id ?? ""),
        ownerId
      );
      res.json({ ok: true, deleted });
    } catch (error) {
      handleServerError(res, error);
    }
  });

  // Zero-Upfront-Capital (RM 0) Opportunity Discovery & Evaluation APIs (owner-isolated + mandatory Stage 5 action gate)
  app.get("/api/opportunities", (req: RequestWithTrustedSession, res) => {
    try {
      const ownerId = req.effectiveOwnerId || req.trustedSessionId;
      if (!ownerId) {
        res.status(403).json({ error: "缺少可信会话身份。", code: "SESSION_REQUIRED" });
        return;
      }
      res.setHeader("Cache-Control", "no-store");
      const items = listStoredOpportunitiesForOwner(ownerId);
      res.json({ ok: true, items });
    } catch (error) {
      handleServerError(res, error);
    }
  });

  app.post("/api/opportunities/scan", async (req: RequestWithTrustedSession, res) => {
    const { controller: reqController, dispose } = attachRequestAbortSignal(req, res);
    try {
      const ownerId = req.effectiveOwnerId || req.trustedSessionId;
      if (!ownerId) {
        res.status(403).json({ error: "缺少可信会话身份。", code: "SESSION_REQUIRED" });
        return;
      }
      const body = req.body ?? {};
      const report = await scanAndEvaluateOpportunities({
        query: typeof body.query === "string" ? body.query : "",
        verifyLiveUrls: body.verifyLiveUrls !== false,
        signal: reqController.signal,
      });
      saveStoredOpportunitiesForOwner(ownerId, report.items as unknown as Array<Record<string, unknown>>);
      res.json({ ok: true, report });
    } catch (error) {
      handleServerError(res, error, reqController);
    } finally {
      dispose();
    }
  });

  app.post("/api/opportunities/verify", async (req: RequestWithTrustedSession, res) => {
    const { controller: reqController, dispose } = attachRequestAbortSignal(req, res);
    try {
      const ownerId = req.effectiveOwnerId || req.trustedSessionId;
      if (!ownerId) {
        res.status(403).json({ error: "缺少可信会话身份。", code: "SESSION_REQUIRED" });
        return;
      }
      const sourceUrl = sanitizeString(req.body?.sourceUrl, 2048);
      if (!sourceUrl) {
        res.status(400).json({ error: "缺少有效的 sourceUrl 参数。", code: "BAD_REQUEST" });
        return;
      }
      const credibility = await verifyOpportunitySource({
        sourceUrl,
        title: typeof req.body?.title === "string" ? req.body.title : undefined,
        description: typeof req.body?.description === "string" ? req.body.description : undefined,
        signal: reqController.signal,
      });
      res.json({ ok: true, credibility });
    } catch (error) {
      handleServerError(res, error, reqController);
    } finally {
      dispose();
    }
  });

  app.post("/api/opportunities/authorize-action", (req: RequestWithTrustedSession, res) => {
    try {
      const ownerId = req.effectiveOwnerId || req.trustedSessionId;
      if (!ownerId) {
        res.status(403).json({ error: "缺少可信会话身份。", code: "SESSION_REQUIRED" });
        return;
      }
      const rawKind = req.body?.actionKind;
      if (rawKind !== "signup" && rawKind !== "apply" && rawKind !== "payment" && rawKind !== "contract") {
        res.status(400).json({
          ok: false,
          error: "无效的 actionKind，仅允许 signup | apply | payment | contract。",
          code: "INVALID_ACTION_KIND",
        });
        return;
      }
      const sourceUrl = sanitizeString(req.body?.sourceUrl, 2048);
      if (!sourceUrl) {
        res.status(400).json({ ok: false, error: "缺少有效的 sourceUrl。", code: "BAD_REQUEST" });
        return;
      }
      const gate = requestOpportunityActionAuthorization({
        sessionId: ownerId,
        opportunityId: sanitizeString(req.body?.opportunityId, 96) || "opp_manual",
        opportunityTitle: sanitizeString(req.body?.opportunityTitle, 140) || "未命名机会",
        sourceUrl,
        actionKind: rawKind,
        estimatedCost: typeof req.body?.estimatedCost === "number" ? req.body.estimatedCost : 0,
      });
      res.status(403).json({
        ok: false,
        code: "OPPORTUNITY_ACTION_AUTHORIZATION_REQUIRED",
        ...gate,
      });
    } catch (error) {
      handleServerError(res, error);
    }
  });

  // Steward runtime status: quota, scheduler, skills, host metrics, pending confirmations (protected by CSRF + session)
  app.get("/api/assistant/status", (req: RequestWithTrustedSession, res) => {
    try {
      const ownerId = req.effectiveOwnerId || req.trustedSessionId;
      if (!ownerId) {
        res.status(403).json({ error: "缺少可信会话身份。", code: "SESSION_REQUIRED" });
        return;
      }
      res.setHeader("Cache-Control", "no-store");
      const host = getHostHealthMetrics();
      const isAuthenticatedUser = Boolean(req.authenticatedUser);
      const isAdminToken = hasValidAdminConfirmToken(req);
      // Security fix: NEVER grant scheduler cross-session access based on loopback socket IP (reverse-proxy bypass risk)
      const canViewScheduler = isAdminToken;
      res.json({
        ok: true,
        authModel: isAuthenticatedUser ? "authenticated_account" : "anonymous_hmac_session",
        authLevel: isAdminToken
          ? "admin_token"
          : isAuthenticatedUser
            ? "authenticated_user"
            : "anonymous_session",
        isAuthenticatedUser,
        user: req.authenticatedUser ?? null,
        uptimeSeconds: host.uptimeSeconds,
        memoryRssMb: host.processRssMb,
        host,
        whatsappConnected: isWhatsAppConnected(),
        quota: getUsageSnapshot(),
        schedulesCount: getSchedulerCountForOwner(ownerId),
        schedules: listScheduledTasksForOwner(ownerId),
        skills: listSkillPlaybooks(),
        lessonsCount: listLessons().length,
        backupsCount: listBackups().length,
        latestBackup: listBackups()[0] ?? null,
        pendingConfirmations: listPendingConfirmations(ownerId),
        schedulerPendingCount: canViewScheduler ? listPendingConfirmations("scheduler").length : 0,
      });
    } catch (error) {
      handleServerError(res, error);
    }
  });

  // High-risk action secondary confirmation endpoint (protected by CSRF + session + strict decision check)
  app.post("/api/assistant/confirm", async (req: RequestWithTrustedSession, res) => {
    try {
      const ownerId = req.effectiveOwnerId || req.trustedSessionId;
      if (!ownerId) {
        res.status(403).json({ error: "缺少可信会话身份。", code: "SESSION_REQUIRED" });
        return;
      }
      const rawDecision = req.body?.decision;
      if (rawDecision !== "confirm" && rawDecision !== "cancel") {
        res.status(400).json({
          ok: false,
          error: "无效的确认决策参数，仅允许 'confirm' 或 'cancel'。",
          code: "INVALID_DECISION",
        });
        return;
      }
      const confirmationId =
        typeof req.body?.confirmationId === "string" ? req.body.confirmationId.trim() : undefined;
      const allowSchedulerCrossSession =
        Boolean(confirmationId) && hasValidAdminConfirmToken(req);
      const result = await resolvePendingConfirmation({
        sessionId: ownerId,
        decision: rawDecision,
        confirmationId,
        allowedSessionIds: allowSchedulerCrossSession
          ? [ownerId, "scheduler"]
          : [ownerId],
        executor: executeConfirmedStewardAction,
      });
      res.json({ ok: result.handled, ...result });
    } catch (error) {
      handleServerError(res, error);
    }
  });

  // Unknown API route 404
  app.use("/api", (_req, res) => {
    res.status(404).json({ error: "未找到对应的 API 接口。", code: "NOT_FOUND" });
  });

  if (!isProduction) {
    const { createServer: createViteServer } = await import("vite");
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, "dist");
    if (fs.existsSync(distPath)) {
      app.use(express.static(distPath));
      app.get("*", (_req, res) => {
        res.sendFile(path.join(distPath, "index.html"));
      });
    }
  }

  const runMaintenance = () => {
    try {
      const removedLogs = cleanupOldLogs();
      const inboxDaysRaw = Number.parseInt(process.env.INBOX_RETENTION_DAYS?.trim() || "30", 10);
      const inboxDays = Number.isFinite(inboxDaysRaw) && inboxDaysRaw >= 1 ? inboxDaysRaw : 30;
      const inboxResult = cleanupOldInboxFiles(inboxDays);
      if (removedLogs > 0 || inboxResult.removed > 0) {
        writeAppLog(
          "INFO",
          "maintenance",
          `自动清理完成：删除过期日志 ${removedLogs} 个，清理收件箱旧附件 ${inboxResult.removed} 个。`
        );
      }
    } catch (err) {
      writeAppLog("WARN", "maintenance", `维护任务异常: ${err instanceof Error ? err.message : String(err)}`);
    }
  };

  let maintenanceTimer: NodeJS.Timeout | null = null;
  const httpServer = app.listen(PORT, HOST, () => {
    if (isGeminiTestMockEnabled()) {
      console.warn(
        "[security-notice] UNIVERSAL_AI_MOCK_GEMINI=1 已启用：未显式注入客户端的 Gemini 请求将使用本地确定性测试适配器（仅限 CI/自动化测试）。"
      );
    }
    writeAppLog("INFO", "server", `Universal AI server started at http://${HOST}:${PORT}`);
    console.log(`Universal AI server running at http://${HOST}:${PORT}`);
    runMaintenance();
    maintenanceTimer = setInterval(runMaintenance, 6 * 60 * 60 * 1000);
    maintenanceTimer.unref?.();
    startDailyBackupScheduler();
    startScheduler();
    void startWhatsAppBot();
  });

  let shuttingDownServer = false;
  const gracefulShutdown = async (sig: "SIGTERM" | "SIGINT") => {
    if (shuttingDownServer) return;
    shuttingDownServer = true;
    writeAppLog("INFO", "server", `收到 ${sig}，开始优雅关闭服务。`);
    console.log(`[server] 收到 ${sig}，开始停止接收新请求、停止调度器、取消活跃任务、关闭 WhatsApp 并终止全部沙箱子进程...`);
    if (maintenanceTimer) {
      clearInterval(maintenanceTimer);
      maintenanceTimer = null;
    }
    try {
      httpServer.close();
    } catch {
      // Ignore close errors
    }
    stopDailyBackupScheduler();
    stopScheduler();
    cancelAllActiveTasksOnShutdown();
    await stopWhatsAppBot();
    await shutdownAllSandboxes(`服务端收到 ${sig} 信号`);
    process.exit(0);
  };

  process.once("SIGTERM", () => void gracefulShutdown("SIGTERM"));
  process.once("SIGINT", () => void gracefulShutdown("SIGINT"));
}

process.on("unhandledRejection", (reason) => {
  writeAppLog("ERROR", "process", `unhandledRejection: ${reason instanceof Error ? reason.stack || reason.message : String(reason)}`);
  console.error("[server] 捕获未处理的 Promise 异常（已隔离防崩溃）:", reason);
});

process.on("uncaughtException", (err) => {
  writeAppLog("ERROR", "process", `uncaughtException: ${err.stack || err.message}`);
  console.error("[server] 捕获未捕获异常（已记录日志）:", err.stack || err.message);
});

startServer().catch((err) => {
  writeAppLog("ERROR", "server", `启动失败: ${err instanceof Error ? err.stack || err.message : String(err)}`);
  console.error("Failed to start Universal AI server:", err);
  process.exit(1);
});
