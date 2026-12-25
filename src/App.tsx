import { useEffect, useMemo, useRef, useState } from "react";
import type {
  AgentDefinition,
  AgentId,
  AuthenticatedUser,
  ChatSession,
  ExternalToolConfig,
  FallbackConfig,
  MemoryCategory,
  MemoryItem,
  MemoryProposal,
  ModelCatalogInfo,
  ModelId,
  SandboxExecutionResult,
  TaskPlan,
  TraceStepItem,
  WorkspaceView,
} from "./types/universal";
import type { CollaborativeSessionPlan } from "./types/collaborative";
import {
  deleteSessionOnDisk,
  fetchAgents,
  fetchHealth,
  fetchModelCatalog,
  fetchStoredExternalTools,
  fetchStoredMemories,
  fetchStoredSession,
  fetchStoredSessions,
  renameSessionOnDisk,
  saveExternalToolsToDisk,
  authorizeMemoryOnDisk,
  saveMemoriesToDisk,
  saveSessionToDisk,
} from "./services/api";
import { downloadSessionAsMarkdown } from "./services/exportMarkdown";
import { localMemoryRepository } from "./services/memoryStore";
import {
  createNewSession,
  loadCollaborativePlans,
  loadPlans,
  loadSessions,
  saveCollaborativePlans,
  savePlans,
  saveSessions,
} from "./services/taskStore";
import { loadExternalTools, saveExternalTools } from "./services/toolStore";
import { Sidebar } from "./components/Sidebar";
import { TopBar } from "./components/TopBar";
import { ChatWorkspace } from "./components/ChatWorkspace";
import { ArtifactDrawer, type ArtifactTab } from "./components/ArtifactDrawer";
import { MemoryModal } from "./components/MemoryModal";
import { FallbackSettingsModal } from "./components/FallbackSettingsModal";
import { AuthModal } from "./components/AuthModal";
import { PlannerView } from "./components/PlannerView";
import { CollaborativePlannerView } from "./components/CollaborativePlannerView";
import { MemoryView } from "./components/MemoryView";
import { ToolsView } from "./components/ToolsView";
import { AgentsView } from "./components/AgentsView";
import { GuideView } from "./components/GuideView";
import type { CodeBlockPayload } from "./components/MarkdownText";

const THEME_STORAGE_KEY = "universal_ai_theme_v1";
const FALLBACK_STORAGE_KEY = "universal_ai_fallback_config_v1";
const DEFAULT_FALLBACK_CONFIG: FallbackConfig = {
  enabled: true,
  order: ["gemini-3.5-flash-lite", "openai_compat", "ollama"],
};

function getInitialFallbackConfig(): FallbackConfig {
  try {
    const raw = localStorage.getItem(FALLBACK_STORAGE_KEY);
    if (!raw) return DEFAULT_FALLBACK_CONFIG;
    const parsed = JSON.parse(raw) as Partial<FallbackConfig>;
    const valid = new Set(["gemini-3.5-flash-lite", "openai_compat", "ollama"]);
    const order = Array.isArray(parsed.order)
      ? parsed.order.filter((k): k is FallbackConfig["order"][number] => valid.has(String(k)))
      : [];
    return {
      enabled: typeof parsed.enabled === "boolean" ? parsed.enabled : true,
      order: order.length > 0 ? Array.from(new Set(order)) : [...DEFAULT_FALLBACK_CONFIG.order],
    };
  } catch {
    return DEFAULT_FALLBACK_CONFIG;
  }
}

const FALLBACK_AGENTS: AgentDefinition[] = [
  {
    id: "orchestrator",
    name: "主协调 Agent",
    role: "总控规划与协同调度",
    description: "理解指令、分析问题、调用真实工具并汇总多步骤结果。",
    status: "active",
    capabilities: ["意图理解", "工具编排", "记忆提议"],
    defaultTools: { search: true, codeExecution: true, memory: true, externalApis: true },
    inputContract: "userPrompt + memories + toolConfigs",
    outputContract: "reply + trace[] + citations[]",
    futureExtensions: ["动态路由", "自我评估闭环"],
  },
];

function getInitialTheme(): "dark" | "light" {
  try {
    const saved = localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === "light" || saved === "dark") return saved;
  } catch {
    // Ignore storage errors
  }
  return "dark";
}

export default function App() {
  const [theme, setTheme] = useState<"dark" | "light">(getInitialTheme);
  const [activeView, setActiveView] = useState<WorkspaceView>("chat");
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [memoryModalOpen, setMemoryModalOpen] = useState(false);

  // Right Artifact / Sandbox Drawer state
  const [artifactOpen, setArtifactOpen] = useState(false);
  const [artifactTab, setArtifactTab] = useState<ArtifactTab>("sandbox");
  const [artifactCode, setArtifactCode] = useState("");
  const [artifactLanguage, setArtifactLanguage] = useState("javascript");
  const [artifactSandboxResult, setArtifactSandboxResult] = useState<SandboxExecutionResult | null>(null);
  const [artifactTrace, setArtifactTrace] = useState<TraceStepItem[]>([]);
  const [artifactCollabGoalDraft, setArtifactCollabGoalDraft] = useState("");

  const [model, setModel] = useState<ModelId>("gemini-helium");
  const [modelCatalog, setModelCatalog] = useState<ModelCatalogInfo | null>(null);
  const [refreshingCatalog, setRefreshingCatalog] = useState(false);
  const [fallbackConfig, setFallbackConfig] = useState<FallbackConfig>(getInitialFallbackConfig);
  const [fallbackModalOpen, setFallbackModalOpen] = useState(false);
  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [currentUser, setCurrentUser] = useState<AuthenticatedUser | null>(null);
  const [geminiConfigured, setGeminiConfigured] = useState<boolean | null>(null);
  const [agents, setAgents] = useState<AgentDefinition[]>(FALLBACK_AGENTS);

  const [sessions, setSessions] = useState<ChatSession[]>(() => loadSessions());
  const [activeSessionId, setActiveSessionId] = useState<string>(() => loadSessions()[0]?.id ?? "");
  const [plans, setPlans] = useState<TaskPlan[]>(() => loadPlans());
  const [collabPlans, setCollabPlans] = useState<CollaborativeSessionPlan[]>(() =>
    loadCollaborativePlans()
  );
  const [memories, setMemories] = useState<MemoryItem[]>(() => localMemoryRepository.list());
  const [externalTools, setExternalTools] = useState<ExternalToolConfig[]>(() =>
    loadExternalTools()
  );
  const [plannerDraftGoal, setPlannerDraftGoal] = useState("");
  const [bootError, setBootError] = useState("");
  const toolsHydratedRef = useRef(false);

  // Sync Tailwind v4 class-based dark mode with <html> element
  useEffect(() => {
    const root = document.documentElement;
    if (theme === "dark") {
      root.classList.add("dark");
    } else {
      root.classList.remove("dark");
    }
    try {
      localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // Ignore storage errors
    }
  }, [theme]);

  useEffect(() => {
    let active = true;
    Promise.all([
      fetchHealth(),
      fetchAgents(),
      fetchModelCatalog().catch(() => null),
      fetchStoredSessions().catch(() => null),
      fetchStoredMemories().catch(() => null),
      fetchStoredExternalTools().catch(() => null),
    ])
      .then(([health, agentList, catalog, diskSessions, diskMemories, diskExternalTools]) => {
        if (!active) return;
        setCurrentUser(health.user ?? null);
        setGeminiConfigured(health.geminiConfigured);
        if (health.availableModels.includes(health.defaultModel)) {
          setModel(health.defaultModel);
        }
        if (catalog) {
          setModelCatalog(catalog);
        }
        if (agentList.length > 0) {
          setAgents(agentList);
        }

        // Hydrate sessions from local disk (./data/sessions); migrate localStorage if disk is empty
        if (Array.isArray(diskSessions)) {
          if (diskSessions.length > 0) {
            setSessions(diskSessions);
            setActiveSessionId((curr) =>
              diskSessions.some((s) => s.id === curr) ? curr : diskSessions[0].id
            );
          } else {
            const localSess = loadSessions();
            if (localSess.length > 0) {
              for (const s of localSess) {
                void saveSessionToDisk(s).catch(() => undefined);
              }
            }
          }
        }

        // Hydrate memories from local disk (./data/memories); migrate localStorage if disk is empty
        if (Array.isArray(diskMemories)) {
          if (diskMemories.length > 0) {
            localMemoryRepository.saveAll(diskMemories);
            setMemories(diskMemories);
          } else {
            const localMem = localMemoryRepository.list();
            if (localMem.length > 0) {
              void saveMemoriesToDisk(localMem).catch(() => undefined);
            }
          }
        }

        // Hydrate shared external tools from ./data/external_tools.json (migrate localStorage if empty)
        if (Array.isArray(diskExternalTools)) {
          if (diskExternalTools.length > 0) {
            saveExternalTools(diskExternalTools);
            setExternalTools(diskExternalTools);
          } else {
            const localTools = loadExternalTools();
            if (localTools.length > 0) {
              void saveExternalToolsToDisk(localTools).catch(() => undefined);
            }
          }
          toolsHydratedRef.current = true;
        }
      })
      .catch((err) => {
        if (!active) return;
        toolsHydratedRef.current = true;
        setBootError(err instanceof Error ? err.message : "初始化服务连接失败。");
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    saveSessions(sessions);
  }, [sessions]);

  useEffect(() => {
    savePlans(plans);
  }, [plans]);

  useEffect(() => {
    saveCollaborativePlans(collabPlans);
  }, [collabPlans]);

  useEffect(() => {
    saveExternalTools(externalTools);
    if (!toolsHydratedRef.current) return;
    void saveExternalToolsToDisk(externalTools).catch(() => undefined);
  }, [externalTools]);

  useEffect(() => {
    try {
      localStorage.setItem(FALLBACK_STORAGE_KEY, JSON.stringify(fallbackConfig));
    } catch {
      // Ignore storage errors
    }
  }, [fallbackConfig]);

  const handleRefreshModelCatalog = () => {
    setRefreshingCatalog(true);
    void fetchModelCatalog()
      .then((catalog) => setModelCatalog(catalog))
      .catch(() => undefined)
      .finally(() => setRefreshingCatalog(false));
  };

  const handleAuthStateChanged = async (user: AuthenticatedUser | null) => {
    setCurrentUser(user);
    const [diskSessions, diskMemories, diskExternalTools] = await Promise.all([
      fetchStoredSessions().catch(() => []),
      fetchStoredMemories().catch(() => []),
      fetchStoredExternalTools().catch(() => []),
    ]);
    if (diskSessions.length > 0) {
      setSessions(diskSessions);
      setActiveSessionId(diskSessions[0].id);
    } else {
      const fresh = createNewSession("orchestrator");
      setSessions([fresh]);
      setActiveSessionId(fresh.id);
    }
    localMemoryRepository.saveAll(diskMemories);
    setMemories(diskMemories);
    saveExternalTools(diskExternalTools);
    setExternalTools(diskExternalTools);
  };

  const activeSession = useMemo(() => {
    return sessions.find((s) => s.id === activeSessionId) ?? sessions[0];
  }, [sessions, activeSessionId]);

  const authorizedMemoryCount = useMemo(
    () => memories.filter((m) => m.authorized).length,
    [memories]
  );

  // Keep right trace panel synced with latest trace in active session if none explicitly selected
  useEffect(() => {
    const lastWithTrace = [...(activeSession?.messages ?? [])]
      .reverse()
      .find((m) => m.trace && m.trace.length > 0);
    setArtifactTrace(lastWithTrace?.trace ?? []);
  }, [activeSession?.id]);

  const handleToggleTheme = () => {
    setTheme((prev) => (prev === "dark" ? "light" : "dark"));
  };

  const handleSelectSession = (id: string) => {
    setActiveSessionId(id);
    setActiveView("chat");
    void fetchStoredSession(id)
      .then((diskSession) => {
        if (!diskSession) return;
        setSessions((prev) =>
          prev.map((s) => (s.id === diskSession.id ? diskSession : s))
        );
      })
      .catch(() => undefined);
  };

  const handleNewSession = (agentId: AgentId = "orchestrator") => {
    const next = createNewSession(agentId);
    setSessions((prev) => [next, ...prev]);
    setActiveSessionId(next.id);
    setActiveView("chat");
    void saveSessionToDisk(next).catch(() => undefined);
  };

  const handleRenameSession = (id: string, title: string) => {
    setSessions((prev) =>
      prev.map((s) =>
        s.id === id ? { ...s, title, updatedAt: new Date().toISOString() } : s
      )
    );
    void renameSessionOnDisk(id, title).catch(() => undefined);
  };

  const handleDeleteSession = (id: string) => {
    void deleteSessionOnDisk(id).catch(() => undefined);
    setSessions((prev) => {
      const filtered = prev.filter((s) => s.id !== id);
      if (filtered.length === 0) {
        const fresh = createNewSession("orchestrator");
        setActiveSessionId(fresh.id);
        void saveSessionToDisk(fresh).catch(() => undefined);
        return [fresh];
      }
      if (activeSessionId === id && filtered[0]) {
        setActiveSessionId(filtered[0].id);
      }
      return filtered;
    });
  };

  const handleUpdateActiveSession = (updater: (prev: ChatSession) => ChatSession) => {
    if (!activeSession) return;
    const targetId = activeSession.id;
    setSessions((prev) =>
      prev.map((s) => {
        if (s.id !== targetId) return s;
        const next = updater(s);
        void saveSessionToDisk(next).catch(() => undefined);
        return next;
      })
    );
  };

  const syncMemoriesToDisk = (next: MemoryItem[]) => {
    void saveMemoriesToDisk(next).catch(() => undefined);
  };

  const handleAcceptMemoryProposal = (proposal: MemoryProposal, messageId: string) => {
    const saved = localMemoryRepository.add({
      title: proposal.title,
      category: proposal.category,
      content: proposal.content,
      tags: proposal.tags,
      authorized: true,
      source: "agent_proposed",
      verified: false,
      confidence: "provisional",
    });
    setMemories((prev) => {
      const next = [saved, ...prev];
      void saveMemoriesToDisk(next)
        .then(() => authorizeMemoryOnDisk(saved.id, true))
        .catch(() => undefined);
      return next;
    });

    handleUpdateActiveSession((prev) => ({
      ...prev,
      messages: prev.messages.map((m) =>
        m.id !== messageId
          ? m
          : {
              ...m,
              memoryProposals: m.memoryProposals?.map((p) =>
                p.id === proposal.id ? { ...p, decision: "accepted" } : p
              ),
            }
      ),
    }));
  };

  const handleRejectMemoryProposal = (proposalId: string, messageId: string) => {
    handleUpdateActiveSession((prev) => ({
      ...prev,
      messages: prev.messages.map((m) =>
        m.id !== messageId
          ? m
          : {
              ...m,
              memoryProposals: m.memoryProposals?.map((p) =>
                p.id === proposalId ? { ...p, decision: "rejected" } : p
              ),
            }
      ),
    }));
  };

  const handleAddMemory = (input: {
    title: string;
    category: MemoryCategory;
    content: string;
    tags: string[];
    authorized: boolean;
    verified?: boolean;
    confidence?: "verified" | "provisional" | "user_asserted";
  }) => {
    const saved = localMemoryRepository.add({
      ...input,
      source: "manual",
    });
    setMemories((prev) => {
      const next = [saved, ...prev];
      syncMemoriesToDisk(next);
      return next;
    });
  };

  const handleToggleAuthorized = (id: string, nextValue: boolean) => {
    const updated = localMemoryRepository.update(id, { authorized: nextValue });
    if (updated) {
      setMemories((prev) => {
        const next = prev.map((m) => (m.id === id ? updated : m));
        void saveMemoriesToDisk(next)
          .then(() => authorizeMemoryOnDisk(id, nextValue))
          .catch(() => undefined);
        return next;
      });
    }
  };

  const handleDeleteMemory = (id: string) => {
    localMemoryRepository.remove(id);
    setMemories((prev) => {
      const next = prev.filter((m) => m.id !== id);
      syncMemoriesToDisk(next);
      return next;
    });
  };

  const handleImportMemories = (raw: string) => {
    const res = localMemoryRepository.importJson(raw);
    const all = localMemoryRepository.list();
    setMemories(all);
    syncMemoriesToDisk(all);
    return res;
  };

  const handleSaveProgressToMemory = (plan: TaskPlan) => {
    const doneSteps = plan.steps.filter((s) => s.status === "done");
    const content = [
      `总体目标：${plan.goal}`,
      `拆解策略：${plan.summary}`,
      `当前进度：${doneSteps.length}/${plan.steps.length} 步已完成`,
      "",
      ...plan.steps.map(
        (s, idx) =>
          `${idx + 1}. [${s.status === "done" ? "已完成" : s.status === "error" ? "失败" : "待执行"}] ${s.title}${s.output ? ` — ${s.output.slice(0, 180)}` : ""}`
      ),
    ].join("\n");

    const saved = localMemoryRepository.add({
      title: `任务进度：${plan.goal.slice(0, 32)}`,
      category: "progress",
      content,
      tags: ["任务规划", "进度快照"],
      authorized: true,
      source: "manual",
      verified: false,
      confidence: "provisional",
    });
    setMemories((prev) => {
      const next = [saved, ...prev];
      syncMemoriesToDisk(next);
      return next;
    });
    setMemoryModalOpen(true);
  };

  const handleSaveCollabProgressToMemory = (plan: CollaborativeSessionPlan) => {
    const completedTasks = plan.tasks.filter((t) => t.status === "completed");
    const content = [
      `协作目标：${plan.userGoal}`,
      `协作概要：${plan.summary}`,
      `当前进度：${completedTasks.length}/${plan.tasks.length} 子任务已完成`,
      "",
      ...plan.tasks.map(
        (t, idx) =>
          `${idx + 1}. [${t.agentName}] [${t.status}] ${t.goal}${t.output ? ` — ${t.output.slice(0, 180)}` : ""}`
      ),
    ].join("\n");

    const allVerified =
      completedTasks.length > 0 &&
      completedTasks.every((t) => t.verification?.status === "verified");
    const anyDisputed = plan.tasks.some((t) => t.verification?.status === "disputed");
    const confidence = anyDisputed ? "provisional" : allVerified ? "verified" : "provisional";

    const saved = localMemoryRepository.add({
      title: `多Agent协作：${plan.userGoal.slice(0, 32)}`,
      category: "progress",
      content,
      tags: ["多Agent协作", "协作快照"],
      authorized: true,
      source: "manual",
      verified: allVerified && !anyDisputed,
      confidence,
    });
    setMemories((prev) => {
      const next = [saved, ...prev];
      syncMemoriesToDisk(next);
      return next;
    });
    setMemoryModalOpen(true);
  };

  const handleUpdateMemory = (id: string, patch: Partial<MemoryItem>) => {
    const updated = localMemoryRepository.update(id, patch);
    if (updated) {
      setMemories((prev) => {
        const next = prev.map((m) => (m.id === id ? updated : m));
        syncMemoriesToDisk(next);
        return next;
      });
    }
  };

  const handleOpenSandboxWithCode = (payload: CodeBlockPayload) => {
    setArtifactCode(payload.code);
    setArtifactLanguage(payload.language);
    setArtifactTab("sandbox");
    setArtifactOpen(true);
  };

  const handleOpenArtifactTab = (tab: ArtifactTab, options?: { collabGoal?: string }) => {
    if (options?.collabGoal) {
      setArtifactCollabGoalDraft(options.collabGoal);
    }
    setArtifactTab(tab);
    setArtifactOpen(true);
  };

  const handleAssistantArtifacts = (payload: {
    code?: CodeBlockPayload;
    trace?: TraceStepItem[];
    sandboxResult?: SandboxExecutionResult | null;
    autoOpenTab?: ArtifactTab;
  }) => {
    if (payload.code) {
      setArtifactCode(payload.code.code);
      setArtifactLanguage(payload.code.language);
    }
    if (payload.trace) {
      setArtifactTrace(payload.trace);
    }
    if (payload.sandboxResult !== undefined) {
      setArtifactSandboxResult(payload.sandboxResult);
    }
    if (payload.autoOpenTab) {
      setArtifactTab(payload.autoOpenTab);
      setArtifactOpen(true);
    }
  };

  return (
    <div className="h-screen w-full flex overflow-hidden bg-white dark:bg-[#0D1117] text-slate-900 dark:text-zinc-100">
      {/* Column 1: Left Collapsible Sidebar */}
      <Sidebar
        activeView={activeView}
        onSelectView={setActiveView}
        sessions={sessions}
        activeSessionId={activeSession?.id ?? ""}
        onSelectSession={handleSelectSession}
        onNewSession={() => handleNewSession("orchestrator")}
        onRenameSession={handleRenameSession}
        onDeleteSession={handleDeleteSession}
        model={model}
        onChangeModel={setModel}
        modelCatalog={modelCatalog}
        fallbackEnabled={fallbackConfig.enabled}
        onOpenFallbackSettings={() => {
          setFallbackModalOpen(true);
          handleRefreshModelCatalog();
        }}
        authorizedMemoryCount={authorizedMemoryCount}
        planCount={plans.length + collabPlans.length}
        onOpenMemoryModal={() => setMemoryModalOpen(true)}
        collapsed={sidebarCollapsed}
        onToggleCollapse={() => setSidebarCollapsed((v) => !v)}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
      />

      {/* Column 2: Center Core Workspace */}
      <div className="flex-1 flex flex-col min-w-0 h-full overflow-hidden">
        <TopBar
          activeView={activeView}
          sessionTitle={activeSession?.title}
          model={model}
          theme={theme}
          onToggleTheme={handleToggleTheme}
          sidebarCollapsed={sidebarCollapsed}
          onExpandSidebar={() => setSidebarCollapsed(false)}
          artifactOpen={artifactOpen}
          onToggleArtifact={() => setArtifactOpen((v) => !v)}
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
          onExportMarkdown={
            activeSession ? () => downloadSessionAsMarkdown(activeSession) : undefined
          }
          geminiConfigured={geminiConfigured}
          currentUser={currentUser}
          onOpenAuthModal={() => setAuthModalOpen(true)}
        />

        {bootError && (
          <div className="px-4 py-2 bg-red-50 dark:bg-red-950/40 border-b border-red-200 dark:border-red-900/60 text-[13px] text-red-700 dark:text-red-300">
            {bootError}
          </div>
        )}

        <main className="flex-1 min-h-0 overflow-hidden bg-white dark:bg-[#0D1117]">
          {activeView === "chat" && activeSession && (
            <ChatWorkspace
              session={activeSession}
              agents={agents}
              model={model}
              fallbackConfig={fallbackConfig}
              theme={theme}
              memories={memories}
              externalTools={externalTools}
              onUpdateSession={handleUpdateActiveSession}
              onAcceptMemoryProposal={handleAcceptMemoryProposal}
              onRejectMemoryProposal={handleRejectMemoryProposal}
              onJumpToPlanner={(goalText) => {
                setPlannerDraftGoal(goalText);
                setActiveView("planner");
              }}
              onOpenMemoryModal={() => setMemoryModalOpen(true)}
              onOpenSandboxWithCode={handleOpenSandboxWithCode}
              onOpenArtifactTab={handleOpenArtifactTab}
              onAssistantArtifacts={handleAssistantArtifacts}
            />
          )}

          {activeView === "planner" && (
            <div className="h-full overflow-hidden bg-slate-50 dark:bg-[#0D1117]">
              <PlannerView
                plans={plans}
                agents={agents}
                model={model}
                memories={memories}
                externalTools={externalTools}
                initialGoalDraft={plannerDraftGoal}
                onClearInitialGoalDraft={() => setPlannerDraftGoal("")}
                onCreatePlan={(plan) => setPlans((prev) => [plan, ...prev])}
                onUpdatePlan={(planId, updater) =>
                  setPlans((prev) => prev.map((p) => (p.id === planId ? updater(p) : p)))
                }
                onDeletePlan={(planId) => setPlans((prev) => prev.filter((p) => p.id !== planId))}
                onSaveProgressToMemory={handleSaveProgressToMemory}
              />
            </div>
          )}

          {activeView === "collab" && (
            <div className="h-full overflow-hidden bg-slate-50 dark:bg-[#0D1117]">
              <CollaborativePlannerView
                plans={collabPlans}
                agents={agents}
                model={model}
                memories={memories}
                externalTools={externalTools}
                onCreatePlan={(plan) => setCollabPlans((prev) => [plan, ...prev])}
                onUpdatePlan={(planId, updater) =>
                  setCollabPlans((prev) => prev.map((p) => (p.id === planId ? updater(p) : p)))
                }
                onDeletePlan={(planId) =>
                  setCollabPlans((prev) => prev.filter((p) => p.id !== planId))
                }
                onSaveProgressToMemory={handleSaveCollabProgressToMemory}
              />
            </div>
          )}

          {activeView === "memory" && (
            <div className="h-full overflow-hidden bg-slate-50 dark:bg-[#0D1117]">
              <MemoryView
                memories={memories}
                onAddMemory={handleAddMemory}
                onUpdateMemory={handleUpdateMemory}
                onToggleAuthorized={handleToggleAuthorized}
                onDeleteMemory={handleDeleteMemory}
                onExportJson={() => localMemoryRepository.exportJson()}
                onImportJson={handleImportMemories}
              />
            </div>
          )}

          {activeView === "tools" && (
            <div className="h-full overflow-hidden bg-slate-50 dark:bg-[#0D1117]">
              <ToolsView
                externalTools={externalTools}
                onSaveExternalTools={setExternalTools}
              />
            </div>
          )}

          {activeView === "agents" && (
            <AgentsView
              agents={agents}
              onStartChatWithAgent={(agentId) => handleNewSession(agentId)}
            />
          )}

          {activeView === "guide" && <GuideView />}
        </main>
      </div>

      {/* Column 3: Right Drawer-Style Artifact / Sandbox Workspace */}
      <ArtifactDrawer
        open={artifactOpen}
        onClose={() => setArtifactOpen(false)}
        activeTab={artifactTab}
        onChangeTab={setArtifactTab}
        code={artifactCode}
        language={artifactLanguage}
        onChangeCode={setArtifactCode}
        latestSandboxResult={artifactSandboxResult}
        onSandboxResult={setArtifactSandboxResult}
        traceSteps={artifactTrace}
        collabPlans={collabPlans}
        model={model}
        memories={memories}
        externalTools={externalTools}
        agents={agents}
        onCreateCollabPlan={(plan) => setCollabPlans((prev) => [plan, ...prev])}
        onUpdateCollabPlan={(planId, updater) =>
          setCollabPlans((prev) => prev.map((p) => (p.id === planId ? updater(p) : p)))
        }
        onOpenFullCollab={() => {
          setActiveView("collab");
          setArtifactOpen(false);
        }}
        initialCollabGoal={artifactCollabGoalDraft}
        onClearInitialCollabGoal={() => setArtifactCollabGoalDraft("")}
      />

      {/* Long-Term Memory Management Modal */}
      <MemoryModal
        open={memoryModalOpen}
        onClose={() => setMemoryModalOpen(false)}
        memories={memories}
        onAddMemory={handleAddMemory}
        onUpdateMemory={handleUpdateMemory}
        onToggleAuthorized={handleToggleAuthorized}
        onDeleteMemory={handleDeleteMemory}
        onExportJson={() => localMemoryRepository.exportJson()}
        onImportJson={handleImportMemories}
      />

      {/* Auto-Fallback Backup Model Settings Modal */}
      <FallbackSettingsModal
        open={fallbackModalOpen}
        onClose={() => setFallbackModalOpen(false)}
        config={fallbackConfig}
        onChangeConfig={setFallbackConfig}
        catalog={modelCatalog}
        refreshing={refreshingCatalog}
        onRefreshCatalog={handleRefreshModelCatalog}
      />

      {/* Account Authentication & Recovery Modal */}
      <AuthModal
        open={authModalOpen}
        onClose={() => setAuthModalOpen(false)}
        currentUser={currentUser}
        onAuthStateChanged={handleAuthStateChanged}
      />
    </div>
  );
}
