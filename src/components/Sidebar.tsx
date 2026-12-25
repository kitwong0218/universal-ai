import React, { useMemo, useState } from "react";
import {
  BookOpen,
  Check,
  Cpu,
  Database,
  GitBranch,
  GitMerge,
  ListChecks,
  MessageSquarePlus,
  PanelLeftClose,
  Pencil,
  Search,
  Settings2,
  Trash2,
  Wrench,
  X,
  Zap,
  Sparkles,
} from "lucide-react";
import type { ChatSession, ModelCatalogInfo, ModelId, WorkspaceView } from "../types/universal";

interface SidebarProps {
  activeView: WorkspaceView;
  onSelectView: (view: WorkspaceView) => void;
  sessions: ChatSession[];
  activeSessionId: string;
  onSelectSession: (id: string) => void;
  onNewSession: () => void;
  onRenameSession: (id: string, title: string) => void;
  onDeleteSession: (id: string) => void;
  model: ModelId;
  onChangeModel: (model: ModelId) => void;
  modelCatalog: ModelCatalogInfo | null;
  fallbackEnabled: boolean;
  onOpenFallbackSettings: () => void;
  authorizedMemoryCount: number;
  planCount: number;
  onOpenMemoryModal: () => void;
  collapsed: boolean;
  onToggleCollapse: () => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

const TOOL_NAV_ITEMS: Array<{
  id: WorkspaceView;
  label: string;
  icon: typeof ListChecks;
}> = [
  { id: "planner", label: "任务规划", icon: ListChecks },
  { id: "collab", label: "多 Agent 协作", icon: GitMerge },
  { id: "tools", label: "工具与沙箱", icon: Wrench },
  { id: "agents", label: "Agent 架构", icon: GitBranch },
  { id: "guide", label: "运行说明", icon: BookOpen },
];

export function Sidebar({
  activeView,
  onSelectView,
  sessions,
  activeSessionId,
  onSelectSession,
  onNewSession,
  onRenameSession,
  onDeleteSession,
  model,
  onChangeModel,
  modelCatalog,
  fallbackEnabled,
  onOpenFallbackSettings,
  authorizedMemoryCount,
  planCount,
  onOpenMemoryModal,
  collapsed,
  onToggleCollapse,
  mobileOpen,
  onCloseMobile,
}: SidebarProps) {
  const [searchQuery, setSearchQuery] = useState("");
  const [editingId, setEditingId] = useState<string | null>(null);
  const [draftTitle, setDraftTitle] = useState("");

  const filteredSessions = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return sessions;
    return sessions.filter((s) => {
      if ((s.title || "").toLowerCase().includes(q)) return true;
      return s.messages.some((m) => m.content.toLowerCase().includes(q));
    });
  }, [sessions, searchQuery]);

  const handleNav = (view: WorkspaceView) => {
    onSelectView(view);
    onCloseMobile();
  };

  const beginRename = (session: ChatSession) => {
    setEditingId(session.id);
    setDraftTitle(session.title || "新对话");
  };

  const commitRename = () => {
    if (!editingId) return;
    const trimmed = draftTitle.trim();
    if (trimmed) {
      onRenameSession(editingId, trimmed.slice(0, 60));
    }
    setEditingId(null);
    setDraftTitle("");
  };

  const sidebarContent = (
    <div className="flex h-full flex-col bg-slate-50 dark:bg-[#090B10] border-r border-slate-200 dark:border-zinc-800/90 text-slate-900 dark:text-zinc-100 select-none">
      {/* Brand header + collapse */}
      <div className="flex h-13 items-center justify-between px-3.5 shrink-0">
        <button
          type="button"
          onClick={() => handleNav("chat")}
          className="px-1.5 text-[15px] font-semibold tracking-tight text-slate-900 dark:text-zinc-100 whitespace-nowrap shrink-0 cursor-pointer"
        >
          Universal AI
        </button>
        <div className="flex items-center gap-1">
          <button
            type="button"
            onClick={onToggleCollapse}
            className="hidden lg:inline-flex p-1.5 rounded-lg text-slate-500 dark:text-zinc-400 hover:text-slate-900 dark:hover:text-zinc-100 hover:bg-slate-200/70 dark:hover:bg-zinc-800/80 transition-colors cursor-pointer"
            aria-label="折叠边栏"
            title="折叠边栏"
          >
            <PanelLeftClose className="w-4 h-4" />
          </button>
          <button
            type="button"
            onClick={onCloseMobile}
            className="lg:hidden p-1.5 rounded-lg text-slate-500 dark:text-zinc-400 hover:text-slate-900 dark:hover:text-zinc-100 cursor-pointer"
            aria-label="关闭边栏"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Primary New Chat CTA + Search */}
      <div className="px-3 pb-3 space-y-2 shrink-0">
        <button
          type="button"
          onClick={() => {
            onNewSession();
            handleNav("chat");
          }}
          className="w-full h-9 inline-flex items-center justify-center gap-2 rounded-lg border border-slate-200 dark:border-zinc-700/80 bg-white dark:bg-[#141821] text-[13px] font-medium text-slate-900 dark:text-zinc-100 hover:bg-slate-100 dark:hover:bg-[#1B202C] transition-colors whitespace-nowrap cursor-pointer"
        >
          <MessageSquarePlus className="w-4 h-4" />
          新建对话
        </button>

        <div className="relative">
          <Search className="w-3.5 h-3.5 text-slate-400 dark:text-zinc-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="搜索历史对话…"
            aria-label="搜索历史对话"
            className="w-full h-8 rounded-lg bg-slate-200/55 dark:bg-zinc-900/90 pl-8 pr-7 text-[12px] text-slate-800 dark:text-zinc-200 placeholder:text-slate-400 dark:placeholder:text-zinc-500 border border-transparent focus:border-blue-500/50 focus:bg-white dark:focus:bg-[#141821] focus:outline-none transition-colors"
          />
          {searchQuery && (
            <button
              type="button"
              onClick={() => setSearchQuery("")}
              className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 dark:hover:text-zinc-200 cursor-pointer"
              aria-label="清空搜索"
            >
              <X className="w-3 h-3" />
            </button>
          )}
        </div>
      </div>

      {/* History Session List */}
      <div className="flex-1 min-h-0 overflow-y-auto px-2.5 py-1">
        <div className="px-2 pb-1.5 text-[11px] font-medium text-slate-500 dark:text-zinc-500">
          历史会话
        </div>
        {filteredSessions.length === 0 ? (
          <div className="px-2.5 py-4 text-[12px] text-slate-400 dark:text-zinc-500 text-center">
            未找到匹配的对话
          </div>
        ) : (
          <div className="space-y-0.5">
            {filteredSessions.map((session) => {
              const selected = session.id === activeSessionId && activeView === "chat";
              const isEditing = editingId === session.id;

              return (
                <div
                  key={session.id}
                  className={`group flex items-center gap-1 rounded-lg px-2 py-1.5 transition-colors ${
                    selected
                      ? "bg-slate-200/80 dark:bg-zinc-800/90 text-slate-900 dark:text-zinc-100"
                      : "text-slate-600 dark:text-zinc-400 hover:bg-slate-200/45 dark:hover:bg-zinc-900/90 hover:text-slate-900 dark:hover:text-zinc-100"
                  }`}
                >
                  {isEditing ? (
                    <form
                      className="flex-1 flex items-center gap-1 min-w-0"
                      onSubmit={(e) => {
                        e.preventDefault();
                        commitRename();
                      }}
                    >
                      <input
                        type="text"
                        autoFocus
                        value={draftTitle}
                        onChange={(e) => setDraftTitle(e.target.value)}
                        onBlur={commitRename}
                        onKeyDown={(e) => {
                          if (e.key === "Escape") {
                            setEditingId(null);
                            setDraftTitle("");
                          }
                        }}
                        className="flex-1 min-w-0 h-6 px-1.5 rounded bg-white dark:bg-[#0D1117] border border-blue-500/60 text-[12px] text-slate-900 dark:text-zinc-100 focus:outline-none"
                      />
                      <button
                        type="submit"
                        className="p-1 text-emerald-600 dark:text-emerald-400 cursor-pointer"
                        aria-label="保存标题"
                        onMouseDown={(e) => e.preventDefault()}
                      >
                        <Check className="w-3.5 h-3.5" />
                      </button>
                    </form>
                  ) : (
                    <>
                      <button
                        type="button"
                        onClick={() => {
                          onSelectSession(session.id);
                          handleNav("chat");
                        }}
                        onDoubleClick={() => beginRename(session)}
                        className="flex-1 text-left text-[13px] leading-snug truncate cursor-pointer py-0.5"
                        title={session.title || "新对话"}
                      >
                        {session.title || "新对话"}
                      </button>
                      <div className="flex items-center shrink-0 opacity-0 group-hover:opacity-100 focus-within:opacity-100 transition-opacity">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            beginRename(session);
                          }}
                          className="p-1 rounded text-slate-400 dark:text-zinc-500 hover:text-slate-800 dark:hover:text-zinc-100 cursor-pointer"
                          aria-label="重命名对话"
                          title="重命名"
                        >
                          <Pencil className="w-3 h-3" />
                        </button>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onDeleteSession(session.id);
                          }}
                          className="p-1 rounded text-slate-400 dark:text-zinc-500 hover:text-red-600 dark:hover:text-red-400 cursor-pointer"
                          aria-label="删除对话"
                          title="删除"
                        >
                          <Trash2 className="w-3 h-3" />
                        </button>
                      </div>
                    </>
                  )}
                </div>
              );
            })}
          </div>
        )}

        {/* Secondary workspace views */}
        <div className="mt-4 pt-3 border-t border-slate-200 dark:border-zinc-800/80 space-y-0.5">
          <div className="px-2 pb-1 text-[11px] font-medium text-slate-500 dark:text-zinc-500">
            扩展工作区
          </div>
          {TOOL_NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeView === item.id;
            const count = item.id === "planner" && planCount > 0 ? String(planCount) : null;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => handleNav(item.id)}
                className={`w-full flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg text-[13px] transition-colors whitespace-nowrap cursor-pointer ${
                  isActive
                    ? "bg-blue-50 dark:bg-blue-500/15 text-blue-700 dark:text-blue-300 font-medium"
                    : "text-slate-600 dark:text-zinc-400 hover:bg-slate-200/45 dark:hover:bg-zinc-900/90 hover:text-slate-900 dark:hover:text-zinc-100"
                }`}
              >
                <span className="flex items-center gap-2 min-w-0">
                  <Icon className="w-3.5 h-3.5 shrink-0" />
                  <span className="truncate">{item.label}</span>
                </span>
                {count && (
                  <span className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-zinc-500">
                    {count}
                  </span>
                )}
              </button>
            );
          })}
        </div>
      </div>

      {/* Bottom dock: Primary Model Selector (Gemini / Ollama / OpenAI-Compat) + Fallback + Memory */}
      <div className="shrink-0 p-3 border-t border-slate-200 dark:border-zinc-800/90 space-y-2">
        {/* Flash / Pro Quick Toggle */}
        <div className="grid grid-cols-2 gap-1 p-0.5 rounded-lg bg-slate-200/70 dark:bg-zinc-900">
          <button
            type="button"
            onClick={() => onChangeModel("gemini-3.5-flash-lite")}
            className={`h-7.5 inline-flex items-center justify-center gap-1.5 rounded-md text-[12px] font-medium transition-colors whitespace-nowrap cursor-pointer ${
              model === "gemini-3.5-flash-lite"
                ? "bg-white dark:bg-zinc-800 text-slate-900 dark:text-zinc-100 shadow-xs"
                : "text-slate-600 dark:text-zinc-400 hover:text-slate-900 dark:hover:text-zinc-100"
            }`}
            title="极速轻量 · gemini-3.5-flash-lite"
          >
            <Zap className="w-3.5 h-3.5" />
            Flash
          </button>
          <button
            type="button"
            onClick={() => onChangeModel("gemini-helium")}
            className={`h-7.5 inline-flex items-center justify-center gap-1.5 rounded-md text-[12px] font-medium transition-colors whitespace-nowrap cursor-pointer ${
              model === "gemini-helium"
                ? "bg-white dark:bg-zinc-800 text-slate-900 dark:text-zinc-100 shadow-xs"
                : "text-slate-600 dark:text-zinc-400 hover:text-slate-900 dark:hover:text-zinc-100"
            }`}
            title="推荐深度 · gemini-helium"
          >
            <Sparkles className="w-3.5 h-3.5" />
            Pro
          </button>
        </div>

        {/* Full Primary Model Dropdown (incl. Local Ollama & OpenAI-Compat) */}
        <div className="flex items-center gap-1.5">
          <div className="relative flex-1 min-w-0">
            <Cpu className="w-3.5 h-3.5 text-slate-400 dark:text-zinc-500 absolute left-2 top-1/2 -translate-y-1/2 pointer-events-none" />
            <select
              value={model}
              onChange={(e) => onChangeModel(e.target.value as ModelId)}
              aria-label="选择主模型"
              className="w-full h-8 rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#141821] pl-7 pr-2 text-[12px] font-mono text-slate-800 dark:text-zinc-200 focus:outline-none focus:border-blue-500/60 cursor-pointer truncate"
            >
              <optgroup label="Google Gemini">
                <option value="gemini-3.5-flash-lite">gemini-3.5-flash-lite</option>
                <option value="gemini-helium">gemini-helium (Pro)</option>
              </optgroup>
              {modelCatalog?.openaiCompat.configured && (
                <optgroup label="OpenAI 兼容接口">
                  <option value={`openai:${modelCatalog.openaiCompat.defaultModel}`}>
                    openai:{modelCatalog.openaiCompat.defaultModel}
                  </option>
                </optgroup>
              )}
              <optgroup
                label={
                  modelCatalog?.ollama.reachable
                    ? `本地 Ollama (${modelCatalog.ollama.models.length} 个)`
                    : "本地 Ollama"
                }
              >
                {modelCatalog?.ollama.models && modelCatalog.ollama.models.length > 0 ? (
                  modelCatalog.ollama.models.map((tag) => (
                    <option key={tag} value={`ollama:${tag}`}>
                      ollama:{tag}
                    </option>
                  ))
                ) : (
                  <option value={`ollama:${modelCatalog?.ollama.defaultModel || "llama3.2"}`}>
                    ollama:{modelCatalog?.ollama.defaultModel || "llama3.2"}
                    {modelCatalog?.ollama.reachable ? "" : "（离线）"}
                  </option>
                )}
              </optgroup>
            </select>
          </div>
          <button
            type="button"
            onClick={() => {
              onOpenFallbackSettings();
              onCloseMobile();
            }}
            className={`h-8 w-8 inline-flex items-center justify-center rounded-lg border transition-colors shrink-0 cursor-pointer ${
              fallbackEnabled
                ? "border-blue-200 dark:border-blue-500/40 bg-blue-50/70 dark:bg-blue-500/10 text-blue-600 dark:text-blue-400 hover:bg-blue-100/70 dark:hover:bg-blue-500/20"
                : "border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#141821] text-slate-500 dark:text-zinc-400 hover:bg-slate-100 dark:hover:bg-[#1B202C]"
            }`}
            title={fallbackEnabled ? "自动降级备用模型已开启（点击设置顺序）" : "自动降级备用模型已关闭（点击开启）"}
            aria-label="打开自动降级备用模型设置"
          >
            <Settings2 className="w-3.5 h-3.5" />
          </button>
        </div>

        {/* Memory Management Modal Button */}
        <button
          type="button"
          onClick={() => {
            onOpenMemoryModal();
            onCloseMobile();
          }}
          className="w-full h-9 px-3 flex items-center justify-between rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#141821] text-[13px] font-medium text-slate-700 dark:text-zinc-200 hover:bg-slate-100 dark:hover:bg-[#1B202C] transition-colors cursor-pointer"
        >
          <span className="flex items-center gap-2 whitespace-nowrap">
            <Database className="w-4 h-4 text-slate-500 dark:text-zinc-400" />
            长期记忆管理
          </span>
          <span className="text-[11px] font-mono tabular-nums text-slate-500 dark:text-zinc-400">
            {authorizedMemoryCount}
          </span>
        </button>
      </div>
    </div>
  );

  return (
    <>
      {/* Desktop collapsible sidebar */}
      {!collapsed && (
        <aside className="hidden lg:block w-[264px] shrink-0 h-full">{sidebarContent}</aside>
      )}
      {/* Mobile overlay drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="fixed inset-0 bg-slate-950/55 backdrop-blur-[1px]" onClick={onCloseMobile} />
          <aside className="relative w-[276px] max-w-[85vw] h-full z-10">{sidebarContent}</aside>
        </div>
      )}
    </>
  );
}
