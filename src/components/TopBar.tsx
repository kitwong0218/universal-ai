import {
  Download,
  Menu,
  Moon,
  PanelLeftOpen,
  PanelRightClose,
  PanelRightOpen,
  Sun,
  UserCheck,
  UserRound,
} from "lucide-react";
import type { AuthenticatedUser, ModelId, WorkspaceView } from "../types/universal";

interface TopBarProps {
  activeView: WorkspaceView;
  sessionTitle?: string;
  model: ModelId;
  theme: "dark" | "light";
  onToggleTheme: () => void;
  sidebarCollapsed: boolean;
  onExpandSidebar: () => void;
  artifactOpen: boolean;
  onToggleArtifact: () => void;
  onOpenMobileMenu: () => void;
  onExportMarkdown?: () => void;
  geminiConfigured: boolean | null;
  currentUser: AuthenticatedUser | null;
  onOpenAuthModal: () => void;
}

const VIEW_TITLES: Record<WorkspaceView, string> = {
  chat: "主智能体对话",
  planner: "任务规划",
  collab: "多 Agent 协作",
  memory: "长期记忆",
  tools: "工具与沙箱",
  agents: "Agent 架构",
  guide: "运行说明",
};

export function TopBar({
  activeView,
  sessionTitle,
  model,
  theme,
  onToggleTheme,
  sidebarCollapsed,
  onExpandSidebar,
  artifactOpen,
  onToggleArtifact,
  onOpenMobileMenu,
  onExportMarkdown,
  geminiConfigured,
  currentUser,
  onOpenAuthModal,
}: TopBarProps) {
  const displayTitle =
    activeView === "chat" && sessionTitle ? sessionTitle : VIEW_TITLES[activeView];

  return (
    <header className="h-13 shrink-0 bg-white dark:bg-[#0D1117] border-b border-slate-200 dark:border-zinc-800/80 px-3 sm:px-4 flex items-center justify-between gap-4">
      <div className="flex items-center gap-2.5 min-w-0">
        <button
          type="button"
          onClick={onOpenMobileMenu}
          className="lg:hidden p-1.5 rounded-lg text-slate-600 dark:text-zinc-300 hover:bg-slate-100 dark:hover:bg-zinc-800 transition-colors cursor-pointer"
          aria-label="打开边栏"
        >
          <Menu className="w-5 h-5" />
        </button>

        {sidebarCollapsed && (
          <button
            type="button"
            onClick={onExpandSidebar}
            className="hidden lg:inline-flex p-1.5 rounded-lg text-slate-600 dark:text-zinc-300 hover:bg-slate-100 dark:hover:bg-zinc-800 transition-colors cursor-pointer"
            aria-label="展开边栏"
            title="展开左侧边栏"
          >
            <PanelLeftOpen className="w-4 h-4" />
          </button>
        )}

        <h1 className="text-[14px] font-semibold text-slate-900 dark:text-zinc-100 truncate whitespace-nowrap">
          {displayTitle}
        </h1>
        <span className="hidden sm:inline text-slate-300 dark:text-zinc-700" aria-hidden="true">
          ·
        </span>
        <span className="hidden sm:inline text-[12px] font-mono text-slate-500 dark:text-zinc-400 whitespace-nowrap shrink-0">
          {model === "gemini-helium"
            ? "Pro"
            : model === "gemini-3.5-flash-lite"
              ? "Flash"
              : model.startsWith("ollama:")
                ? `Ollama · ${model.slice("ollama:".length)}`
                : model.startsWith("openai:")
                  ? `OpenAI · ${model.slice("openai:".length)}`
                  : model}
        </span>

        {geminiConfigured === false && (
          <>
            <span className="hidden md:inline text-slate-300 dark:text-zinc-700" aria-hidden="true">
              ·
            </span>
            <span className="hidden md:inline text-[12px] text-red-600 dark:text-red-400 whitespace-nowrap shrink-0">
              未配置服务端 API 密钥
            </span>
          </>
        )}
      </div>

      <div className="flex items-center gap-1.5 shrink-0">
        {activeView === "chat" && onExportMarkdown && (
          <button
            type="button"
            onClick={onExportMarkdown}
            className="h-8 inline-flex items-center gap-1.5 px-2.5 rounded-lg text-[12px] font-medium text-slate-600 dark:text-zinc-300 hover:bg-slate-100 dark:hover:bg-zinc-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            aria-label="导出当前对话为 Markdown"
            title="一键导出当前对话为 Markdown (.md)"
          >
            <Download className="w-4 h-4" />
            <span className="hidden sm:inline">导出 .md</span>
          </button>
        )}

        <button
          type="button"
          onClick={onOpenAuthModal}
          className={`h-8 inline-flex items-center gap-1.5 px-2.5 rounded-lg text-[12px] font-medium border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
            currentUser
              ? "border-emerald-200 dark:border-emerald-800/70 bg-emerald-50 dark:bg-emerald-950/30 text-emerald-700 dark:text-emerald-300"
              : "border-slate-200 dark:border-zinc-800 text-slate-600 dark:text-zinc-300 hover:bg-slate-100 dark:hover:bg-zinc-800"
          }`}
          aria-label={currentUser ? `已登录账户 ${currentUser.username}` : "账户登录或注册"}
          title={currentUser ? `已认证账户 @${currentUser.username}（点击管理/退出）` : "当前为匿名浏览器会话，点击登录或注册账户"}
        >
          {currentUser ? <UserCheck className="w-3.5 h-3.5" /> : <UserRound className="w-3.5 h-3.5" />}
          <span className="hidden sm:inline">
            {currentUser ? `@${currentUser.username}` : "匿名会话 · 登录"}
          </span>
        </button>

        <button
          type="button"
          onClick={onToggleTheme}
          className="h-8 inline-flex items-center gap-1.5 px-2.5 rounded-lg text-[12px] font-medium text-slate-600 dark:text-zinc-300 hover:bg-slate-100 dark:hover:bg-zinc-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          aria-label={theme === "dark" ? "切换为浅色主题" : "切换为深色主题"}
          title={theme === "dark" ? "切换为浅色模式" : "切换为深色模式"}
        >
          {theme === "dark" ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
          <span className="hidden sm:inline">{theme === "dark" ? "浅色" : "深色"}</span>
        </button>

        <button
          type="button"
          onClick={onToggleArtifact}
          className={`h-8 inline-flex items-center gap-1.5 px-2.5 rounded-lg text-[12px] font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
            artifactOpen
              ? "bg-slate-200/80 dark:bg-zinc-800 text-slate-900 dark:text-zinc-100"
              : "text-slate-600 dark:text-zinc-300 hover:bg-slate-100 dark:hover:bg-zinc-800"
          }`}
          aria-label={artifactOpen ? "收起沙箱工作区" : "展开沙箱工作区"}
          title={artifactOpen ? "收起右侧工作区" : "展开右侧 Artifact / 沙箱工作区"}
        >
          {artifactOpen ? (
            <PanelRightClose className="w-4 h-4" />
          ) : (
            <PanelRightOpen className="w-4 h-4" />
          )}
          <span className="hidden sm:inline">工作区</span>
        </button>
      </div>
    </header>
  );
}
