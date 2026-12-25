export function GuideView() {
  return (
    <div className="h-full overflow-y-auto px-4 lg:px-6 py-6 bg-slate-50 dark:bg-[#0D1117]">
      <div className="max-w-4xl mx-auto space-y-6">
        <section className="rounded-xl border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#14171F] p-6">
          <h2 className="text-[20px] font-semibold text-slate-900 dark:text-zinc-100">
            系统架构与设计原则
          </h2>
          <p className="mt-2 text-[14px] leading-relaxed text-slate-700 dark:text-zinc-300">
            Universal AI 采用前后端分离的模块化全栈架构：所有 Gemini 模型调用、工具执行与安全校验均在服务端完成，前端仅通过类型安全的{" "}
            <code className="font-mono text-[13px] bg-slate-100 dark:bg-zinc-800 px-1.5 py-0.5 rounded text-slate-800 dark:text-zinc-200">
              /api/*
            </code>{" "}
            接口交互，并携带{" "}
            <code className="font-mono text-[13px] bg-slate-100 dark:bg-zinc-800 px-1.5 py-0.5 rounded text-slate-800 dark:text-zinc-200">
              X-Requested-With: UniversalAI
            </code>{" "}
            防跨站请求头与签名会话 Cookie。
          </p>

          <div className="mt-5 grid grid-cols-1 md:grid-cols-2 gap-4 text-[13px]">
            <div className="rounded-lg bg-slate-50 dark:bg-[#0D1117] border border-slate-200 dark:border-zinc-800 p-4">
              <div className="font-semibold text-slate-900 dark:text-zinc-100">
                服务端（Express + TypeScript）
              </div>
              <ul className="mt-2 space-y-1.5 text-slate-600 dark:text-zinc-400 list-disc pl-4">
                <li><code className="font-mono">server/gemini.ts</code>：统一免费模型入口、重试与取消。</li>
                <li><code className="font-mono">server/agents/registry.ts</code>：多 Agent 注册表与权限上限。</li>
                <li><code className="font-mono">server/agents/orchestrator.ts</code>：多轮工具调用与幂等追踪。</li>
                <li><code className="font-mono">server/agents/planner.ts</code>：结构化任务拆解与步骤执行。</li>
                <li><code className="font-mono">server/tools/sandbox.ts</code>：隔离 JS 沙箱子进程与进程组清理。</li>
                <li><code className="font-mono">server/tools/externalApi.ts</code>：SSRF 与 DNS Rebinding 防护代理。</li>
              </ul>
            </div>
            <div className="rounded-lg bg-slate-50 dark:bg-[#0D1117] border border-slate-200 dark:border-zinc-800 p-4">
              <div className="font-semibold text-slate-900 dark:text-zinc-100">
                前端（React + Vite + Tailwind）
              </div>
              <ul className="mt-2 space-y-1.5 text-slate-600 dark:text-zinc-400 list-disc pl-4">
                <li><code className="font-mono">services/api.ts</code>：封装服务端接口，统一 Cookie 与 CSRF 头。</li>
                <li><code className="font-mono">services/memoryStore.ts</code>：Schema v2 迁移与安全导入导出。</li>
                <li><code className="font-mono">components/Sidebar.tsx</code>：可折叠边栏、会话搜索/重命名与模型切换。</li>
                <li><code className="font-mono">components/ChatWorkspace.tsx</code>：双主题对话、快捷 <code className="font-mono">/</code> 指令与取消。</li>
                <li><code className="font-mono">components/ArtifactDrawer.tsx</code>：右侧代码编辑器、终端与协作面板。</li>
                <li><code className="font-mono">components/MarkdownText.tsx</code>：GFM Markdown 与高亮代码块安全渲染。</li>
              </ul>
            </div>
          </div>
        </section>

        <section className="rounded-xl border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#14171F] p-6 space-y-3">
          <h3 className="text-[17px] font-semibold text-slate-900 dark:text-zinc-100">
            本地运行说明
          </h3>
          <div className="rounded-lg bg-[#0D1117] border border-zinc-800 text-zinc-200 p-4 font-mono text-[13px] leading-relaxed overflow-x-auto">
            <div># 1. 安装依赖</div>
            <div>npm install</div>
            <div className="mt-2"># 2. 配置服务端环境变量（GEMINI_API_KEY / SESSION_SECRET）</div>
            <div>cp .env.example .env</div>
            <div className="mt-2"># 3. 启动全栈开发服务（默认端口 3000）</div>
            <div>npm run dev</div>
            <div className="mt-2"># 4. 生产构建</div>
            <div>npm run build</div>
          </div>
          <p className="text-[13px] text-slate-600 dark:text-zinc-400">
            界面中的 <strong className="font-semibold">Flash</strong> /{" "}
            <strong className="font-semibold">Pro</strong> 切换分别对应后端免费模型{" "}
            <code className="font-mono">gemini-3.5-flash-lite</code> 与{" "}
            <code className="font-mono">gemini-helium</code>。
          </p>
        </section>
      </div>
    </div>
  );
}
