import { ArrowRight } from "lucide-react";
import type { AgentDefinition, AgentId } from "../types/universal";

interface AgentsViewProps {
  agents: AgentDefinition[];
  onStartChatWithAgent: (agentId: AgentId) => void;
}

export function AgentsView({ agents, onStartChatWithAgent }: AgentsViewProps) {
  return (
    <div className="h-full overflow-y-auto px-4 lg:px-6 py-6 bg-slate-50 dark:bg-[#0D1117]">
      <div className="max-w-5xl mx-auto space-y-6">
        <div>
          <h2 className="text-[20px] font-semibold text-slate-900 dark:text-zinc-100">
            多 Agent 可扩展架构
          </h2>
          <p className="mt-1.5 text-[14px] leading-relaxed text-slate-600 dark:text-zinc-400 max-w-3xl">
            所有智能体统一注册在服务端{" "}
            <code className="font-mono text-[13px] px-1.5 py-0.5 rounded bg-slate-200/70 dark:bg-zinc-800 text-slate-800 dark:text-zinc-200">
              server/agents/registry.ts
            </code>{" "}
            中，共享同一套输入/输出契约、工具权限声明与记忆授权机制。未来新增专业 Agent 只需追加注册条目与专属工具插件。
          </p>
        </div>

        <div className="rounded-xl border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#14171F] divide-y divide-slate-200 dark:divide-zinc-800">
          {agents.map((agent) => {
            const enabledTools = [
              agent.defaultTools.search ? "联网搜索" : null,
              agent.defaultTools.codeExecution ? "代码沙箱" : null,
              agent.defaultTools.memory ? "长期记忆" : null,
              agent.defaultTools.externalApis ? "外部 API" : null,
            ].filter(Boolean);

            return (
              <div key={agent.id} className="p-5 flex flex-col gap-3">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <h3 className="text-[16px] font-semibold text-slate-900 dark:text-zinc-100">
                        {agent.name}
                      </h3>
                      <span className="text-[12px] text-slate-400 dark:text-zinc-600">·</span>
                      <span className="text-[13px] text-slate-600 dark:text-zinc-400">
                        {agent.role}
                      </span>
                      <span className="text-[12px] text-slate-400 dark:text-zinc-600">·</span>
                      <span
                        className={`text-[12px] font-medium ${
                          agent.status === "active"
                            ? "text-emerald-700 dark:text-emerald-400"
                            : "text-amber-700 dark:text-amber-400"
                        }`}
                      >
                        {agent.status === "active" ? "已启用" : "扩展槽位"}
                      </span>
                    </div>
                    <p className="mt-1.5 text-[14px] leading-relaxed text-slate-700 dark:text-zinc-300">
                      {agent.description}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => onStartChatWithAgent(agent.id)}
                    className="h-9 inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-zinc-700 bg-white dark:bg-zinc-900 px-3 text-[13px] font-medium text-slate-900 dark:text-zinc-100 hover:bg-slate-50 dark:hover:bg-zinc-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    发起对话
                    <ArrowRight className="w-3.5 h-3.5" />
                  </button>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-2 border-t border-slate-100 dark:border-zinc-800/80 text-[12px]">
                  <div>
                    <div className="font-medium text-slate-500 dark:text-zinc-500 mb-1">
                      默认授权工具
                    </div>
                    <div className="text-slate-700 dark:text-zinc-300">
                      {enabledTools.join(" · ") || "无"}
                    </div>
                  </div>
                  <div>
                    <div className="font-medium text-slate-500 dark:text-zinc-500 mb-1">
                      当前核心能力
                    </div>
                    <div className="text-slate-700 dark:text-zinc-300">
                      {agent.capabilities.join(" / ")}
                    </div>
                  </div>
                  <div>
                    <div className="font-medium text-slate-500 dark:text-zinc-500 mb-1">
                      后续可扩展方向
                    </div>
                    <div className="text-slate-600 dark:text-zinc-400">
                      {agent.futureExtensions.join(" / ")}
                    </div>
                  </div>
                </div>

                <div className="text-[12px] font-mono text-slate-500 dark:text-zinc-500">
                  输入：{agent.inputContract}　|　输出：{agent.outputContract}
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
