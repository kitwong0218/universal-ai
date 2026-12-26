import React, { useState } from "react";
import { Loader2, Play, Plus, Trash2 } from "lucide-react";
import type {
  ExternalApiResult,
  ExternalToolConfig,
  SandboxExecutionResult,
} from "../types/universal";
import { invokeExternalApiTool, runSandboxCode } from "../services/api";
import { PUBLIC_API_PRESETS } from "../services/toolStore";

interface ToolsViewProps {
  externalTools: ExternalToolConfig[];
  onSaveExternalTools: (tools: ExternalToolConfig[]) => void;
}

const TOOLS_WORKFLOW_STORAGE_KEY = "uai_tools_workflow_id_v1";

function createStableId(prefix: string): string {
  const rand =
    typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
      ? crypto.randomUUID().replace(/-/g, "").slice(0, 16)
      : `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 10)}`;
  return `${prefix}-${rand}`;
}

function getOrCreateToolsWorkflowId(): string {
  try {
    const existing = window.sessionStorage.getItem(TOOLS_WORKFLOW_STORAGE_KEY)?.trim();
    if (existing && /^[a-zA-Z0-9][a-zA-Z0-9._:@/-]{0,63}$/.test(existing)) {
      return existing;
    }
    const created = createStableId("tools-wf");
    window.sessionStorage.setItem(TOOLS_WORKFLOW_STORAGE_KEY, created);
    return created;
  } catch {
    return createStableId("tools-wf");
  }
}

const DEFAULT_CODE = `// 服务端隔离 JavaScript 沙箱（ES2022，3 秒超时，禁止网络与文件系统）
const samples = [12, 18, 25, 31, 29, 42, 38];
const avg = samples.reduce((a, b) => a + b, 0) / samples.length;
const variance = samples.reduce((s, x) => s + (x - avg) ** 2, 0) / samples.length;
console.log("样本数量:", samples.length);
console.log("平均值:", avg.toFixed(2));
return {
  mean: Number(avg.toFixed(2)),
  stdDev: Number(Math.sqrt(variance).toFixed(2)),
  max: Math.max(...samples),
  min: Math.min(...samples),
};`;

export function ToolsView({ externalTools, onSaveExternalTools }: ToolsViewProps) {
  const [code, setCode] = useState(DEFAULT_CODE);
  const [runningCode, setRunningCode] = useState(false);
  const [codeResult, setCodeResult] = useState<SandboxExecutionResult | null>(null);

  const [newName, setNewName] = useState("");
  const [newDesc, setNewDesc] = useState("");
  const [newUrl, setNewUrl] = useState("");
  const [newMethod, setNewMethod] = useState<"GET" | "POST">("GET");

  const [testingId, setTestingId] = useState<string | null>(null);
  const [workflowId] = useState<string>(() => getOrCreateToolsWorkflowId());
  const [toolTaskIds, setToolTaskIds] = useState<Record<string, string>>({});
  const [testResult, setTestResult] = useState<{ toolName: string; res: ExternalApiResult } | null>(
    null
  );

  const handleRunCode = async () => {
    setRunningCode(true);
    try {
      const res = await runSandboxCode(code);
      setCodeResult(res);
    } catch (err) {
      setCodeResult({
        success: false,
        stdout: [],
        returnValue: "",
        durationMs: 0,
        error: err instanceof Error ? err.message : "沙箱请求失败。",
      });
    } finally {
      setRunningCode(false);
    }
  };

  const handleAddTool = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newName.trim() || !newUrl.trim()) return;
    const item: ExternalToolConfig = {
      id: `api_${Date.now().toString(36)}`,
      name: newName.trim().slice(0, 60),
      description: newDesc.trim().slice(0, 200),
      url: newUrl.trim(),
      method: newMethod,
      enabled: true,
    };
    onSaveExternalTools([item, ...externalTools]);
    setNewName("");
    setNewDesc("");
    setNewUrl("");
    setNewMethod("GET");
  };

  const handleAddPreset = (preset: Omit<ExternalToolConfig, "id" | "enabled">) => {
    if (externalTools.some((t) => t.url === preset.url)) return;
    onSaveExternalTools([
      {
        id: `api_${Date.now().toString(36)}`,
        ...preset,
        enabled: true,
      },
      ...externalTools,
    ]);
  };

  const handleTestTool = async (tool: ExternalToolConfig) => {
    setTestingId(tool.id);
    const stableTaskId = toolTaskIds[tool.id] || createStableId("tools-task");
    if (!toolTaskIds[tool.id]) {
      setToolTaskIds((prev) => ({ ...prev, [tool.id]: stableTaskId }));
    }
    try {
      const res = await invokeExternalApiTool({
        url: tool.url,
        method: tool.method,
        headers: tool.headers,
        workflowId,
        taskId: stableTaskId,
      });
      setTestResult({ toolName: tool.name, res });
    } catch (err) {
      setTestResult({
        toolName: tool.name,
        res: {
          ok: false,
          status: 0,
          statusText: "ERROR",
          url: tool.url,
          contentType: "",
          data: null,
          truncated: false,
          durationMs: 0,
          error: err instanceof Error ? err.message : "测试请求失败。",
        },
      });
    } finally {
      setTestingId(null);
    }
  };

  return (
    <div className="h-full overflow-y-auto px-4 lg:px-6 py-6">
      <div className="max-w-5xl mx-auto space-y-6">
        {/* Built-in Tool Overview */}
        <section className="rounded-xl border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#14171F] p-5">
          <h2 className="text-[18px] font-semibold text-slate-900 dark:text-zinc-100">内置真实工具模块</h2>
          <div className="mt-4 grid grid-cols-1 md:grid-cols-3 gap-4 pt-3 border-t border-slate-200 dark:border-zinc-800">
            <div>
              <div className="text-[14px] font-semibold text-slate-900 dark:text-zinc-100">联网搜索与网页读取</div>
              <p className="mt-1 text-[13px] leading-relaxed text-slate-600 dark:text-zinc-400">
                基于 Gemini 原生 Google Search Grounding 与 URL Context 实现，所有联网结论均附带真实可点击来源链接。
              </p>
            </div>
            <div>
              <div className="text-[14px] font-semibold text-slate-900 dark:text-zinc-100">隔离 JavaScript 沙箱</div>
              <p className="mt-1 text-[13px] leading-relaxed text-slate-600 dark:text-zinc-400">
                服务端双层沙箱运行：生产环境默认采用 Docker 只读无网容器（seccomp + cgroups v2）叠加 Node --permission 与 VM 上下文，本地开发环境保留 Node --permission + VM 隔离与 3 秒超时保护。
              </p>
            </div>
            <div>
              <div className="text-[14px] font-semibold text-slate-900 dark:text-zinc-100">受控外部 API 扩展</div>
              <p className="mt-1 text-[13px] leading-relaxed text-slate-600 dark:text-zinc-400">
                服务端代理执行 HTTP GET/POST，内置内网/回环 IP 与 DNS 校验、重定向检查、超时与 128KB 响应体积上限。
              </p>
            </div>
          </div>
        </section>

        {/* Live Sandbox Runner */}
        <section className="rounded-xl border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#14171F] p-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-[16px] font-semibold text-slate-900 dark:text-zinc-100">代码执行沙箱验证器</h3>
              <p className="mt-0.5 text-[13px] text-slate-500 dark:text-zinc-400">
                直接测试服务端沙箱真实执行输出（与 Agent 调用的 execute_javascript 工具一致）。
              </p>
            </div>
            <button
              type="button"
              onClick={handleRunCode}
              disabled={runningCode}
              className="h-9 inline-flex items-center gap-1.5 rounded-lg bg-blue-600 dark:bg-blue-600 px-3.5 text-[13px] font-medium text-white hover:bg-blue-700 dark:hover:bg-blue-500 disabled:opacity-50 transition-colors cursor-pointer"
            >
              {runningCode ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <Play className="w-3.5 h-3.5" />
              )}
              运行代码
            </button>
          </div>

          <textarea
            value={code}
            onChange={(e) => setCode(e.target.value)}
            rows={9}
            spellCheck={false}
            className="mt-3 w-full rounded-lg border border-slate-300 dark:border-zinc-700 bg-slate-900 dark:bg-[#0B0E14] text-[#F8FAFC] font-mono text-[13px] leading-relaxed p-4 focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/30"
          />

          {codeResult && (
            <div className="mt-3 rounded-lg border border-slate-200 dark:border-zinc-800 bg-slate-50 dark:bg-[#0D1117] p-4 text-[13px]">
              <div className="flex items-center justify-between text-[12px] mb-2">
                <span
                  className={`font-medium ${codeResult.success ? "text-emerald-700 dark:text-emerald-400" : "text-red-700 dark:text-red-400"}`}
                >
                  {codeResult.success ? "执行成功" : "执行出错"}
                </span>
                <span className="font-mono tabular-nums text-slate-500 dark:text-zinc-400">
                  耗时 {codeResult.durationMs}ms
                </span>
              </div>
              {codeResult.stdout.length > 0 && (
                <div className="mb-2">
                  <div className="text-[11px] text-slate-500 dark:text-zinc-400 mb-1">console 输出</div>
                  <pre className="font-mono text-[12px] text-slate-900 dark:text-zinc-100 whitespace-pre-wrap">
                    {codeResult.stdout.join("\n")}
                  </pre>
                </div>
              )}
              {codeResult.success ? (
                <div>
                  <div className="text-[11px] text-slate-500 dark:text-zinc-400 mb-1">返回值</div>
                  <pre className="font-mono text-[12px] text-slate-900 dark:text-zinc-100 whitespace-pre-wrap">
                    {codeResult.returnValue}
                  </pre>
                </div>
              ) : (
                <pre className="font-mono text-[12px] text-red-700 dark:text-red-400 whitespace-pre-wrap">
                  {codeResult.error}
                </pre>
              )}
            </div>
          )}
        </section>

        {/* External API Extensions */}
        <section className="rounded-xl border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#14171F] p-5 space-y-5">
          <div>
            <h3 className="text-[16px] font-semibold text-slate-900 dark:text-zinc-100">外部 API 扩展注册表</h3>
            <p className="mt-0.5 text-[13px] text-slate-500 dark:text-zinc-400">
              启用后的接口会自动作为动态函数工具暴露给「主协调 Agent」和「执行 Agent」。
            </p>
          </div>

          {/* Public Free Presets */}
          <div className="flex flex-wrap items-center gap-2 text-[12px]">
            <span className="text-slate-500 dark:text-zinc-400">快速添加免密钥公开 API：</span>
            {PUBLIC_API_PRESETS.map((preset) => (
              <button
                key={preset.name}
                type="button"
                onClick={() => handleAddPreset(preset)}
                className="px-2.5 py-1 rounded-md border border-slate-300 dark:border-zinc-700 bg-slate-50 dark:bg-[#0D1117] text-slate-700 dark:text-zinc-300 hover:border-slate-400 dark:hover:border-zinc-600 hover:text-slate-900 dark:text-zinc-100 transition-colors cursor-pointer"
              >
                + {preset.name}
              </button>
            ))}
          </div>

          {/* Registration Form */}
          <form onSubmit={handleAddTool} className="grid grid-cols-1 md:grid-cols-12 gap-3 pt-2 border-t border-slate-200 dark:border-zinc-800">
            <input
              type="text"
              required
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder="工具名称（如 天气查询）"
              className="md:col-span-3 h-9 rounded-lg border border-slate-300 dark:border-zinc-700 px-3 text-[13px]"
            />
            <select
              value={newMethod}
              onChange={(e) => setNewMethod(e.target.value as "GET" | "POST")}
              className="md:col-span-2 h-9 rounded-lg border border-slate-300 dark:border-zinc-700 px-2.5 text-[13px] bg-white dark:bg-[#14171F]"
            >
              <option value="GET">GET</option>
              <option value="POST">POST</option>
            </select>
            <input
              type="url"
              required
              value={newUrl}
              onChange={(e) => setNewUrl(e.target.value)}
              placeholder="https://api.example.com/endpoint"
              className="md:col-span-5 h-9 rounded-lg border border-slate-300 dark:border-zinc-700 px-3 text-[13px] font-mono"
            />
            <button
              type="submit"
              className="md:col-span-2 h-9 inline-flex items-center justify-center gap-1 rounded-lg bg-blue-600 dark:bg-blue-600 text-white text-[13px] font-medium hover:bg-blue-700 dark:hover:bg-blue-500 cursor-pointer"
            >
              <Plus className="w-4 h-4" />
              添加接口
            </button>
            <input
              type="text"
              value={newDesc}
              onChange={(e) => setNewDesc(e.target.value)}
              placeholder="用途说明（帮助 Agent 判断何时调用该工具）"
              className="md:col-span-12 h-9 rounded-lg border border-slate-300 dark:border-zinc-700 px-3 text-[13px]"
            />
          </form>

          {/* Registered List */}
          {externalTools.length === 0 ? (
            <div className="rounded-lg border border-dashed border-slate-300 dark:border-zinc-700 px-4 py-8 text-center text-[13px] text-slate-500 dark:text-zinc-400">
              尚未注册外部 API 工具，可点击上方免密钥预设或自行添加 HTTPS 接口。
            </div>
          ) : (
            <div className="divide-y divide-slate-200 dark:divide-zinc-800 border-t border-slate-200 dark:border-zinc-800">
              {externalTools.map((tool) => (
                <div key={tool.id} className="py-3.5 flex flex-wrap items-center justify-between gap-3">
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="text-[14px] font-medium text-slate-900 dark:text-zinc-100">{tool.name}</span>
                      <span className="text-[12px] font-mono text-slate-500 dark:text-zinc-400">{tool.method}</span>
                    </div>
                    <div className="text-[12px] font-mono text-slate-500 dark:text-zinc-400 truncate">{tool.url}</div>
                    {tool.description && (
                      <div className="text-[12px] text-slate-600 dark:text-zinc-400 mt-0.5">{tool.description}</div>
                    )}
                  </div>
                  <div className="flex items-center gap-3 shrink-0">
                    <label className="inline-flex items-center gap-1.5 text-[12px] cursor-pointer select-none">
                      <input
                        type="checkbox"
                        checked={tool.enabled}
                        onChange={(e) =>
                          onSaveExternalTools(
                            externalTools.map((t) =>
                              t.id === tool.id ? { ...t, enabled: e.target.checked } : t
                            )
                          )
                        }
                        className="rounded border-slate-300 dark:border-zinc-700 text-blue-700 dark:text-blue-400"
                      />
                      <span className={tool.enabled ? "text-emerald-700 dark:text-emerald-400" : "text-slate-500 dark:text-zinc-400"}>
                        {tool.enabled ? "已启用" : "已停用"}
                      </span>
                    </label>
                    <button
                      type="button"
                      disabled={testingId === tool.id}
                      onClick={() => handleTestTool(tool)}
                      className="h-8 px-2.5 rounded-md border border-slate-300 dark:border-zinc-700 bg-white dark:bg-[#14171F] text-[12px] text-slate-900 dark:text-zinc-100 hover:bg-slate-50 dark:bg-[#0D1117] cursor-pointer"
                    >
                      {testingId === tool.id ? "测试中…" : "真实测试"}
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        onSaveExternalTools(externalTools.filter((t) => t.id !== tool.id))
                      }
                      className="p-1.5 text-slate-400 dark:text-zinc-500 hover:text-red-700 dark:text-red-400 cursor-pointer"
                      aria-label="删除外部接口"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}

          {testResult && (
            <div className="rounded-lg border border-slate-200 dark:border-zinc-800 bg-slate-50 dark:bg-[#0D1117] p-4 text-[12px]">
              <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                <span className="font-medium text-slate-900 dark:text-zinc-100">
                  实测结果：{testResult.toolName} ·{" "}
                  <span className={testResult.res.ok ? "text-emerald-700 dark:text-emerald-400" : "text-red-700 dark:text-red-400"}>
                    {testResult.res.status > 0
                      ? `HTTP ${testResult.res.status}`
                      : testResult.res.error || "请求失败"}
                  </span>
                </span>
                <span className="font-mono tabular-nums text-slate-500 dark:text-zinc-400">
                  {testResult.res.durationMs}ms
                </span>
              </div>
              <pre className="font-mono text-[12px] text-slate-700 dark:text-zinc-300 whitespace-pre-wrap break-words max-h-56 overflow-y-auto">
                {testResult.res.error
                  ? testResult.res.error
                  : JSON.stringify(testResult.res.data, null, 2)}
              </pre>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
