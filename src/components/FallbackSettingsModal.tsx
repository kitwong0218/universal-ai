import { useEffect } from "react";
import { ArrowDown, ArrowUp, RefreshCw, RotateCcw, ShieldCheck, X } from "lucide-react";
import type {
  FallbackConfig,
  FallbackProviderKey,
  ModelCatalogInfo,
} from "../types/universal";

interface FallbackSettingsModalProps {
  open: boolean;
  onClose: () => void;
  config: FallbackConfig;
  onChangeConfig: (next: FallbackConfig) => void;
  catalog: ModelCatalogInfo | null;
  refreshing: boolean;
  onRefreshCatalog: () => void;
}

const DEFAULT_ORDER: FallbackProviderKey[] = [
  "gemini-3.5-flash-lite",
  "openai_compat",
  "ollama",
];

function getProviderMeta(
  key: FallbackProviderKey,
  catalog: ModelCatalogInfo | null
): { title: string; subtitle: string; readyLabel: string; ready: boolean } {
  if (key === "gemini-3.5-flash-lite") {
    const ready = catalog ? catalog.gemini.configured : true;
    return {
      title: "Gemini Flash-Lite",
      subtitle: "gemini-3.5-flash-lite · 轻量快速备用模型",
      readyLabel: ready ? "已配置" : "未配置密钥",
      ready,
    };
  }
  if (key === "openai_compat") {
    const ready = Boolean(catalog?.openaiCompat.configured);
    return {
      title: "OpenAI 兼容接口",
      subtitle: ready
        ? `${catalog?.openaiCompat.defaultModel} · ${catalog?.openaiCompat.endpointLabel}`
        : "通过服务端环境变量 OPENAI_COMPAT_BASE_URL 与密钥启用",
      readyLabel: ready ? "已配置" : "未配置",
      ready,
    };
  }
  const reachable = Boolean(catalog?.ollama.reachable);
  const count = catalog?.ollama.models.length ?? 0;
  return {
    title: "本地 Ollama 模型",
    subtitle: `${catalog?.ollama.defaultModel || "llama3.2"} · ${
      catalog?.ollama.endpointLabel || "http://127.0.0.1:11434"
    }${reachable ? `（已发现 ${count} 个模型）` : ""}`,
    readyLabel: reachable ? "在线" : "未检测到运行",
    ready: reachable,
  };
}

export function FallbackSettingsModal({
  open,
  onClose,
  config,
  onChangeConfig,
  catalog,
  refreshing,
  onRefreshCatalog,
}: FallbackSettingsModalProps) {
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  const moveItem = (index: number, delta: -1 | 1) => {
    const target = index + delta;
    if (target < 0 || target >= config.order.length) return;
    const nextOrder = [...config.order];
    const [picked] = nextOrder.splice(index, 1);
    nextOrder.splice(target, 0, picked);
    onChangeConfig({ ...config, order: nextOrder });
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-label="模型与自动降级设置"
    >
      <div
        className="fixed inset-0 bg-slate-950/60 backdrop-blur-[2px]"
        onClick={onClose}
      />
      <div className="relative z-10 w-full max-w-lg rounded-2xl border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#11141C] shadow-2xl overflow-hidden">
        {/* Header */}
        <div className="px-5 py-3.5 flex items-center justify-between border-b border-slate-200 dark:border-zinc-800 bg-slate-50 dark:bg-[#161922]">
          <div>
            <h2 className="text-[14px] font-semibold text-slate-900 dark:text-zinc-100">
              自动降级备用模型设置
            </h2>
            <p className="text-[12px] text-slate-500 dark:text-zinc-400">
              触发 429 额度限制或服务暂不可用时按顺序切换（用户主动取消不触发）
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-500 dark:text-zinc-400 hover:text-slate-900 dark:hover:text-zinc-100 hover:bg-slate-200/70 dark:hover:bg-zinc-800 cursor-pointer"
            aria-label="关闭设置"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Body */}
        <div className="p-5 space-y-5">
          {/* Enable Switch */}
          <label className="flex items-center justify-between gap-4 p-3.5 rounded-xl border border-slate-200 dark:border-zinc-800 bg-slate-50/70 dark:bg-[#161A24] cursor-pointer">
            <div>
              <div className="text-[13px] font-medium text-slate-900 dark:text-zinc-100">
                启用额度耗尽自动故障转移
              </div>
              <div className="text-[12px] text-slate-500 dark:text-zinc-400 mt-0.5">
                开启后自动按下方优先级顺延重试下一个可用模型
              </div>
            </div>
            <input
              type="checkbox"
              checked={config.enabled}
              onChange={(e) => onChangeConfig({ ...config, enabled: e.target.checked })}
              className="w-4 h-4 rounded border-slate-300 dark:border-zinc-600 text-blue-600 shrink-0"
            />
          </label>

          {/* Priority List */}
          <div>
            <div className="flex items-center justify-between mb-2">
              <span className="text-[12px] font-medium text-slate-600 dark:text-zinc-400">
                备用模型切换顺序（排在主选模型之后）
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={onRefreshCatalog}
                  disabled={refreshing}
                  className="inline-flex items-center gap-1 text-[12px] text-blue-600 dark:text-blue-400 hover:underline disabled:opacity-50 cursor-pointer"
                >
                  <RefreshCw className={`w-3 h-3 ${refreshing ? "animate-spin" : ""}`} />
                  探测本地 Ollama
                </button>
                <button
                  type="button"
                  onClick={() => onChangeConfig({ ...config, order: [...DEFAULT_ORDER] })}
                  className="inline-flex items-center gap-1 text-[12px] text-slate-500 dark:text-zinc-400 hover:text-slate-800 dark:hover:text-zinc-200 cursor-pointer"
                >
                  <RotateCcw className="w-3 h-3" />
                  恢复默认
                </button>
              </div>
            </div>

            <div className="space-y-2">
              {config.order.map((key, idx) => {
                const meta = getProviderMeta(key, catalog);
                return (
                  <div
                    key={key}
                    className={`flex items-center gap-3 p-3 rounded-xl border transition-colors ${
                      config.enabled
                        ? "border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#141821]"
                        : "border-slate-200/70 dark:border-zinc-800/60 bg-slate-50 dark:bg-zinc-900/40 opacity-60"
                    }`}
                  >
                    <span className="w-5 h-5 rounded-md bg-slate-100 dark:bg-zinc-800 text-[11px] font-mono tabular-nums text-slate-600 dark:text-zinc-300 flex items-center justify-center shrink-0">
                      {idx + 1}
                    </span>
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2">
                        <span className="text-[13px] font-medium text-slate-900 dark:text-zinc-100 truncate">
                          {meta.title}
                        </span>
                        <span
                          className={`text-[11px] whitespace-nowrap shrink-0 ${
                            meta.ready
                              ? "text-emerald-600 dark:text-emerald-400"
                              : "text-slate-400 dark:text-zinc-500"
                          }`}
                        >
                          {meta.readyLabel}
                        </span>
                      </div>
                      <div className="text-[11px] font-mono text-slate-500 dark:text-zinc-400 truncate mt-0.5">
                        {meta.subtitle}
                      </div>
                    </div>
                    <div className="flex items-center gap-0.5 shrink-0">
                      <button
                        type="button"
                        disabled={!config.enabled || idx === 0}
                        onClick={() => moveItem(idx, -1)}
                        aria-label={`上移 ${meta.title}`}
                        className="p-1.5 rounded-lg text-slate-500 dark:text-zinc-400 hover:bg-slate-100 dark:hover:bg-zinc-800 disabled:opacity-30 cursor-pointer disabled:cursor-not-allowed"
                      >
                        <ArrowUp className="w-3.5 h-3.5" />
                      </button>
                      <button
                        type="button"
                        disabled={!config.enabled || idx === config.order.length - 1}
                        onClick={() => moveItem(idx, 1)}
                        aria-label={`下移 ${meta.title}`}
                        className="p-1.5 rounded-lg text-slate-500 dark:text-zinc-400 hover:bg-slate-100 dark:hover:bg-zinc-800 disabled:opacity-30 cursor-pointer disabled:cursor-not-allowed"
                      >
                        <ArrowDown className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Security isolation note */}
          <div className="flex items-start gap-2.5 p-3 rounded-xl bg-slate-50 dark:bg-zinc-900/60 border border-slate-200/80 dark:border-zinc-800 text-[12px] text-slate-600 dark:text-zinc-400">
            <ShieldCheck className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
            <span>
              所有模型密钥与端点均仅从服务端环境变量读取（无浏览器明文密钥），本地 Ollama 访问严格隔离于模型网关内，外部工具 SSRF 规则保持不变。
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}
