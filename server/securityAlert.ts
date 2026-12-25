import { writeAppLog } from "./logger.ts";

export type SecurityAlertCategory = "csrf_403" | "ssrf_probe" | "whatsapp_stranger";

export const ALERT_COOLDOWN_MS = 10 * 60 * 1000; // 10 minutes anti-flood window
export const STRANGER_MIN_PROBES_TO_ALERT = 3;

export type SecurityAlertPushHandler = (text: string) => Promise<boolean>;

interface CategoryState {
  totalCount: number;
  windowCount: number;
  suppressedCount: number;
  lastEventAt: number;
  lastAlertAt: number;
  lastDetail: string;
}

const categoryStates = new Map<SecurityAlertCategory, CategoryState>();
let pushHandler: SecurityAlertPushHandler | null = null;

const CATEGORY_LABELS: Record<SecurityAlertCategory, string> = {
  csrf_403: "越权 / CSRF 403 拦截",
  ssrf_probe: "恶意 SSRF / 内网探测拦截",
  whatsapp_stranger: "WhatsApp 陌生账号连续试探",
};

function sanitizeAlertDetail(raw: string | undefined): string {
  if (!raw) return "（无附加细节）";
  return String(raw)
    .replace(/[\r\n\0]+/g, " ")
    .replace(/(cookie|authorization|api[_-]?key|token|secret)\s*[:=]\s*\S+/gi, "$1=[REDACTED]")
    .trim()
    .slice(0, 180);
}

export function setSecurityAlertPushHandler(handler: SecurityAlertPushHandler | null): void {
  pushHandler = handler;
}

export function resetSecurityAlertStateForTests(): void {
  categoryStates.clear();
}

export function getSecurityAlertSnapshot(): Record<string, {
  totalCount: number;
  windowCount: number;
  suppressedCount: number;
  lastAlertAt: number;
  lastEventAt: number;
}> {
  const out: Record<string, {
    totalCount: number;
    windowCount: number;
    suppressedCount: number;
    lastAlertAt: number;
    lastEventAt: number;
  }> = {};
  for (const [key, state] of categoryStates.entries()) {
    out[key] = {
      totalCount: state.totalCount,
      windowCount: state.windowCount,
      suppressedCount: state.suppressedCount,
      lastAlertAt: state.lastAlertAt,
      lastEventAt: state.lastEventAt,
    };
  }
  return out;
}

export function formatSecurityBriefing(params: {
  category: SecurityAlertCategory;
  windowCount: number;
  totalCount: number;
  suppressedCount: number;
  detail: string;
  now?: number;
}): string {
  const ts = new Date(params.now ?? Date.now()).toLocaleString("zh-CN", { hour12: false });
  return [
    "🛡️ 《灵犀安全防御简报》",
    `- 告警类型：${CATEGORY_LABELS[params.category]}`,
    `- 触发时间：${ts}`,
    `- 本周期拦截：${params.windowCount} 次（累计 ${params.totalCount} 次）`,
    params.suppressedCount > 0
      ? `- 防刷屏已合并：${params.suppressedCount} 条同类事件`
      : "- 熔断策略：同类异常 10 分钟内最多推送 1 次",
    `- 最近摘要：${sanitizeAlertDetail(params.detail)}`,
    "- 防御状态：已安全拦截，无任何越权放行或反向操作。",
  ].join("\n");
}

export interface ReportSecurityEventResult {
  recorded: boolean;
  alertTriggered: boolean;
  throttled: boolean;
  pushed: boolean;
}

/**
 * Aggregates security interception events and sends at most ONE proactive WhatsApp
 * briefing per category every 10 minutes. Strictly defensive and non-throwing.
 */
export function reportSecurityEvent(params: {
  category: SecurityAlertCategory;
  detail?: string;
  minCountToAlert?: number;
  now?: number;
}): ReportSecurityEventResult {
  const now = params.now ?? Date.now();
  const detail = sanitizeAlertDetail(params.detail);
  const minCount = Math.max(
    1,
    params.minCountToAlert ??
      (params.category === "whatsapp_stranger" ? STRANGER_MIN_PROBES_TO_ALERT : 1)
  );

  let state = categoryStates.get(params.category);
  if (!state) {
    state = {
      totalCount: 0,
      windowCount: 0,
      suppressedCount: 0,
      lastEventAt: 0,
      lastAlertAt: 0,
      lastDetail: "",
    };
    categoryStates.set(params.category, state);
  }

  // Reset rolling window count if the previous alert window has expired
  if (state.lastAlertAt > 0 && now - state.lastAlertAt >= ALERT_COOLDOWN_MS) {
    state.windowCount = 0;
    state.suppressedCount = 0;
  } else if (state.lastAlertAt === 0 && state.lastEventAt > 0 && now - state.lastEventAt >= ALERT_COOLDOWN_MS) {
    state.windowCount = 0;
    state.suppressedCount = 0;
  }

  state.totalCount += 1;
  state.windowCount += 1;
  state.lastEventAt = now;
  state.lastDetail = detail;

  writeAppLog(
    "WARN",
    "security",
    `[${params.category}] total=${state.totalCount} window=${state.windowCount} detail=${detail}`
  );

  if (state.windowCount < minCount) {
    return { recorded: true, alertTriggered: false, throttled: false, pushed: false };
  }

  const inCooldown = state.lastAlertAt > 0 && now - state.lastAlertAt < ALERT_COOLDOWN_MS;
  if (inCooldown) {
    state.suppressedCount += 1;
    return { recorded: true, alertTriggered: false, throttled: true, pushed: false };
  }

  state.lastAlertAt = now;
  const message = formatSecurityBriefing({
    category: params.category,
    windowCount: state.windowCount,
    totalCount: state.totalCount,
    suppressedCount: state.suppressedCount,
    detail: state.lastDetail,
    now,
  });

  if (!pushHandler) {
    return { recorded: true, alertTriggered: true, throttled: false, pushed: false };
  }

  try {
    void pushHandler(message).catch((err) => {
      writeAppLog(
        "WARN",
        "security",
        `安全简报推送失败: ${err instanceof Error ? err.message : String(err)}`
      );
    });
    return { recorded: true, alertTriggered: true, throttled: false, pushed: true };
  } catch (err) {
    writeAppLog(
      "WARN",
      "security",
      `安全简报调用异常: ${err instanceof Error ? err.message : String(err)}`
    );
    return { recorded: true, alertTriggered: true, throttled: false, pushed: false };
  }
}
