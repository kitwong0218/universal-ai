import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import makeWASocket, {
  Browsers,
  DisconnectReason,
  downloadMediaMessage,
  isJidBroadcast,
  isJidGroup,
  isJidNewsletter,
  isJidStatusBroadcast,
  jidNormalizedUser,
  useMultiFileAuthState,
  type WAMessage,
  type WASocket,
} from "@whiskeysockets/baileys";
import pino from "pino";
import qrcode from "qrcode-terminal";
import {
  executeConfirmedStewardAction,
  runOrchestrator,
  type ChatHistoryTurn,
  type MediaInputBlock,
} from "./agents/orchestrator.ts";
import { DEFAULT_MODEL, FREE_MODELS, isAbortLikeError, isGeminiConfigured } from "./gemini.ts";
import {
  DEFAULT_FALLBACK_ORDER,
  getOllamaEnvConfig,
  getOpenAiCompatEnvConfig,
  parseModelRef,
} from "./llmProvider.ts";
import { getHostHealthMetrics, writeAppLog } from "./logger.ts";
import {
  getLocalDataRoot,
  listStoredExternalToolsForOwner,
  listStoredMemoriesForOwner,
  loadWhatsAppState,
  saveWhatsAppState,
} from "./storage/localStore.ts";
import {
  formatPendingListSummary,
  isConfirmationReply,
  listPendingConfirmationsForOwner,
  parseExplicitConfirmationCommand,
  resolvePendingConfirmation,
} from "./tools/confirmationLock.ts";
import { formatQuotaSummary } from "./tools/usageQuota.ts";
import {
  deleteScheduledTaskForOwner,
  getSchedulerCountForOwner,
  listScheduledTasksForOwner,
} from "./tools/scheduler.ts";
import { saveBinaryToWorkspace } from "./tools/workspaceFiles.ts";
import { formatSkillsSummary } from "./evolution.ts";
import { createColdBackup, formatBackupStatusReply } from "./backupManager.ts";
import { reportSecurityEvent } from "./securityAlert.ts";
import { shouldReplyWithVoice, synthesizeVoiceReply } from "./tts.ts";

export function getWhatsAppOwnerSessionId(): string {
  const configured = process.env.WHATSAPP_OWNER_SESSION_ID?.trim();
  return configured && /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,95}$/.test(configured)
    ? configured
    : "whatsapp-owner";
}

/** Invisible zero-width marker prepended to every outgoing bot message to prevent echo loops. */
export const WHATSAPP_BOT_MARKER = "\u200B\u200C\u200B";
export const BOOT_GREETING_COOLDOWN_MS = 30 * 60 * 1000;
const MAX_CHUNK_LENGTH = 3500;
const MAX_HISTORY_TURNS = 16; // 8 user + 8 assistant turns
const MAX_TRACKED_IDS = 500;

let activeSocket: WASocket | null = null;
let socketOpen = false;
let lastOwnerJid: string | null = null;
let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
let shuttingDown = false;
let botStarted = false;
let currentModelId = DEFAULT_MODEL as string;
const MAX_MEDIA_BYTES = 10 * 1024 * 1024;
const MIN_SEND_INTERVAL_MS = 1200;
const MAX_RECONNECT_BACKOFF_MS = 60_000;
const BASE_RECONNECT_BACKOFF_MS = 2_000;

let reconnectAttempts = 0;
let stateLoadedForDataDir = "";
let lastOutgoingSendAt = 0;
let lastBootGreetingAt: number | null = null;
let sendQueue: Promise<void> = Promise.resolve();

const sentMessageIds = new Set<string>();
const processedMessageIds = new Set<string>();
const chatHistories = new Map<string, ChatHistoryTurn[]>();
const activeControllers = new Map<string, AbortController>();

function ensureWhatsAppStateLoaded(): void {
  const dataDir = getLocalDataRoot();
  if (stateLoadedForDataDir === dataDir) return;
  stateLoadedForDataDir = dataDir;
  const loaded = loadWhatsAppState();
  chatHistories.clear();
  for (const [key, turns] of Object.entries(loaded.histories)) {
    chatHistories.set(key, turns as ChatHistoryTurn[]);
  }
  if (loaded.currentModelId) {
    currentModelId = parseModelRef(loaded.currentModelId).id;
  }
  if (loaded.lastOwnerJid) {
    lastOwnerJid = loaded.lastOwnerJid;
  }
  if (typeof loaded.lastBootGreetingAt === "number") {
    lastBootGreetingAt = loaded.lastBootGreetingAt;
  }
}

function persistWhatsAppState(): void {
  const serialized: Record<string, Array<{ role: "user" | "assistant"; content: string }>> = {};
  for (const [key, turns] of chatHistories.entries()) {
    serialized[key] = turns.slice(-MAX_HISTORY_TURNS).map((t) => ({
      role: t.role,
      content: t.content,
    }));
  }
  saveWhatsAppState({
    currentModelId,
    lastOwnerJid,
    lastBootGreetingAt,
    histories: serialized,
  });
}

export function shouldSendBootGreeting(
  prevSentAt: number | null | undefined,
  nowMs: number = Date.now()
): boolean {
  if (!prevSentAt || !Number.isFinite(prevSentAt)) return true;
  return nowMs - prevSentAt >= BOOT_GREETING_COOLDOWN_MS;
}

export function buildBootGreetingMessage(now: Date = new Date()): string {
  const hour = now.getHours();
  const icon = hour >= 6 && hour < 19 ? "☀️" : "🌙";
  const host = getHostHealthMetrics();
  return [
    `${icon} 灵犀已上线报平安`,
    `- 主力模型：${currentModelId}`,
    `- 活跃定时任务：${getSchedulerCountForOwner(getWhatsAppOwnerSessionId())} 项`,
    `- 系统状态：正常运行（可用内存 ${host.hostFreeMemMb} MB / ${host.hostTotalMemMb} MB）`,
    "- 防御状态：CSRF / SSRF / 安全哨兵已就绪。",
  ].join("\n");
}

/**
 * Exponential backoff delay for WhatsApp reconnects: 2s -> 4s -> 8s -> ... -> max 60s.
 */
export function getReconnectBackoffMs(attempt: number): number {
  const safeAttempt = Math.max(0, Math.floor(attempt));
  return Math.min(MAX_RECONNECT_BACKOFF_MS, BASE_RECONNECT_BACKOFF_MS * 2 ** safeAttempt);
}

function sleepMs(ms: number): Promise<void> {
  return new Promise((resolve) => {
    const t = setTimeout(resolve, ms);
    t.unref?.();
  });
}

function enqueueOutgoingSend<T>(fn: () => Promise<T>): Promise<T> {
  const task = sendQueue.then(async () => {
    const wait = Math.max(0, lastOutgoingSendAt + MIN_SEND_INTERVAL_MS - Date.now());
    if (wait > 0) {
      await sleepMs(wait);
    }
    try {
      return await fn();
    } finally {
      lastOutgoingSendAt = Date.now();
    }
  });
  sendQueue = task.then(
    () => undefined,
    () => undefined
  );
  return task;
}

function rememberId(set: Set<string>, id: string): void {
  if (!id) return;
  if (set.size >= MAX_TRACKED_IDS) {
    const oldest = set.values().next().value;
    if (typeof oldest === "string") set.delete(oldest);
  }
  set.add(id);
}

export function isWhatsAppEnabled(): boolean {
  return String(process.env.ENABLE_WHATSAPP ?? "").trim().toLowerCase() === "true";
}

export function resolveWhatsAppAuthDir(): string {
  const configured = process.env.WHATSAPP_AUTH_DIR?.trim();
  const dir = configured
    ? path.resolve(configured)
    : path.resolve(getLocalDataRoot(), "whatsapp-auth");
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

/**
 * Normalizes a WhatsApp JID or phone number from env config into a comparable JID string.
 */
export function normalizeAllowedJid(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return "";
  if (trimmed.includes("@")) {
    try {
      return jidNormalizedUser(trimmed);
    } catch {
      return trimmed.toLowerCase();
    }
  }
  const digits = trimmed.replace(/[^\d]/g, "");
  return digits ? `${digits}@s.whatsapp.net` : "";
}

export function parseAllowedJidsFromEnv(rawEnv = process.env.WHATSAPP_ALLOWED_JID): Set<string> {
  const set = new Set<string>();
  if (!rawEnv) return set;
  for (const part of rawEnv.split(",")) {
    const normalized = normalizeAllowedJid(part);
    if (normalized) set.add(normalized);
  }
  return set;
}

function unwrapMessageContent(message: WAMessage | null | undefined) {
  let content = message?.message;
  while (content) {
    if (content.ephemeralMessage?.message) {
      content = content.ephemeralMessage.message;
    } else if (content.viewOnceMessage?.message) {
      content = content.viewOnceMessage.message;
    } else {
      break;
    }
  }
  return content ?? null;
}

export function extractTextContent(message: WAMessage | null | undefined): string {
  const content = unwrapMessageContent(message);
  if (!content) return "";
  if (typeof content.conversation === "string") return content.conversation.trim();
  if (typeof content.extendedTextMessage?.text === "string") {
    return content.extendedTextMessage.text.trim();
  }
  if (typeof content.imageMessage?.caption === "string") {
    return content.imageMessage.caption.trim();
  }
  if (typeof content.documentMessage?.caption === "string") {
    return content.documentMessage.caption.trim();
  }
  return "";
}

/**
 * Extracts quoted/replied-to message context (text, image caption, or document filename)
 * so the Agent understands follow-ups like "summarize this" or "explain that error".
 */
export function extractQuotedContext(message: WAMessage | null | undefined): string {
  const content = unwrapMessageContent(message);
  const ctx =
    content?.extendedTextMessage?.contextInfo ??
    content?.imageMessage?.contextInfo ??
    content?.documentMessage?.contextInfo ??
    content?.audioMessage?.contextInfo;
  const quoted = ctx?.quotedMessage;
  if (!quoted) return "";

  let inner = quoted;
  while (inner) {
    if (inner.ephemeralMessage?.message) {
      inner = inner.ephemeralMessage.message;
    } else if (inner.viewOnceMessage?.message) {
      inner = inner.viewOnceMessage.message;
    } else {
      break;
    }
  }

  let text = "";
  if (typeof inner.conversation === "string" && inner.conversation.trim()) {
    text = inner.conversation.trim();
  } else if (typeof inner.extendedTextMessage?.text === "string" && inner.extendedTextMessage.text.trim()) {
    text = inner.extendedTextMessage.text.trim();
  } else if (typeof inner.imageMessage?.caption === "string" && inner.imageMessage.caption.trim()) {
    text = `[引用图片] ${inner.imageMessage.caption.trim()}`;
  } else if (inner.imageMessage) {
    text = "[引用了一张图片]";
  } else if (typeof inner.documentMessage?.caption === "string" && inner.documentMessage.caption.trim()) {
    const fileLabel = inner.documentMessage.fileName ? `（${inner.documentMessage.fileName}）` : "";
    text = `[引用文档${fileLabel}] ${inner.documentMessage.caption.trim()}`;
  } else if (inner.documentMessage?.fileName) {
    text = `[引用文档：${inner.documentMessage.fileName}]`;
  } else if (inner.audioMessage) {
    text = "[引用了一段语音消息]";
  }

  if (!text) return "";
  // Strip bot anti-loop marker if quoting a previous bot reply
  return text.replaceAll(WHATSAPP_BOT_MARKER, "").trim().slice(0, 1500);
}

export function parseModelCommand(text: string): { isCommand: boolean; requestedModel: string | null } {
  const trimmed = text.trim();
  if (trimmed === "/model") {
    return { isCommand: true, requestedModel: null };
  }
  const match = trimmed.match(/^\/model\s+(.+)$/i);
  if (match) {
    return { isCommand: true, requestedModel: match[1].trim() };
  }
  return { isCommand: false, requestedModel: null };
}

export function formatSchedulesSummary(): string {
  const tasks = listScheduledTasksForOwner(getWhatsAppOwnerSessionId());
  if (tasks.length === 0) {
    return "📅 当前没有已创建的定时巡检任务。";
  }
  const statusMap: Record<string, string> = {
    success: "成功",
    failed: "失败",
    skipped_quota: "配额跳过",
    pending_confirmation: "待确认",
  };
  const lines = tasks.map((t) => {
    const freq = t.dailyTime ? `每日 ${t.dailyTime}` : `每 ${t.intervalMinutes ?? 60} 分钟`;
    const statusLabel = t.lastStatus ? statusMap[t.lastStatus] || t.lastStatus : "未执行";
    const failNote = t.consecutiveFailures && t.consecutiveFailures > 0 ? ` (连败${t.consecutiveFailures})` : "";
    return `- ${t.id}｜${t.name}｜${freq}｜${t.enabled ? "启用" : "停用"}｜${statusLabel}${failNote}`;
  });
  return [
    `📅 定时巡检任务（共 ${tasks.length} 项）：`,
    ...lines,
    "",
    "删除指令：/schedules del <任务编号>",
  ].join("\n");
}

export function handleSchedulesCommand(text: string): { handled: boolean; reply: string } {
  const trimmed = text.trim();
  if (trimmed === "/schedules") {
    return { handled: true, reply: formatSchedulesSummary() };
  }
  const delMatch = trimmed.match(/^\/schedules\s+(?:del|delete|rm)\s+([a-zA-Z0-9_-]+)$/i);
  if (delMatch) {
    const taskId = delMatch[1];
    const deleted = deleteScheduledTaskForOwner(taskId, getWhatsAppOwnerSessionId());
    return {
      handled: true,
      reply: deleted
        ? `🗑️ 已删除定时任务：${taskId}`
        : `未找到编号为「${taskId}」的定时任务。请发送 /schedules 查看列表。`,
    };
  }
  return { handled: false, reply: "" };
}

function detectMediaKind(
  message: WAMessage | null | undefined
): "image" | "audio" | "document" | null {
  const content = unwrapMessageContent(message);
  if (!content) return null;
  if (content.imageMessage) return "image";
  if (content.audioMessage) return "audio";
  if (content.documentMessage) return "document";
  return null;
}

function sanitizeInboxFilename(raw: string | null | undefined): string {
  const base = path.basename(String(raw ?? "attachment.bin")).replace(/[\r\n\0/\\:*?"<>|]/g, "_");
  const trimmed = base.replace(/^\.+/, "").trim().slice(0, 100);
  return trimmed || `file-${crypto.randomBytes(4).toString("hex")}.bin`;
}

export function isBotTaggedMessage(text: string): boolean {
  return text.startsWith(WHATSAPP_BOT_MARKER) || text.includes(WHATSAPP_BOT_MARKER);
}

export function tagBotReply(text: string): string {
  return `${WHATSAPP_BOT_MARKER}${text}`;
}

/**
 * Splits long replies into WhatsApp-friendly chunks while preserving paragraph boundaries where possible.
 */
export function splitWhatsAppMessage(text: string, maxLen = MAX_CHUNK_LENGTH): string[] {
  const safeMax = Math.max(200, maxLen);
  const cleaned = text.trim();
  if (!cleaned) return [];
  if (cleaned.length <= safeMax) return [cleaned];

  const chunks: string[] = [];
  let remaining = cleaned;

  while (remaining.length > safeMax) {
    let splitIdx = remaining.lastIndexOf("\n\n", safeMax);
    if (splitIdx < safeMax * 0.4) {
      splitIdx = remaining.lastIndexOf("\n", safeMax);
    }
    if (splitIdx < safeMax * 0.4) {
      splitIdx = remaining.lastIndexOf(" ", safeMax);
    }
    if (splitIdx <= 0) {
      splitIdx = safeMax;
    }
    const piece = remaining.slice(0, splitIdx).trim();
    if (piece) chunks.push(piece);
    remaining = remaining.slice(splitIdx).trim();
  }

  if (remaining) chunks.push(remaining);
  return chunks;
}

export interface AuthorizationCheckInput {
  key: {
    remoteJid?: string | null;
    fromMe?: boolean | null;
    id?: string | null;
    participant?: string | null;
  };
  text: string;
  hasMedia?: boolean;
  selfJid?: string | null;
  selfLid?: string | null;
  allowedEnvJids: Set<string>;
  trackedBotSentIds?: Set<string>;
}

/**
 * Strict owner-only gatekeeper:
 * - Always rejects groups, broadcasts, newsletters, status updates.
 * - Always rejects outgoing bot-tagged messages (anti-loop defense-in-depth).
 * - Only accepts:
 *   1) Self-chat (`fromMe === true` and `remoteJid` equals owner's own JID/LID or `WHATSAPP_ALLOWED_JID`), OR
 *   2) Direct private message whose normalized `remoteJid` explicitly matches `WHATSAPP_ALLOWED_JID`.
 */
export function isAuthorizedOwnerMessage(input: AuthorizationCheckInput): boolean {
  const remoteJid = input.key.remoteJid?.trim() ?? "";
  if (!remoteJid) return false;
  if (
    isJidGroup(remoteJid) ||
    isJidBroadcast(remoteJid) ||
    isJidNewsletter(remoteJid) ||
    isJidStatusBroadcast(remoteJid) ||
    remoteJid.endsWith("@g.us") ||
    remoteJid.endsWith("@broadcast") ||
    remoteJid.endsWith("@newsletter")
  ) {
    return false;
  }

  if ((!input.text && !input.hasMedia) || (input.text && isBotTaggedMessage(input.text))) {
    return false;
  }

  const msgId = input.key.id ?? "";
  if (msgId && input.trackedBotSentIds?.has(msgId)) {
    return false;
  }

  let normalizedRemote = "";
  try {
    normalizedRemote = jidNormalizedUser(remoteJid);
  } catch {
    return false;
  }

  const selfSet = new Set<string>();
  if (input.selfJid) {
    try {
      selfSet.add(jidNormalizedUser(input.selfJid));
    } catch {
      // Ignore malformed selfJid
    }
  }
  if (input.selfLid) {
    try {
      selfSet.add(jidNormalizedUser(input.selfLid));
    } catch {
      // Ignore malformed selfLid
    }
  }

  const isFromMe = Boolean(input.key.fromMe);
  const matchesEnvAllowlist = input.allowedEnvJids.has(normalizedRemote);

  if (isFromMe) {
    return selfSet.has(normalizedRemote) || matchesEnvAllowlist;
  }
  return matchesEnvAllowlist;
}

function buildStatusReply(chatKey: string): string {
  const ollama = getOllamaEnvConfig();
  const oa = getOpenAiCompatEnvConfig();
  const ownerSessionId = getWhatsAppOwnerSessionId();
  const { items, verifiedItems } = listStoredMemoriesForOwner(ownerSessionId);
  const historyLen = chatHistories.get(chatKey)?.length ?? 0;

  return [
    "Universal AI 远程通道状态",
    `- 当前主模型：${currentModelId}`,
    `- Gemini 密钥：${isGeminiConfigured() ? "已配置" : "未配置"}`,
    `- OpenAI 兼容接口：${oa.configured ? `已配置 (${oa.defaultModel})` : "未配置"}`,
    `- 本地 Ollama：${ollama.enabled ? `已启用 (${ollama.defaultModel})` : "已禁用"}`,
    `- 自动降级顺序：${DEFAULT_FALLBACK_ORDER.join(" → ")}`,
    `- 专属外部工具：${listStoredExternalToolsForOwner(ownerSessionId).length} 个`,
    `- 已核验长期记忆：${verifiedItems.length} 条（总计 ${items.length} 条）`,
    `- 当前会话轮数：${Math.floor(historyLen / 2)} 轮`,
    "",
    "快捷指令：/status · /health · /backup · /model · /stop · /pending · /schedules · /quota · /skills · /reset",
  ].join("\n");
}

function buildHealthReply(): string {
  const host = getHostHealthMetrics();
  const uptimeMin = (host.uptimeSeconds / 60).toFixed(1);
  const ollama = getOllamaEnvConfig();
  const oa = getOpenAiCompatEnvConfig();
  const diskLine =
    host.diskFreeGb !== null && host.diskTotalGb !== null
      ? `- 磁盘剩余：${host.diskFreeGb} GB / ${host.diskTotalGb} GB（剩余 ${host.diskFreePct}%）`
      : "- 磁盘剩余：当前平台暂不支持自动检测";

  return [
    "💚 Universal AI 系统健康巡检",
    `- 主机平台：${host.platform}（Node ${host.nodeVersion}）`,
    `- 运行时长：${uptimeMin} 分钟`,
    `- 进程内存：RSS ${host.processRssMb} MB（堆 ${host.processHeapMb} MB）`,
    `- 宿主机内存：可用 ${host.hostFreeMemMb} MB / 总计 ${host.hostTotalMemMb} MB（可用 ${host.hostMemFreePct}%）`,
    diskLine,
    `- 活跃模型池：Gemini(${isGeminiConfigured() ? "✓" : "×"}) / OpenAI兼容(${oa.configured ? "✓" : "×"}) / Ollama(${ollama.enabled ? "✓" : "×"})`,
    `- 当前主模型：${currentModelId}`,
    `- 定时巡检任务：${getSchedulerCountForOwner(getWhatsAppOwnerSessionId())} 项启用中`,
    `- WhatsApp 连接：${socketOpen ? "在线" : "重连中/离线"}`,
  ].join("\n");
}

export function isWhatsAppConnected(): boolean {
  return Boolean(activeSocket && socketOpen && !shuttingDown);
}

function resolveOwnerTargetJid(): string | null {
  if (lastOwnerJid) return lastOwnerJid;
  const envAllowed = Array.from(parseAllowedJidsFromEnv());
  if (envAllowed.length > 0) return envAllowed[0];
  if (activeSocket?.user?.id) {
    try {
      return jidNormalizedUser(activeSocket.user.id);
    } catch {
      return activeSocket.user.id;
    }
  }
  return null;
}

export async function sendWhatsAppOwnerText(text: string): Promise<boolean> {
  if (!isWhatsAppConnected() || !activeSocket) return false;
  const target = resolveOwnerTargetJid();
  if (!target) return false;
  try {
    await sendTaggedReply(activeSocket, target, text);
    return true;
  } catch (err) {
    console.warn("[whatsapp] 主动推送文本失败:", err instanceof Error ? err.message : err);
    return false;
  }
}

export async function sendWhatsAppOwnerImage(
  buffer: Buffer,
  caption = "桌面截屏",
  mimeType = "image/png"
): Promise<boolean> {
  if (!isWhatsAppConnected() || !activeSocket) return false;
  const target = resolveOwnerTargetJid();
  if (!target) return false;
  try {
    const sent = await enqueueOutgoingSend(() =>
      sockSendImage(activeSocket!, target, buffer, caption, mimeType)
    );
    if (sent?.key?.id) rememberId(sentMessageIds, sent.key.id);
    return true;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    writeAppLog("WARN", "whatsapp", `主动推送图片失败: ${msg}`);
    console.warn("[whatsapp] 主动推送图片失败:", msg);
    return false;
  }
}

function sockSendImage(
  sock: WASocket,
  target: string,
  buffer: Buffer,
  caption: string,
  mimeType: string
) {
  return sock.sendMessage(target, {
    image: buffer,
    mimetype: mimeType,
    caption: tagBotReply(caption.slice(0, 800)),
  });
}

async function sendTaggedReply(sock: WASocket, jid: string, text: string): Promise<void> {
  const chunks = splitWhatsAppMessage(text);
  for (const chunk of chunks) {
    if (shuttingDown) return;
    const sent = await enqueueOutgoingSend(() =>
      sock.sendMessage(jid, { text: tagBotReply(chunk) })
    );
    if (sent?.key?.id) {
      rememberId(sentMessageIds, sent.key.id);
    }
  }
}

async function sendTaggedVoiceReply(
  sock: WASocket,
  jid: string,
  audio: Buffer,
  mimeType: string
): Promise<void> {
  if (shuttingDown) return;
  const sent = await enqueueOutgoingSend(() =>
    sock.sendMessage(jid, {
      audio,
      mimetype: mimeType,
      ptt: true,
    })
  );
  if (sent?.key?.id) {
    rememberId(sentMessageIds, sent.key.id);
  }
}

function isStrangerDirectProbe(msg: WAMessage, text: string): boolean {
  const remoteJid = msg.key.remoteJid?.trim() ?? "";
  if (!remoteJid) return false;
  if (
    isJidGroup(remoteJid) ||
    isJidBroadcast(remoteJid) ||
    isJidNewsletter(remoteJid) ||
    isJidStatusBroadcast(remoteJid) ||
    remoteJid.endsWith("@g.us") ||
    remoteJid.endsWith("@broadcast") ||
    remoteJid.endsWith("@newsletter")
  ) {
    return false;
  }
  if (msg.key.fromMe) return false;
  if (text && isBotTaggedMessage(text)) return false;
  return Boolean(text || detectMediaKind(msg));
}

async function handleIncomingMessage(sock: WASocket, msg: WAMessage): Promise<void> {
  if (shuttingDown) return;
  ensureWhatsAppStateLoaded();
  const text = extractTextContent(msg);
  const quotedContext = extractQuotedContext(msg);
  const mediaKind = detectMediaKind(msg);
  const allowedEnvJids = parseAllowedJidsFromEnv();

  const authorized = isAuthorizedOwnerMessage({
    key: msg.key,
    text,
    hasMedia: Boolean(mediaKind),
    selfJid: sock.user?.id ?? null,
    selfLid: (sock.user as { lid?: string } | undefined)?.lid ?? null,
    allowedEnvJids,
    trackedBotSentIds: sentMessageIds,
  });
  if (!authorized) {
    if (isStrangerDirectProbe(msg, text)) {
      reportSecurityEvent({
        category: "whatsapp_stranger",
        detail: "检测到陌生账号私聊试探指令（已静默丢弃，未作任何回复）",
      });
    }
    return;
  }

  const msgId = msg.key.id ?? "";
  if (msgId) {
    if (processedMessageIds.has(msgId)) return;
    rememberId(processedMessageIds, msgId);
  }

  const remoteJid = msg.key.remoteJid!;
  const chatKey = jidNormalizedUser(remoteJid);
  if (lastOwnerJid !== chatKey) {
    lastOwnerJid = chatKey;
    persistWhatsAppState();
  }
  const sessionId = `whatsapp-${chatKey}`;
  const ownerSessionIds = [sessionId, "scheduler"];

  if (text === "/status") {
    await sendTaggedReply(sock, remoteJid, buildStatusReply(chatKey));
    return;
  }

  if (text === "/health") {
    await sendTaggedReply(sock, remoteJid, buildHealthReply());
    return;
  }

  if (text === "/quota") {
    await sendTaggedReply(sock, remoteJid, formatQuotaSummary());
    return;
  }

  if (text === "/skills") {
    await sendTaggedReply(sock, remoteJid, formatSkillsSummary());
    return;
  }

  if (text === "/backup") {
    try {
      const backup = createColdBackup();
      await sendTaggedReply(sock, remoteJid, formatBackupStatusReply(backup));
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : String(err);
      await sendTaggedReply(sock, remoteJid, `❌ 手动冷备份失败：${errMsg.slice(0, 240)}`);
    }
    return;
  }

  if (text === "/pending") {
    const items = listPendingConfirmationsForOwner(ownerSessionIds);
    await sendTaggedReply(sock, remoteJid, formatPendingListSummary(items));
    return;
  }

  const schedulesCmd = handleSchedulesCommand(text);
  if (schedulesCmd.handled) {
    await sendTaggedReply(sock, remoteJid, schedulesCmd.reply);
    return;
  }

  const modelCmd = parseModelCommand(text);
  if (modelCmd.isCommand) {
    if (!modelCmd.requestedModel) {
      const ollama = getOllamaEnvConfig();
      const oa = getOpenAiCompatEnvConfig();
      const candidates = [
        ...FREE_MODELS,
        ...(oa.configured ? [`openai_compat:${oa.defaultModel}`] : []),
        ...(ollama.enabled ? [`ollama:${ollama.defaultModel}`] : []),
      ];
      await sendTaggedReply(
        sock,
        remoteJid,
        [
          `🤖 当前默认模型：${currentModelId}`,
          `可用模型：\n${candidates.map((m) => `- ${m}`).join("\n")}`,
          "",
          "切换示例：/model gemini-3.5-flash-lite 或 /model ollama:qwen2.5:7b",
        ].join("\n")
      );
      return;
    }
    currentModelId = parseModelRef(modelCmd.requestedModel).id;
    persistWhatsAppState();
    writeAppLog("INFO", "whatsapp", `切换默认模型为 ${currentModelId}`);
    await sendTaggedReply(sock, remoteJid, `✅ 已将 WhatsApp 默认模型切换为：${currentModelId}（已持久化保存）。`);
    return;
  }

  if (text === "/stop") {
    const running = activeControllers.get(chatKey);
    if (running) {
      running.abort();
      activeControllers.delete(chatKey);
      await sendTaggedReply(sock, remoteJid, "⏹️ 已中止当前正在执行的任务（历史上下文已保留）。");
    } else {
      await sendTaggedReply(sock, remoteJid, "当前没有正在执行的任务。");
    }
    return;
  }

  if (text === "/reset") {
    const running = activeControllers.get(chatKey);
    if (running) {
      running.abort();
      activeControllers.delete(chatKey);
    }
    chatHistories.delete(chatKey);
    persistWhatsAppState();
    await sendTaggedReply(sock, remoteJid, "已清空当前 WhatsApp 会话上下文，您可以开始新的对话。");
    return;
  }

  // Explicit confirmation command: /confirm <id> or /cancel <id> (includes scheduler items)
  if (text && !mediaKind) {
    const explicit = parseExplicitConfirmationCommand(text);
    if (explicit) {
      const resolved = await resolvePendingConfirmation({
        sessionId,
        decision: explicit.decision,
        confirmationId: explicit.confirmationId,
        allowedSessionIds: ownerSessionIds,
        executor: executeConfirmedStewardAction,
      });
      writeAppLog(
        "INFO",
        "whatsapp",
        `显式确认指令 ${explicit.decision} ${explicit.confirmationId}: handled=${resolved.handled}`
      );
      await sendTaggedReply(sock, remoteJid, resolved.message);
      return;
    }
  }

  // Bare secondary confirmation reply interception (确认/Y/取消/N)
  if (text && !mediaKind) {
    const decision = isConfirmationReply(text);
    if (decision !== "none") {
      const pendingItems = listPendingConfirmationsForOwner(ownerSessionIds);
      if (pendingItems.length > 0) {
        const latest = pendingItems[pendingItems.length - 1];
        const resolved = await resolvePendingConfirmation({
          sessionId: latest.sessionId,
          decision,
          confirmationId: latest.id,
          allowedSessionIds: ownerSessionIds,
          executor: executeConfirmedStewardAction,
        });
        await sendTaggedReply(sock, remoteJid, resolved.message);
        return;
      }
    }
  }

  // Handle multimodal attachments safely using temp directory cleaned up in finally
  let effectivePrompt = text;
  const mediaBlocks: MediaInputBlock[] = [];
  let mediaTmpDir: string | null = null;

  if (mediaKind) {
    try {
      mediaTmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "uai-wa-media-"));
      const rawBuf = (await downloadMediaMessage(
        msg,
        "buffer",
        {},
        { logger: pino({ level: "silent" }), reuploadRequest: sock.updateMediaMessage }
      )) as Buffer;

      if (!rawBuf || rawBuf.byteLength === 0) {
        await sendTaggedReply(sock, remoteJid, "附件下载为空，请重新发送。");
        return;
      }
      if (rawBuf.byteLength > MAX_MEDIA_BYTES) {
        await sendTaggedReply(sock, remoteJid, "附件超过 10MB 安全上限，已跳过处理。");
        return;
      }

      const content = unwrapMessageContent(msg);
      if (mediaKind === "document") {
        const origName = content?.documentMessage?.fileName || "document.bin";
        const safeName = `${Date.now()}-${sanitizeInboxFilename(origName)}`;
        const tmpFile = path.join(mediaTmpDir, safeName);
        fs.writeFileSync(tmpFile, rawBuf, { mode: 0o600 });
        const saved = saveBinaryToWorkspace(path.posix.join("inbox", safeName), rawBuf);
        const textPreview = /\.(txt|md|csv|json|log|ts|js|py)$/i.test(origName)
          ? rawBuf.subarray(0, 6000).toString("utf-8")
          : "";
        effectivePrompt = [
          `我刚通过 WhatsApp 发送了文档「${origName}」，已安全保存至 ./workspace/${saved.relativePath}（${saved.bytesWritten} 字节）。`,
          text ? `附加说明：${text}` : "请确认接收并简要总结该文档的核心内容。",
          textPreview ? `文档前部内容预览：\n${textPreview}` : "（该文件为二进制格式，已安全归档至工作区收件箱。）",
        ].join("\n\n");
      } else if (mediaKind === "image") {
        const mime = content?.imageMessage?.mimetype || "image/jpeg";
        mediaBlocks.push({
          type: "image",
          mime_type: mime,
          data: rawBuf.toString("base64"),
        });
        effectivePrompt = text || "请识别并分析这张图片的内容，如有文字或问题请一并解答。";
      } else if (mediaKind === "audio") {
        const mime = content?.audioMessage?.mimetype || "audio/ogg";
        mediaBlocks.push({
          type: "audio",
          mime_type: mime,
          data: rawBuf.toString("base64"),
        });
        effectivePrompt = text || "请先转写这段语音的要点，然后直接执行其中的指令或回答问题。";
      }
    } catch (err) {
      const msgText = err instanceof Error ? err.message : String(err);
      await sendTaggedReply(sock, remoteJid, `解析附件失败：${msgText.slice(0, 240)}`);
      return;
    } finally {
      if (mediaTmpDir) {
        try {
          fs.rmSync(mediaTmpDir, { recursive: true, force: true });
        } catch {
          // Ignore temp cleanup error
        }
      }
    }
  }

  if (quotedContext && effectivePrompt) {
    effectivePrompt = `【用户引用的历史消息】\n${quotedContext}\n\n【用户当前指令】\n${effectivePrompt}`;
  } else if (quotedContext && !effectivePrompt) {
    effectivePrompt = `【用户引用的历史消息】\n${quotedContext}\n\n请查看并分析上述引用消息。`;
  }

  if (!effectivePrompt) return;

  // Cancel previous in-flight run on the same chat if overlapping
  const prevController = activeControllers.get(chatKey);
  if (prevController) {
    prevController.abort();
    activeControllers.delete(chatKey);
  }

  const controller = new AbortController();
  activeControllers.set(chatKey, controller);

  try {
    const history = chatHistories.get(chatKey) ?? [];
    const ownerSessionId = getWhatsAppOwnerSessionId();
    const { verifiedItems } = listStoredMemoriesForOwner(ownerSessionId);
    const verifiedAuthorizedMemories = verifiedItems.filter((m) => m.authorized);
    const sharedExternalTools = listStoredExternalToolsForOwner(ownerSessionId);

    const result = await runOrchestrator({
      prompt: effectivePrompt.slice(0, 8000),
      mediaBlocks: mediaBlocks.length > 0 ? mediaBlocks : undefined,
      agentId: "orchestrator",
      model: currentModelId,
      fallbackConfig: {
        enabled: true,
        order: [...DEFAULT_FALLBACK_ORDER],
      },
      history: history.slice(-8),
      memories: verifiedAuthorizedMemories,
      externalTools: sharedExternalTools,
      toolToggles: {
        search: true,
        codeExecution: true,
        memory: true,
        externalApis: true,
        workspace: true,
        webReader: true,
        scheduler: true,
        evolution: true,
        desktop: true,
      },
      signal: controller.signal,
      onScreenshotReady: async (shot) => {
        const buf = Buffer.from(shot.base64, "base64");
        await sendWhatsAppOwnerImage(buf, "桌面实时截屏", shot.mimeType);
      },
      executionContext: {
        sessionId,
        workflowId: "whatsapp-remote",
        taskId: msgId || `wa-${Date.now()}`,
        requireWriteConfirmation: true,
      },
    });

    if (controller.signal.aborted || shuttingDown) return;

    const nextHistory: ChatHistoryTurn[] = [
      ...history,
      { role: "user" as const, content: effectivePrompt.slice(0, 2000) },
      { role: "assistant" as const, content: result.reply.slice(0, 4000) },
    ].slice(-MAX_HISTORY_TURNS);
    chatHistories.set(chatKey, nextHistory);
    persistWhatsAppState();

    const replyBody =
      result.fallbackUsed && result.fallbackReason
        ? `[已自动切换至备用模型：${result.usedModel}]\n${result.reply}`
        : result.reply;

    await sendTaggedReply(sock, remoteJid, replyBody);

    // Optional voice reply (ptt: true) when user sent voice note or explicitly asked to read aloud
    if (shouldReplyWithVoice({ isVoiceInput: mediaKind === "audio", text })) {
      const synthesized = await synthesizeVoiceReply(result.reply);
      if (synthesized && !controller.signal.aborted && !shuttingDown) {
        try {
          await sendTaggedVoiceReply(sock, remoteJid, synthesized.buffer, synthesized.mimeType);
        } catch (voiceErr) {
          writeAppLog(
            "WARN",
            "whatsapp",
            `语音回复发送失败，已静默保留文字消息: ${voiceErr instanceof Error ? voiceErr.message : String(voiceErr)}`
          );
        }
      }
    }
  } catch (err) {
    if (controller.signal.aborted || isAbortLikeError(err, controller.signal) || shuttingDown) {
      return;
    }
    const errMsg = err instanceof Error ? err.message : String(err ?? "未知错误");
    await sendTaggedReply(sock, remoteJid, `处理指令失败：${errMsg.slice(0, 400)}`);
  } finally {
    if (activeControllers.get(chatKey) === controller) {
      activeControllers.delete(chatKey);
    }
  }
}

async function connectSocket(): Promise<void> {
  if (shuttingDown) return;
  const authDir = resolveWhatsAppAuthDir();
  const { state, saveCreds } = await useMultiFileAuthState(authDir);

  const sock = makeWASocket({
    auth: state,
    browser: Browsers.macOS("Universal AI"),
    logger: pino({ level: "silent" }),
    markOnlineOnConnect: false,
    syncFullHistory: false,
  });

  activeSocket = sock;

  sock.ev.on("creds.update", () => {
    void saveCreds().catch((err) => {
      console.error("[whatsapp] 保存登录凭证失败:", err instanceof Error ? err.message : err);
    });
  });

  sock.ev.on("connection.update", (update) => {
    const { connection, lastDisconnect, qr } = update;
    if (qr) {
      console.log("\n[whatsapp] 请使用手机 WhatsApp 扫描下方二维码绑定远程控制通道：");
      qrcode.generate(qr, { small: true });
    }
    if (connection === "open") {
      socketOpen = true;
      reconnectAttempts = 0;
      const ownerJid = sock.user?.id ? jidNormalizedUser(sock.user.id) : "unknown";
      if (ownerJid !== "unknown") {
        lastOwnerJid = ownerJid;
      }
      writeAppLog("INFO", "whatsapp", `已安全连接（仅限管理员本人会话：${ownerJid}）。`);
      console.log(`[whatsapp] 已安全连接（仅限管理员本人会话：${ownerJid}）。`);

      // Send throttled "主人报平安" boot greeting at most once every 30 minutes
      const nowMs = Date.now();
      const targetJid = resolveOwnerTargetJid();
      if (targetJid && shouldSendBootGreeting(lastBootGreetingAt, nowMs)) {
        lastBootGreetingAt = nowMs;
        persistWhatsAppState();
        void sendTaggedReply(sock, targetJid, buildBootGreetingMessage(new Date(nowMs))).catch(
          (err) => {
            writeAppLog(
              "WARN",
              "whatsapp",
              `上线报平安发送失败: ${err instanceof Error ? err.message : String(err)}`
            );
          }
        );
      } else {
        persistWhatsAppState();
      }
    }
    if (connection === "close") {
      socketOpen = false;
      if (activeSocket === sock) {
        activeSocket = null;
      }
      if (shuttingDown) return;

      const statusCode = (
        lastDisconnect?.error as { output?: { statusCode?: number } } | undefined
      )?.output?.statusCode;

      if (statusCode === DisconnectReason.loggedOut) {
        writeAppLog("WARN", "whatsapp", "登录态已退出，请删除 ./data/whatsapp-auth 后重新扫码绑定。");
        console.warn("[whatsapp] 登录态已退出，请删除 ./data/whatsapp-auth 后重新扫码绑定。");
        return;
      }
      if (statusCode === DisconnectReason.connectionReplaced) {
        writeAppLog("WARN", "whatsapp", "检测到其他客户端接管会话，停止自动重连。");
        console.warn("[whatsapp] 检测到其他客户端接管会话，停止自动重连。");
        return;
      }

      const delayMs = getReconnectBackoffMs(reconnectAttempts);
      reconnectAttempts += 1;
      writeAppLog(
        "WARN",
        "whatsapp",
        `连接断开（code=${statusCode ?? "unknown"}），将在 ${Math.round(delayMs / 1000)}s 后进行第 ${reconnectAttempts} 次退避重连。`
      );
      if (reconnectTimer) clearTimeout(reconnectTimer);
      reconnectTimer = setTimeout(() => {
        reconnectTimer = null;
        void connectSocket().catch((err) => {
          const msg = err instanceof Error ? err.message : String(err);
          writeAppLog("ERROR", "whatsapp", `重连失败: ${msg}`);
          console.error("[whatsapp] 重连失败:", msg);
        });
      }, delayMs);
      reconnectTimer.unref?.();
    }
  });

  sock.ev.on("messages.upsert", (event) => {
    if (event.type !== "notify") return;
    for (const msg of event.messages) {
      void handleIncomingMessage(sock, msg).catch((err) => {
        const errMsg = err instanceof Error ? err.message : String(err);
        writeAppLog("ERROR", "whatsapp", `处理消息异常: ${errMsg}`);
        console.error("[whatsapp] 处理消息异常:", errMsg);
      });
    }
  });
}

/**
 * Starts the owner-only WhatsApp remote control channel ONLY when ENABLE_WHATSAPP=true.
 */
export async function startWhatsAppBot(): Promise<boolean> {
  if (!isWhatsAppEnabled()) {
    return false;
  }
  if (botStarted) {
    return true;
  }
  botStarted = true;
  shuttingDown = false;
  reconnectAttempts = 0;
  ensureWhatsAppStateLoaded();
  if (process.env.WHATSAPP_DEFAULT_MODEL?.trim()) {
    currentModelId = parseModelRef(process.env.WHATSAPP_DEFAULT_MODEL).id;
  } else if (!currentModelId) {
    currentModelId = DEFAULT_MODEL;
  }

  writeAppLog("INFO", "whatsapp", `正在启动管理员远程控制通道（默认模型：${currentModelId}）`);
  console.log(`[whatsapp] 正在启动管理员远程控制通道（默认模型：${currentModelId}）...`);
  try {
    await connectSocket();
    return true;
  } catch (err) {
    botStarted = false;
    console.error("[whatsapp] 启动失败:", err instanceof Error ? err.message : err);
    return false;
  }
}

/**
 * Safely closes the WhatsApp socket, clears reconnect timers, and aborts any running turns.
 */
export async function stopWhatsAppBot(): Promise<void> {
  shuttingDown = true;
  if (reconnectTimer) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
  for (const [key, controller] of activeControllers.entries()) {
    try {
      controller.abort();
    } catch {
      // Ignore abort errors
    }
    activeControllers.delete(key);
  }
  const sock = activeSocket;
  activeSocket = null;
  socketOpen = false;
  botStarted = false;

  if (sock) {
    try {
      sock.ev.removeAllListeners("connection.update");
      sock.ev.removeAllListeners("messages.upsert");
      sock.ev.removeAllListeners("creds.update");
      sock.end(undefined);
    } catch {
      // Ignore socket teardown errors
    }
    console.log("[whatsapp] Socket 连接已安全关闭。");
  }
}
