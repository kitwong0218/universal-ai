import { execFile, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { assertSafeExternalUrl, sanitizeString } from "../security.ts";
import { getLocalDataRoot } from "../storage/localStore.ts";

const execFileAsync = promisify(execFile);

export interface AllowedAppEntry {
  id: string;
  name: string;
  executable: string;
  args?: string[];
  description?: string;
}

const VALID_APP_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}$/;

export function getAllowedAppsConfigPath(): string {
  const configured = process.env.ALLOWED_APPS_PATH?.trim();
  return configured
    ? path.resolve(configured)
    : path.resolve(getLocalDataRoot(), "allowed_apps.json");
}

export function loadAllowedApps(): AllowedAppEntry[] {
  const filePath = getAllowedAppsConfigPath();
  try {
    if (!fs.existsSync(filePath)) return [];
    const st = fs.lstatSync(filePath);
    if (st.isSymbolicLink() || !st.isFile()) return [];
    const parsed = JSON.parse(fs.readFileSync(filePath, "utf-8"));
    const list = Array.isArray(parsed)
      ? parsed
      : parsed && typeof parsed === "object" && Array.isArray(parsed.apps)
        ? parsed.apps
        : [];
    const valid: AllowedAppEntry[] = [];
    for (const item of list) {
      if (!item || typeof item !== "object") continue;
      const obj = item as Record<string, unknown>;
      const id = typeof obj.id === "string" ? obj.id.trim() : "";
      const name = sanitizeString(obj.name, 80);
      const executable = typeof obj.executable === "string" ? obj.executable.trim() : "";
      if (!VALID_APP_ID_RE.test(id) || !executable || executable.includes("\0")) continue;
      const args = Array.isArray(obj.args)
        ? obj.args.filter((a): a is string => typeof a === "string" && !a.includes("\0")).slice(0, 12)
        : [];
      valid.push({
        id,
        name: name || id,
        executable,
        args,
        ...(typeof obj.description === "string"
          ? { description: sanitizeString(obj.description, 200) }
          : {}),
      });
    }
    return valid;
  } catch {
    return [];
  }
}

export interface BrowserOpenResult {
  ok: boolean;
  url: string;
  message: string;
  error?: string;
}

/**
 * Opens a strictly validated public http/https URL in the host OS default browser
 * (preserving existing browser login cookies). Uses execFile without a shell.
 */
export async function openBrowserUrl(
  rawUrl: string,
  options?: {
    openerOverride?: (safeUrl: string) => Promise<void>;
  }
): Promise<BrowserOpenResult> {
  let safeUrl: URL;
  try {
    safeUrl = await assertSafeExternalUrl(rawUrl);
  } catch (err) {
    return {
      ok: false,
      url: rawUrl,
      message: "",
      error: err instanceof Error ? err.message : "URL 安全校验未通过，已拦截。",
    };
  }

  const finalUrl = safeUrl.toString();

  if (options?.openerOverride) {
    await options.openerOverride(finalUrl);
    return { ok: true, url: finalUrl, message: `已调用系统默认浏览器打开：${finalUrl}` };
  }

  try {
    const platform = process.platform;
    if (platform === "darwin") {
      await execFileAsync("open", [finalUrl], { timeout: 5000 });
    } else if (platform === "win32") {
      await execFileAsync("rundll32", ["url.dll,FileProtocolHandler", finalUrl], { timeout: 5000 });
    } else {
      await execFileAsync("xdg-open", [finalUrl], { timeout: 5000 });
    }
    return {
      ok: true,
      url: finalUrl,
      message: `已使用系统默认浏览器打开：${finalUrl}`,
    };
  } catch (err) {
    return {
      ok: false,
      url: finalUrl,
      message: "",
      error: `无法调用系统默认浏览器（可能处于无图形界面环境）：${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

export interface LaunchAppResult {
  ok: boolean;
  appId: string;
  appName?: string;
  pid?: number;
  message?: string;
  error?: string;
}

/**
 * Launches ONLY explicitly whitelisted local apps from ./data/allowed_apps.json.
 * Strictly forbids arbitrary commands or shell execution.
 */
export async function launchWhitelistedApp(
  appId: string,
  options?: {
    spawnOverride?: (entry: AllowedAppEntry) => Promise<number | undefined>;
  }
): Promise<LaunchAppResult> {
  const cleanId = typeof appId === "string" ? appId.trim() : "";
  if (!VALID_APP_ID_RE.test(cleanId)) {
    return {
      ok: false,
      appId: cleanId,
      error: "非法的白名单应用 ID。",
    };
  }

  const allowlist = loadAllowedApps();
  const entry = allowlist.find((a) => a.id === cleanId);
  if (!entry) {
    return {
      ok: false,
      appId: cleanId,
      error: `应用 [${cleanId}] 不在白名单 ./data/allowed_apps.json 中，已拒绝启动（严禁执行未授权程序）。`,
    };
  }

  if (options?.spawnOverride) {
    const pid = await options.spawnOverride(entry);
    return {
      ok: true,
      appId: entry.id,
      appName: entry.name,
      pid,
      message: `已启动白名单应用：${entry.name}`,
    };
  }

  if (!fs.existsSync(entry.executable)) {
    return {
      ok: false,
      appId: entry.id,
      appName: entry.name,
      error: `白名单应用可执行文件不存在：${entry.executable}`,
    };
  }

  return await new Promise<LaunchAppResult>((resolve) => {
    try {
      const child = spawn(entry.executable, entry.args ?? [], {
        shell: false,
        detached: true,
        stdio: "ignore",
      });
      child.once("error", (err) => {
        resolve({
          ok: false,
          appId: entry.id,
          appName: entry.name,
          error: `启动白名单应用失败：${err.message}`,
        });
      });
      child.once("spawn", () => {
        child.unref();
        resolve({
          ok: true,
          appId: entry.id,
          appName: entry.name,
          pid: child.pid,
          message: `已成功启动白名单应用：${entry.name}`,
        });
      });
    } catch (err) {
      resolve({
        ok: false,
        appId: entry.id,
        appName: entry.name,
        error: `启动异常：${err instanceof Error ? err.message : String(err)}`,
      });
    }
  });
}

export interface ScreenshotResult {
  ok: boolean;
  filePath?: string;
  mimeType: string;
  sizeBytes?: number;
  base64?: string;
  cleanup?: () => void;
  error?: string;
}

/**
 * Captures the current desktop screen using native OS utilities (no shell).
 * Callers should invoke result.cleanup() after transmitting the screenshot.
 */
export async function captureDesktopScreenshot(): Promise<ScreenshotResult> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "uai-shot-"));
  const filePath = path.join(tmpDir, `screen-${crypto.randomBytes(4).toString("hex")}.png`);
  const cleanup = () => {
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch {
      // Ignore cleanup errors
    }
  };

  try {
    const platform = process.platform;
    if (platform === "darwin") {
      await execFileAsync("screencapture", ["-x", filePath], { timeout: 10_000 });
    } else if (platform === "win32") {
      const psScript = [
        "Add-Type -AssemblyName System.Windows.Forms,System.Drawing",
        "$b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds",
        "$bmp = New-Object System.Drawing.Bitmap $b.Width,$b.Height",
        "$g = [System.Drawing.Graphics]::FromImage($bmp)",
        "$g.CopyFromScreen($b.Location,[System.Drawing.Point]::Empty,$b.Size)",
        `$bmp.Save('${filePath.replace(/'/g, "''")}')`,
        "$g.Dispose(); $bmp.Dispose()",
      ].join("; ");
      await execFileAsync("powershell", ["-NoProfile", "-Command", psScript], { timeout: 12_000 });
    } else {
      // Linux: try lightweight native tools sequentially
      const candidates: Array<[string, string[]]> = [
        ["scrot", [filePath]],
        ["gnome-screenshot", ["-f", filePath]],
        ["import", ["-window", "root", filePath]],
      ];
      let captured = false;
      let lastErr = "";
      for (const [bin, args] of candidates) {
        try {
          await execFileAsync(bin, args, { timeout: 8000 });
          if (fs.existsSync(filePath) && fs.statSync(filePath).size > 0) {
            captured = true;
            break;
          }
        } catch (err) {
          lastErr = err instanceof Error ? err.message : String(err);
        }
      }
      if (!captured) {
        cleanup();
        return {
          ok: false,
          mimeType: "image/png",
          error: `当前环境无法截取桌面屏幕（可能未连接图形显示器或缺少 scrot/gnome-screenshot）：${lastErr.slice(0, 160)}`,
        };
      }
    }

    if (!fs.existsSync(filePath)) {
      cleanup();
      return { ok: false, mimeType: "image/png", error: "截屏命令已完成但未生成图片文件。" };
    }
    const buf = fs.readFileSync(filePath);
    return {
      ok: true,
      filePath,
      mimeType: "image/png",
      sizeBytes: buf.byteLength,
      base64: buf.toString("base64"),
      cleanup,
    };
  } catch (err) {
    cleanup();
    return {
      ok: false,
      mimeType: "image/png",
      error: `截屏失败：${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

export type DesktopGuiActionInput = {
  action: "click" | "scroll" | "hotkey" | "type_text";
  x?: number;
  y?: number;
  scrollDelta?: number;
  keyCombo?: string;
  text?: string;
};

export function isDesktopGuiEnabled(): boolean {
  return String(process.env.ENABLE_DESKTOP_GUI ?? "").trim().toLowerCase() === "true";
}

const SAFE_HOTKEY_RE = /^[a-zA-Z0-9+_ -]{1,32}$/;

const WIN_SENDKEYS_SPECIAL_MAP: Record<string, string> = {
  ctrl: "^",
  control: "^",
  alt: "%",
  shift: "+",
  enter: "{ENTER}",
  return: "{ENTER}",
  esc: "{ESC}",
  escape: "{ESC}",
  tab: "{TAB}",
  backspace: "{BACKSPACE}",
  bs: "{BS}",
  delete: "{DELETE}",
  del: "{DEL}",
  home: "{HOME}",
  end: "{END}",
  up: "{UP}",
  down: "{DOWN}",
  left: "{LEFT}",
  right: "{RIGHT}",
  pgup: "{PGUP}",
  pageup: "{PGUP}",
  pgdn: "{PGDN}",
  pagedown: "{PGDN}",
  space: " ",
};

/**
 * Safely translates a validated hotkey combo (e.g. "Ctrl+L", "Alt+Tab", "Return", "F5")
 * into Windows Forms SendKeys syntax without ever interpolating shell code.
 */
export function buildWindowsSendKeysCombo(keyCombo: string): string | null {
  const cleaned = sanitizeString(keyCombo, 32);
  if (!cleaned || !SAFE_HOTKEY_RE.test(cleaned)) return null;

  const parts = cleaned
    .split("+")
    .map((p) => p.trim())
    .filter(Boolean);
  if (parts.length === 0) return null;

  let modifiers = "";
  let keyToken = "";
  for (let i = 0; i < parts.length; i += 1) {
    const raw = parts[i];
    const lower = raw.toLowerCase();
    if (i < parts.length - 1 && (lower === "ctrl" || lower === "control" || lower === "alt" || lower === "shift")) {
      modifiers += WIN_SENDKEYS_SPECIAL_MAP[lower];
      continue;
    }
    if (WIN_SENDKEYS_SPECIAL_MAP[lower]) {
      keyToken += WIN_SENDKEYS_SPECIAL_MAP[lower];
    } else if (/^f([1-9]|1[0-2])$/i.test(raw)) {
      keyToken += `{${raw.toUpperCase()}}`;
    } else if (/^[a-zA-Z0-9]$/.test(raw)) {
      keyToken += raw.toLowerCase();
    } else {
      return null;
    }
  }
  return keyToken ? `${modifiers}${keyToken}` : null;
}

export function validateDesktopGuiInput(input: DesktopGuiActionInput): {
  ok: boolean;
  error?: string;
} {
  if (!input || typeof input !== "object") {
    return { ok: false, error: "桌面动作参数无效。" };
  }
  if (input.action === "click") {
    const x = Math.round(Number(input.x));
    const y = Math.round(Number(input.y));
    if (!Number.isFinite(x) || !Number.isFinite(y) || x < 0 || y < 0 || x > 8000 || y > 8000) {
      return { ok: false, error: "点击坐标 (x, y) 必须为 0-8000 范围内的有效整数。" };
    }
    return { ok: true };
  }
  if (input.action === "scroll") {
    const delta = Math.round(Number(input.scrollDelta ?? -3));
    if (!Number.isFinite(delta) || delta === 0 || Math.abs(delta) > 20) {
      return { ok: false, error: "滚动幅度 scrollDelta 必须为 -20 到 20 之间的非零整数。" };
    }
    return { ok: true };
  }
  if (input.action === "hotkey") {
    const combo = sanitizeString(input.keyCombo, 32);
    if (!combo || !SAFE_HOTKEY_RE.test(combo) || !buildWindowsSendKeysCombo(combo)) {
      return { ok: false, error: "非法快捷键格式（例如 Ctrl+L、Alt+Tab、Return、Escape、F5）。" };
    }
    return { ok: true };
  }
  if (input.action === "type_text") {
    const text = sanitizeString(input.text, 500);
    if (!text) return { ok: false, error: "输入文本不能为空。" };
    return { ok: true };
  }
  return { ok: false, error: "不支持的桌面动作类型。" };
}

/**
 * Executes a constrained desktop GUI input action ONLY when ENABLE_DESKTOP_GUI=true
 * and after explicit owner confirmation. Supports Linux (xdotool) and Windows (PowerShell).
 * All user text/keys are passed through environment variables to eliminate script injection.
 */
export async function executeDesktopGuiAction(
  input: DesktopGuiActionInput
): Promise<{ ok: boolean; message?: string; error?: string }> {
  if (!isDesktopGuiEnabled()) {
    return {
      ok: false,
      error: "桌面鼠标/键盘遥控默认关闭（需设置环境变量 ENABLE_DESKTOP_GUI=true 后方可启用）。",
    };
  }

  const validation = validateDesktopGuiInput(input);
  if (!validation.ok) {
    return { ok: false, error: validation.error };
  }

  try {
    if (input.action === "click") {
      const x = Math.round(Number(input.x));
      const y = Math.round(Number(input.y));
      if (process.platform === "linux") {
        await execFileAsync("xdotool", ["mousemove", String(x), String(y), "click", "1"], { timeout: 5000 });
        return { ok: true, message: `已点击坐标 (${x}, ${y})。` };
      }
      if (process.platform === "win32") {
        const psScript = [
          "Add-Type -AssemblyName System.Windows.Forms,System.Drawing",
          "Add-Type -Name NativeMouse -Namespace UaiGui -MemberDefinition '[DllImport(\"user32.dll\")] public static extern void mouse_event(uint dwFlags, uint dx, uint dy, uint dwData, int dwExtraInfo);'",
          `[System.Windows.Forms.Cursor]::Position = New-Object System.Drawing.Point(${x}, ${y})`,
          "Start-Sleep -Milliseconds 40",
          "[UaiGui.NativeMouse]::mouse_event(0x0002, 0, 0, 0, 0)",
          "[UaiGui.NativeMouse]::mouse_event(0x0004, 0, 0, 0, 0)",
        ].join("; ");
        await execFileAsync("powershell", ["-NoProfile", "-STA", "-Command", psScript], {
          timeout: 8000,
          windowsHide: true,
        });
        return { ok: true, message: `已在 Windows 桌面点击坐标 (${x}, ${y})。` };
      }
      return { ok: false, error: `当前平台 (${process.platform}) 暂未配置原生坐标点击工具。` };
    }

    if (input.action === "scroll") {
      const delta = Math.round(Number(input.scrollDelta ?? -3));
      const count = Math.min(20, Math.max(1, Math.abs(delta)));
      if (process.platform === "linux") {
        const button = delta >= 0 ? "4" : "5";
        await execFileAsync("xdotool", ["click", "--repeat", String(count), button], { timeout: 5000 });
        return { ok: true, message: `已向${delta >= 0 ? "上" : "下"}滚动 ${count} 格。` };
      }
      if (process.platform === "win32") {
        const wheelData = delta * 120;
        const psScript = [
          "Add-Type -Name NativeMouse -Namespace UaiGui -MemberDefinition '[DllImport(\"user32.dll\")] public static extern void mouse_event(uint dwFlags, uint dx, uint dy, int dwData, int dwExtraInfo);'",
          `[UaiGui.NativeMouse]::mouse_event(0x0800, 0, 0, ${wheelData}, 0)`,
        ].join("; ");
        await execFileAsync("powershell", ["-NoProfile", "-STA", "-Command", psScript], {
          timeout: 8000,
          windowsHide: true,
        });
        return { ok: true, message: `已在 Windows 桌面${delta >= 0 ? "上" : "下"}滚动 ${count} 格。` };
      }
      return { ok: false, error: `当前平台 (${process.platform}) 暂未配置原生滚动工具。` };
    }

    if (input.action === "hotkey") {
      const combo = sanitizeString(input.keyCombo, 32);
      if (process.platform === "linux") {
        await execFileAsync("xdotool", ["key", combo], { timeout: 5000 });
        return { ok: true, message: `已发送快捷键：${combo}` };
      }
      if (process.platform === "win32") {
        const sendKeys = buildWindowsSendKeysCombo(combo);
        if (!sendKeys) {
          return { ok: false, error: "快捷键无法转换为 Windows SendKeys 格式。" };
        }
        const psScript = [
          "Add-Type -AssemblyName System.Windows.Forms",
          "[System.Windows.Forms.SendKeys]::SendWait($env:UAI_GUI_KEYS)",
        ].join("; ");
        await execFileAsync("powershell", ["-NoProfile", "-STA", "-Command", psScript], {
          timeout: 8000,
          windowsHide: true,
          env: { ...process.env, UAI_GUI_KEYS: sendKeys },
        });
        return { ok: true, message: `已在 Windows 发送快捷键：${combo}` };
      }
      return { ok: false, error: `当前平台 (${process.platform}) 暂未配置原生快捷键工具。` };
    }

    if (input.action === "type_text") {
      const text = sanitizeString(input.text, 500);
      if (process.platform === "linux") {
        await execFileAsync("xdotool", ["type", "--delay", "12", "--", text], { timeout: 10_000 });
        return { ok: true, message: `已输入文本（长度 ${text.length} 字符）。` };
      }
      if (process.platform === "win32") {
        // Safely set clipboard via env var (zero script injection) and paste with Ctrl+V to support Chinese/Unicode
        const psScript = [
          "Add-Type -AssemblyName System.Windows.Forms",
          "[System.Windows.Forms.Clipboard]::SetText($env:UAI_GUI_TEXT)",
          "Start-Sleep -Milliseconds 60",
          "[System.Windows.Forms.SendKeys]::SendWait('^v')",
        ].join("; ");
        await execFileAsync("powershell", ["-NoProfile", "-STA", "-Command", psScript], {
          timeout: 10_000,
          windowsHide: true,
          env: { ...process.env, UAI_GUI_TEXT: text },
        });
        return { ok: true, message: `已在 Windows 桌面安全输入文本（长度 ${text.length} 字符）。` };
      }
      return { ok: false, error: `当前平台 (${process.platform}) 暂未配置原生文本输入工具。` };
    }

    return { ok: false, error: "不支持的桌面动作类型。" };
  } catch (err) {
    return {
      ok: false,
      error: `桌面遥控动作执行失败：${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

