import { execFile } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { writeAppLog } from "./logger.ts";

const execFileAsync = promisify(execFile);

const MAX_SPOKEN_CHARS = 320;
const VOICE_REQUEST_RE =
  /(语音回复|用语音|发语音|语音播报|读给我听|念给我听|说给我听|voice\s*reply|speak\s+it|read\s+aloud)/i;

export interface SynthesizedVoiceResult {
  buffer: Buffer;
  mimeType: string;
  provider: "local_os" | "free_http";
}

export function shouldReplyWithVoice(params: {
  isVoiceInput: boolean;
  text: string;
}): boolean {
  if (params.isVoiceInput) return true;
  if (!params.text) return false;
  return VOICE_REQUEST_RE.test(params.text);
}

/**
 * Strips Markdown, code blocks, and raw URLs so TTS sounds natural and concise for driving/mobile use.
 */
export function buildSpokenSummary(rawText: string, maxChars = MAX_SPOKEN_CHARS): string {
  const cleaned = String(rawText || "")
    .replace(/```[\s\S]*?```/g, "（代码片段已附在文字回复中）")
    .replace(/`([^`]+)`/g, "$1")
    .replace(/\[([^\]]+)\]\([^)]+\)/g, "$1")
    .replace(/https?:\/\/\S+/g, "")
    .replace(/^#{1,6}\s*/gm, "")
    .replace(/[*_~>|]/g, "")
    .replace(/\n{2,}/g, "。")
    .replace(/\n/g, "，")
    .replace(/\s{2,}/g, " ")
    .replace(/[。，]{2,}/g, "。")
    .trim();

  if (!cleaned) return "";
  if (cleaned.length <= maxChars) return cleaned;
  return `${cleaned.slice(0, maxChars).trim()}。详细内容请查看文字消息。`;
}

async function convertToOggOpusIfPossible(inputPath: string, tmpDir: string): Promise<Buffer | null> {
  const oggPath = path.join(tmpDir, `voice-${crypto.randomBytes(4).toString("hex")}.ogg`);
  try {
    await execFileAsync(
      "ffmpeg",
      ["-y", "-i", inputPath, "-c:a", "libopus", "-b:a", "32k", "-ac", "1", "-ar", "16000", oggPath],
      { timeout: 10_000, windowsHide: true }
    );
    if (fs.existsSync(oggPath) && fs.statSync(oggPath).size > 0) {
      return fs.readFileSync(oggPath);
    }
  } catch {
    // ffmpeg optional: caller can fall back to raw audio or silent text degradation
  }
  return null;
}

async function tryLocalOsTts(text: string, tmpDir: string): Promise<SynthesizedVoiceResult | null> {
  const platform = process.platform;
  try {
    if (platform === "win32") {
      const wavPath = path.join(tmpDir, "reply.wav");
      const psScript = [
        "Add-Type -AssemblyName System.Speech",
        "$synth = New-Object System.Speech.Synthesis.SpeechSynthesizer",
        "$synth.SetOutputToWaveFile($env:UAI_TTS_OUT)",
        "$synth.Speak($env:UAI_TTS_TEXT)",
        "$synth.Dispose()",
      ].join("; ");
      await execFileAsync("powershell", ["-NoProfile", "-Command", psScript], {
        timeout: 12_000,
        windowsHide: true,
        env: { ...process.env, UAI_TTS_TEXT: text, UAI_TTS_OUT: wavPath },
      });
      if (!fs.existsSync(wavPath) || fs.statSync(wavPath).size === 0) return null;
      const ogg = await convertToOggOpusIfPossible(wavPath, tmpDir);
      return ogg
        ? { buffer: ogg, mimeType: "audio/ogg; codecs=opus", provider: "local_os" }
        : { buffer: fs.readFileSync(wavPath), mimeType: "audio/wav", provider: "local_os" };
    }

    if (platform === "darwin") {
      const aiffPath = path.join(tmpDir, "reply.aiff");
      await execFileAsync("say", ["-o", aiffPath, "--", text], { timeout: 12_000 });
      if (!fs.existsSync(aiffPath) || fs.statSync(aiffPath).size === 0) return null;
      const ogg = await convertToOggOpusIfPossible(aiffPath, tmpDir);
      return ogg
        ? { buffer: ogg, mimeType: "audio/ogg; codecs=opus", provider: "local_os" }
        : null;
    }

    // Linux: try espeak-ng, espeak, or pico2wave
    const wavPath = path.join(tmpDir, "reply.wav");
    const candidates: Array<[string, string[]]> = [
      ["espeak-ng", ["-v", "zh", "-w", wavPath, "--", text]],
      ["espeak", ["-w", wavPath, "--", text]],
      ["pico2wave", ["-w", wavPath, text]],
    ];
    for (const [bin, args] of candidates) {
      try {
        await execFileAsync(bin, args, { timeout: 10_000 });
        if (fs.existsSync(wavPath) && fs.statSync(wavPath).size > 0) {
          const ogg = await convertToOggOpusIfPossible(wavPath, tmpDir);
          return ogg
            ? { buffer: ogg, mimeType: "audio/ogg; codecs=opus", provider: "local_os" }
            : { buffer: fs.readFileSync(wavPath), mimeType: "audio/wav", provider: "local_os" };
        }
      } catch {
        // Try next installed TTS binary
      }
    }
  } catch {
    // Silent fallback
  }
  return null;
}

async function tryFreeHttpTts(text: string): Promise<SynthesizedVoiceResult | null> {
  if (String(process.env.ENABLE_FREE_TTS_HTTP ?? "").trim().toLowerCase() !== "true") {
    return null;
  }
  const shortChunk = text.slice(0, 180);
  const url = `https://translate.googleapis.com/translate_tts?ie=UTF-8&client=tw-ob&tl=zh-CN&q=${encodeURIComponent(shortChunk)}`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  timer.unref?.();
  try {
    const res = await fetch(url, { signal: controller.signal });
    if (!res.ok) return null;
    const arr = await res.arrayBuffer();
    if (arr.byteLength === 0 || arr.byteLength > 2 * 1024 * 1024) return null;
    return {
      buffer: Buffer.from(arr),
      mimeType: "audio/mpeg",
      provider: "free_http",
    };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Generates a lightweight WhatsApp voice note using local OS TTS first (zero external calls),
 * optionally falling back to a free HTTP TTS endpoint when ENABLE_FREE_TTS_HTTP=true.
 * Always returns null on failure so callers silently degrade to text-only replies.
 */
export async function synthesizeVoiceReply(rawText: string): Promise<SynthesizedVoiceResult | null> {
  if (String(process.env.DISABLE_TTS ?? "").trim().toLowerCase() === "true") {
    return null;
  }
  const spoken = buildSpokenSummary(rawText);
  if (!spoken) return null;

  let tmpDir: string | null = null;
  try {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "uai-tts-"));
    const localResult = await tryLocalOsTts(spoken, tmpDir);
    if (localResult) return localResult;
    return await tryFreeHttpTts(spoken);
  } catch (err) {
    writeAppLog("WARN", "tts", `语音合成静默降级为纯文字: ${err instanceof Error ? err.message : String(err)}`);
    return null;
  } finally {
    if (tmpDir) {
      try {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      } catch {
        // Ignore cleanup failure
      }
    }
  }
}
