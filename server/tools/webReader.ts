import type { Dispatcher } from "undici";
import { assertSafeExternalUrl } from "../security.ts";
import { callExternalApi, safeUndiciAgent } from "./externalApi.ts";

export interface WebArticleResult {
  ok: boolean;
  url: string;
  title: string;
  content: string;
  charCount: number;
  truncated: boolean;
  durationMs: number;
  error?: string;
}

const DEFAULT_MAX_CHARS = 12_000;
const HARD_MAX_CHARS = 20_000;

function decodeHtmlEntities(input: string): string {
  return input
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&#(\d+);/g, (_m, dec) => {
      const code = Number(dec);
      return Number.isFinite(code) && code > 0 && code < 0x110000 ? String.fromCodePoint(code) : "";
    })
    .replace(/&#x([0-9a-f]+);/gi, (_m, hex) => {
      const code = parseInt(hex, 16);
      return Number.isFinite(code) && code > 0 && code < 0x110000 ? String.fromCodePoint(code) : "";
    });
}

export function extractCleanArticleText(
  html: string,
  maxChars = DEFAULT_MAX_CHARS
): { title: string; content: string; truncated: boolean } {
  const safeMax = Math.max(500, Math.min(HARD_MAX_CHARS, Math.floor(maxChars)));
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch
    ? decodeHtmlEntities(titleMatch[1].replace(/<[^>]+>/g, "")).replace(/\s+/g, " ").trim().slice(0, 200)
    : "";

  // Prefer <article> or <main> content if clearly present and substantial
  let body = html;
  const articleMatch = html.match(/<article\b[^>]*>([\s\S]*?)<\/article>/i);
  const mainMatch = html.match(/<main\b[^>]*>([\s\S]*?)<\/main>/i);
  if (articleMatch && articleMatch[1].length > 300) {
    body = articleMatch[1];
  } else if (mainMatch && mainMatch[1].length > 300) {
    body = mainMatch[1];
  }

  // Strip noise blocks (scripts, styles, nav, header, footer, aside, ads, svg, forms)
  body = body
    .replace(/<!--[\s\S]*?-->/g, " ")
    .replace(/<(script|style|noscript|svg|canvas|iframe|nav|header|footer|aside|form|button|select)\b[^>]*>[\s\S]*?<\/\1>/gi, " ")
    .replace(/<(div|section)\b[^>]*(?:class|id)=["'][^"']*(?:ad-|ads|advert|banner|cookie|popup|sidebar|comment|share-bar|newsletter)[^"']*["'][^>]*>[\s\S]*?<\/\1>/gi, " ");

  // Convert structural breaks into newlines before stripping remaining tags
  body = body
    .replace(/<(br|hr)\s*\/?>/gi, "\n")
    .replace(/<\/(p|div|li|h[1-6]|tr|blockquote|section|article|pre)>/gi, "\n")
    .replace(/<[^>]+>/g, " ");

  const decoded = decodeHtmlEntities(body);
  const lines = decoded
    .split(/\r?\n/)
    .map((line) => line.replace(/[ \t\f\v]+/g, " ").trim())
    .filter((line) => line.length >= 2);

  const joined = lines.join("\n").replace(/\n{3,}/g, "\n\n").trim();
  if (joined.length > safeMax) {
    return {
      title,
      content: `${joined.slice(0, safeMax).trim()}\n\n...[正文已安全截断]`,
      truncated: true,
    };
  }
  return {
    title,
    content: joined,
    truncated: false,
  };
}

/**
 * Fetches a public web page strictly through assertSafeExternalUrl + safeUndiciAgent
 * (via callExternalApi), then strips HTML noise and extracts clean article text.
 */
export async function readWebpageArticle(
  rawUrl: string,
  options?: {
    maxChars?: number;
    signal?: AbortSignal;
    dispatcher?: Dispatcher;
  }
): Promise<WebArticleResult> {
  const start = Date.now();
  try {
    // Explicit pre-validation using shared SSRF gatekeeper
    const safeUrl = await assertSafeExternalUrl(rawUrl);

    // Fetch strictly through callExternalApi which pins safeUndiciAgent & validates redirects
    const apiRes = await callExternalApi(
      {
        url: safeUrl.toString(),
        method: "GET",
        headers: {
          Accept: "text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.5",
        },
        sideEffect: "read",
        allowAutoRetry: true,
      },
      options?.signal,
      options?.dispatcher ?? safeUndiciAgent
    );

    if (!apiRes.ok) {
      return {
        ok: false,
        url: apiRes.url || rawUrl,
        title: "",
        content: "",
        charCount: 0,
        truncated: false,
        durationMs: Date.now() - start,
        error: apiRes.error || `网页抓取失败（HTTP ${apiRes.status}）`,
      };
    }

    const rawText = typeof apiRes.data === "string" ? apiRes.data : JSON.stringify(apiRes.data);
    const isHtml =
      apiRes.contentType.includes("html") || /<(?:html|body|article|div|p)\b/i.test(rawText);

    if (!isHtml) {
      const maxChars = Math.max(500, Math.min(HARD_MAX_CHARS, options?.maxChars ?? DEFAULT_MAX_CHARS));
      const trimmed = rawText.trim();
      const truncated = trimmed.length > maxChars || apiRes.truncated;
      const content = truncated ? `${trimmed.slice(0, maxChars)}\n\n...[正文已安全截断]` : trimmed;
      return {
        ok: true,
        url: apiRes.url,
        title: "",
        content,
        charCount: content.length,
        truncated,
        durationMs: Date.now() - start,
      };
    }

    const extracted = extractCleanArticleText(rawText, options?.maxChars ?? DEFAULT_MAX_CHARS);
    return {
      ok: true,
      url: apiRes.url,
      title: extracted.title,
      content: extracted.content,
      charCount: extracted.content.length,
      truncated: extracted.truncated || apiRes.truncated,
      durationMs: Date.now() - start,
    };
  } catch (err) {
    return {
      ok: false,
      url: rawUrl,
      title: "",
      content: "",
      charCount: 0,
      truncated: false,
      durationMs: Date.now() - start,
      error: err instanceof Error ? err.message : String(err ?? "网页读取失败"),
    };
  }
}
