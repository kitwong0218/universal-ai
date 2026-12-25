import React, { useState } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { Prism as SyntaxHighlighter } from "react-syntax-highlighter";
import { oneDark, oneLight } from "react-syntax-highlighter/dist/esm/styles/prism";
import { Check, Copy, Play } from "lucide-react";

function isSafeLink(url?: string): boolean {
  if (!url) return false;
  try {
    const parsed = new URL(url, window.location.origin);
    return parsed.protocol === "https:" || parsed.protocol === "http:";
  } catch {
    return false;
  }
}

export interface CodeBlockPayload {
  code: string;
  language: string;
}

const RUNNABLE_LANGS = new Set(["js", "javascript", "ts", "typescript", "mjs", "cjs"]);

interface CodeBlockProps {
  language: string;
  code: string;
  theme?: "dark" | "light";
  onOpenInSandbox?: (payload: CodeBlockPayload) => void;
}

function CodeBlock({ language, code, theme = "dark", onOpenInSandbox }: CodeBlockProps) {
  const [copied, setCopied] = useState(false);
  const normalizedLang = (language || "text").toLowerCase();
  const isRunnable = RUNNABLE_LANGS.has(normalizedLang);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // Fallback copy via temporary textarea
      const ta = document.createElement("textarea");
      ta.value = code;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    }
  };

  return (
    <div className="my-4 overflow-hidden rounded-xl border border-slate-200 dark:border-zinc-800 bg-slate-50 dark:bg-[#14171F]">
      <div className="flex items-center justify-between gap-2 px-3.5 py-2 border-b border-slate-200 dark:border-zinc-800 bg-slate-100/80 dark:bg-[#1A1E28]">
        <span className="text-[12px] font-mono text-slate-600 dark:text-zinc-400 select-none">
          {language || "code"}
        </span>
        <div className="flex items-center gap-1.5 shrink-0">
          {isRunnable && onOpenInSandbox && (
            <button
              type="button"
              onClick={() => onOpenInSandbox({ code, language: normalizedLang })}
              className="inline-flex items-center gap-1 px-2 py-1 rounded-md text-[12px] font-medium text-blue-700 dark:text-blue-400 hover:bg-blue-50 dark:hover:bg-blue-500/10 transition-colors whitespace-nowrap cursor-pointer"
              title="发送到右侧沙箱终端并运行"
            >
              <Play className="w-3 h-3" />
              运行
            </button>
          )}
          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center gap-1 px-2 py-1 rounded-md text-[12px] font-medium text-slate-600 dark:text-zinc-300 hover:bg-slate-200/80 dark:hover:bg-zinc-700/60 transition-colors whitespace-nowrap cursor-pointer"
            aria-label="复制代码"
          >
            {copied ? (
              <>
                <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                <span className="text-emerald-700 dark:text-emerald-400">已复制</span>
              </>
            ) : (
              <>
                <Copy className="w-3.5 h-3.5" />
                <span>一键复制</span>
              </>
            )}
          </button>
        </div>
      </div>

      <div className="overflow-x-auto text-[13px] leading-relaxed">
        <SyntaxHighlighter
          language={normalizedLang === "text" ? "plaintext" : normalizedLang}
          style={theme === "dark" ? oneDark : oneLight}
          customStyle={{
            margin: 0,
            padding: "14px 16px",
            background: "transparent",
            fontSize: "13px",
            fontFamily: "var(--font-mono)",
          }}
          codeTagProps={{
            style: { fontFamily: "var(--font-mono)" },
          }}
          PreTag="div"
        >
          {code}
        </SyntaxHighlighter>
      </div>
    </div>
  );
}

interface MarkdownTextProps {
  content: string;
  theme?: "dark" | "light";
  onOpenInSandbox?: (payload: CodeBlockPayload) => void;
}

export function extractCodeBlocks(markdown: string): CodeBlockPayload[] {
  const regex = /```([^\n`]*)\n([\s\S]*?)```/g;
  const blocks: CodeBlockPayload[] = [];
  let match: RegExpExecArray | null;
  while ((match = regex.exec(markdown)) !== null) {
    const language = (match[1] || "text").trim();
    const code = (match[2] || "").replace(/\n$/, "");
    if (code.trim()) {
      blocks.push({ language, code });
    }
  }
  return blocks;
}

export function MarkdownText({ content, theme, onOpenInSandbox }: MarkdownTextProps) {
  const [detectedTheme, setDetectedTheme] = React.useState<"dark" | "light">(() =>
    typeof document !== "undefined" && document.documentElement.classList.contains("dark")
      ? "dark"
      : "light"
  );

  React.useEffect(() => {
    if (theme) return;
    const sync = () => {
      setDetectedTheme(document.documentElement.classList.contains("dark") ? "dark" : "light");
    };
    sync();
    const observer = new MutationObserver(sync);
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ["class"] });
    return () => observer.disconnect();
  }, [theme]);

  const activeTheme = theme ?? detectedTheme;

  return (
    <div className="markdown-body text-[15px] leading-[1.7] text-slate-800 dark:text-zinc-200 break-words">
      <ReactMarkdown
        remarkPlugins={[remarkGfm]}
        components={{
          h1: ({ children }) => (
            <h1 className="text-[20px] font-semibold tracking-tight text-slate-900 dark:text-zinc-100 mt-5 mb-2.5">
              {children}
            </h1>
          ),
          h2: ({ children }) => (
            <h2 className="text-[17px] font-semibold tracking-tight text-slate-900 dark:text-zinc-100 mt-5 mb-2">
              {children}
            </h2>
          ),
          h3: ({ children }) => (
            <h3 className="text-[15px] font-semibold text-slate-900 dark:text-zinc-100 mt-4 mb-1.5">
              {children}
            </h3>
          ),
          h4: ({ children }) => (
            <h4 className="text-[14px] font-semibold text-slate-800 dark:text-zinc-200 mt-3 mb-1">
              {children}
            </h4>
          ),
          p: ({ children }) => <p className="my-2.5 whitespace-pre-wrap">{children}</p>,
          ul: ({ children }) => (
            <ul className="my-2.5 pl-5 space-y-1.5 list-disc marker:text-slate-400 dark:marker:text-zinc-500">
              {children}
            </ul>
          ),
          ol: ({ children }) => (
            <ol className="my-2.5 pl-5 space-y-1.5 list-decimal marker:text-slate-500 dark:marker:text-zinc-400 tabular-nums">
              {children}
            </ol>
          ),
          li: ({ children }) => <li className="pl-0.5">{children}</li>,
          strong: ({ children }) => (
            <strong className="font-semibold text-slate-900 dark:text-zinc-50">{children}</strong>
          ),
          em: ({ children }) => <em className="italic text-slate-700 dark:text-zinc-300">{children}</em>,
          blockquote: ({ children }) => (
            <blockquote className="my-3 px-4 py-2.5 rounded-lg bg-slate-100 dark:bg-zinc-900 border border-slate-200 dark:border-zinc-800 text-[14px] text-slate-700 dark:text-zinc-300">
              {children}
            </blockquote>
          ),
          hr: () => <hr className="my-4 border-slate-200 dark:border-zinc-800" />,
          a: ({ href, children }) =>
            isSafeLink(href) ? (
              <a
                href={href}
                target="_blank"
                rel="noopener noreferrer"
                className="text-blue-600 dark:text-blue-400 underline underline-offset-2 hover:text-blue-700 dark:hover:text-blue-300"
              >
                {children}
              </a>
            ) : (
              <span>{children}</span>
            ),
          table: ({ children }) => (
            <div className="my-4 overflow-x-auto rounded-lg border border-slate-200 dark:border-zinc-800">
              <table className="w-full border-collapse text-[13px]">{children}</table>
            </div>
          ),
          thead: ({ children }) => (
            <thead className="bg-slate-100 dark:bg-[#1A1E28] text-slate-700 dark:text-zinc-200">
              {children}
            </thead>
          ),
          tbody: ({ children }) => (
            <tbody className="divide-y divide-slate-200 dark:divide-zinc-800">{children}</tbody>
          ),
          tr: ({ children }) => (
            <tr className="hover:bg-slate-50 dark:hover:bg-zinc-900/60 transition-colors">
              {children}
            </tr>
          ),
          th: ({ children }) => (
            <th className="px-3.5 py-2 text-left font-semibold whitespace-nowrap">{children}</th>
          ),
          td: ({ children }) => (
            <td className="px-3.5 py-2 align-top text-slate-700 dark:text-zinc-300">{children}</td>
          ),
          code: ({ className, children }) => {
            const match = /language-([^\s]+)/.exec(className || "");
            const rawText = String(children).replace(/\n$/, "");
            const isBlock = Boolean(match) || rawText.includes("\n");
            if (isBlock) {
              return (
                <CodeBlock
                  language={match?.[1] || "text"}
                  code={rawText}
                  theme={activeTheme}
                  onOpenInSandbox={onOpenInSandbox}
                />
              );
            }
            return (
              <code className="px-1.5 py-0.5 text-[13px] font-mono rounded-md bg-slate-100 dark:bg-zinc-800 text-slate-800 dark:text-zinc-100 border border-slate-200/80 dark:border-zinc-700/80">
                {children}
              </code>
            );
          },
          pre: ({ children }) => <>{children}</>,
        }}
      >
        {content}
      </ReactMarkdown>
    </div>
  );
}
