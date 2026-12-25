import type { ChatSession } from "../types/universal";

function sanitizeFilename(title: string): string {
  const cleaned = (title || "conversation")
    .trim()
    .replace(/[\\/:*?"<>|\u0000-\u001f]+/g, "-")
    .replace(/\s+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 48);
  return cleaned || "conversation";
}

export function formatSessionAsMarkdown(session: ChatSession): string {
  const lines: string[] = [
    `# ${session.title || "未命名对话"}`,
    "",
    `- 会话 ID：\`${session.id}\``,
    `- 默认智能体：${session.agentId}`,
    `- 创建时间：${new Date(session.createdAt).toLocaleString("zh-CN")}`,
    `- 更新时间：${new Date(session.updatedAt).toLocaleString("zh-CN")}`,
    "",
    "---",
    "",
  ];

  if (session.messages.length === 0) {
    lines.push("_（当前对话暂无消息内容）_", "");
    return lines.join("\n");
  }

  for (const msg of session.messages) {
    const timeStr = new Date(msg.timestamp).toLocaleString("zh-CN");
    if (msg.role === "user") {
      lines.push(`## 用户 · ${timeStr}`, "", msg.content, "", "---", "");
      continue;
    }

    const metaParts = [msg.error ? "执行异常" : msg.agentName || "主协调 Agent"];
    if (!msg.error && msg.model) metaParts.push(msg.model);
    if (typeof msg.durationMs === "number") metaParts.push(`${(msg.durationMs / 1000).toFixed(2)}s`);
    metaParts.push(timeStr);

    lines.push(`## ${metaParts.join(" · ")}`, "");

    if (msg.trace && msg.trace.length > 0) {
      lines.push("<details>", `<summary>思考过程与工具日志（${msg.trace.length} 步）</summary>`, "");
      for (const step of msg.trace) {
        const status = step.status === "error" ? "失败" : step.status === "pending" ? "待确认" : "完成";
        lines.push(`- **${step.label}**（${status}${typeof step.durationMs === "number" ? ` · ${step.durationMs}ms` : ""}）`);
        if (step.detail) {
          lines.push("  ```text", step.detail.trim(), "  ```");
        }
      }
      lines.push("", "</details>", "");
    }

    lines.push(msg.content, "");

    if (msg.citations && msg.citations.length > 0) {
      lines.push("### 来源引用", "");
      for (const cite of msg.citations) {
        lines.push(`- [${cite.title || cite.url}](${cite.url})`);
      }
      lines.push("");
    }

    lines.push("---", "");
  }

  return lines.join("\n");
}

export function downloadSessionAsMarkdown(session: ChatSession): void {
  const md = formatSessionAsMarkdown(session);
  const blob = new Blob([md], { type: "text/markdown;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const dateTag = new Date().toISOString().slice(0, 10);
  const a = document.createElement("a");
  a.href = url;
  a.download = `${sanitizeFilename(session.title)}-${dateTag}.md`;
  a.click();
  URL.revokeObjectURL(url);
}
