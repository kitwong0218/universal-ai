import fs from "fs";
import path from "path";
import crypto from "crypto";
import { resolveSafeWorkspacePath, getWorkspaceRoot } from "./tools/workspaceFiles.ts";

export interface EvolutionLesson {
  id: string;
  title: string;
  lesson: string;
  tags: string[];
  createdAt: string;
}

export interface SkillPlaybookSummary {
  slug: string;
  title: string;
  description: string;
  relativePath: string;
  updatedAt: string;
}

const MAX_LESSONS = 200;
const MAX_SKILL_CONTENT_BYTES = 64 * 1024;
const SLUG_REGEX = /^[a-z0-9][a-z0-9_-]{1,62}$/;

function getDataDir(): string {
  const configured = process.env.LOCAL_DATA_DIR?.trim();
  return configured ? path.resolve(configured) : path.resolve(process.cwd(), "data");
}

function getLessonsFilePath(): string {
  return path.join(getDataDir(), "evolution_lessons.json");
}

function atomicWriteFile(filePath: string, content: string): void {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmpPath = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmpPath, content, { encoding: "utf8", mode: 0o600 });
  fs.renameSync(tmpPath, filePath);
}

export function sanitizeSkillSlug(raw: string): string {
  const trimmed = String(raw || "").trim().toLowerCase();
  if (!trimmed) {
    throw new Error("技能名称（slug）不能为空");
  }
  if (trimmed.includes("..") || trimmed.includes("/") || trimmed.includes("\\") || trimmed.includes("\0")) {
    throw new Error("技能名称包含非法路径字符");
  }
  const normalized = trimmed.replace(/[^a-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 62);
  if (!SLUG_REGEX.test(normalized)) {
    throw new Error("技能名称必须为 2-63 位字母、数字、连字符或下划线");
  }
  return normalized;
}

export function saveSkillPlaybook(params: {
  slug: string;
  title: string;
  description?: string;
  instructions: string;
}): SkillPlaybookSummary {
  const slug = sanitizeSkillSlug(params.slug);
  const title = String(params.title || slug).trim().slice(0, 120);
  const description = String(params.description || "").trim().slice(0, 300);
  const instructions = String(params.instructions || "").trim();

  if (!instructions) {
    throw new Error("技能操作手册内容不能为空");
  }

  const relativePath = path.posix.join("skills", slug, "SKILL.md");
  // Strict workspace sandbox boundary check (never writes to source code directories)
  const targetPath = resolveSafeWorkspacePath(relativePath);

  const markdown = [
    "---",
    `name: ${slug}`,
    `title: ${title.replace(/[\r\n]+/g, " ")}`,
    description ? `description: ${description.replace(/[\r\n]+/g, " ")}` : `description: ${title.replace(/[\r\n]+/g, " ")}`,
    `updated_at: ${new Date().toISOString()}`,
    "---",
    "",
    `# ${title}`,
    "",
    instructions,
    "",
  ].join("\n");

  if (Buffer.byteLength(markdown, "utf8") > MAX_SKILL_CONTENT_BYTES) {
    throw new Error("技能手册内容过大（上限 64KB）");
  }

  fs.mkdirSync(path.dirname(targetPath), { recursive: true, mode: 0o700 });
  atomicWriteFile(targetPath, markdown);

  return {
    slug,
    title,
    description: description || title,
    relativePath,
    updatedAt: new Date().toISOString(),
  };
}

function parseSkillMetadata(slug: string, content: string, updatedAt: string): SkillPlaybookSummary {
  let title = slug;
  let description = "";

  const fmMatch = content.match(/^---\s*\n([\s\S]*?)\n---/);
  if (fmMatch) {
    const lines = fmMatch[1].split("\n");
    for (const line of lines) {
      const idx = line.indexOf(":");
      if (idx === -1) continue;
      const key = line.slice(0, idx).trim().toLowerCase();
      const val = line.slice(idx + 1).trim();
      if (key === "title" && val) title = val;
      if (key === "description" && val) description = val;
    }
  } else {
    const h1 = content.match(/^#\s+(.+)$/m);
    if (h1) title = h1[1].trim();
  }

  return {
    slug,
    title: title.slice(0, 120),
    description: description.slice(0, 300),
    relativePath: path.posix.join("skills", slug, "SKILL.md"),
    updatedAt,
  };
}

export function listSkillPlaybooks(): SkillPlaybookSummary[] {
  const skillsDir = resolveSafeWorkspacePath("skills");
  if (!fs.existsSync(skillsDir)) {
    return [];
  }

  const rootReal = getWorkspaceRoot();
  const entries = fs.readdirSync(skillsDir, { withFileTypes: true });
  const results: SkillPlaybookSummary[] = [];

  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    if (!SLUG_REGEX.test(entry.name)) continue;

    try {
      const skillFile = resolveSafeWorkspacePath(path.posix.join("skills", entry.name, "SKILL.md"));
      if (!fs.existsSync(skillFile)) continue;
      if (!skillFile.startsWith(rootReal + path.sep)) continue;
      const stat = fs.statSync(skillFile);
      const content = fs.readFileSync(skillFile, "utf8").slice(0, MAX_SKILL_CONTENT_BYTES);
      results.push(parseSkillMetadata(entry.name, content, stat.mtime.toISOString()));
    } catch {
      // Skip invalid or symlink-escaping entries
    }
  }

  return results.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
}

export function readSkillPlaybookContent(slug: string): string | null {
  try {
    const safeSlug = sanitizeSkillSlug(slug);
    const skillFile = resolveSafeWorkspacePath(path.posix.join("skills", safeSlug, "SKILL.md"));
    if (!fs.existsSync(skillFile)) return null;
    return fs.readFileSync(skillFile, "utf8").slice(0, MAX_SKILL_CONTENT_BYTES);
  } catch {
    return null;
  }
}

export function listLessons(): EvolutionLesson[] {
  const filePath = getLessonsFilePath();
  if (!fs.existsSync(filePath)) return [];
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, "utf8"));
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter((item): item is EvolutionLesson => {
        return (
          item &&
          typeof item === "object" &&
          typeof item.id === "string" &&
          typeof item.title === "string" &&
          typeof item.lesson === "string"
        );
      })
      .map((item) => ({
        id: item.id,
        title: item.title,
        lesson: item.lesson,
        tags: Array.isArray(item.tags) ? item.tags.map((t) => String(t).slice(0, 32)) : [],
        createdAt: typeof item.createdAt === "string" ? item.createdAt : "",
      }));
  } catch {
    return [];
  }
}

export function recordLesson(params: {
  title: string;
  lesson: string;
  tags?: string[];
}): EvolutionLesson {
  const title = String(params.title || "").trim().slice(0, 120);
  const lesson = String(params.lesson || "").trim().slice(0, 1000);
  if (!title || !lesson) {
    throw new Error("经验教训的标题与内容不能为空");
  }

  const tags = Array.isArray(params.tags)
    ? params.tags
        .map((t) => String(t).trim().toLowerCase().slice(0, 32))
        .filter(Boolean)
        .slice(0, 8)
    : [];

  const existing = listLessons();
  const entry: EvolutionLesson = {
    id: `lsn_${crypto.randomBytes(5).toString("hex")}`,
    title,
    lesson,
    tags,
    createdAt: new Date().toISOString(),
  };

  existing.unshift(entry);
  const trimmed = existing.slice(0, MAX_LESSONS);
  atomicWriteFile(getLessonsFilePath(), JSON.stringify(trimmed, null, 2));
  return entry;
}

function tokenize(text: string): string[] {
  const lower = text.toLowerCase();
  const ascii = lower.match(/[a-z0-9_-]{2,}/g) ?? [];
  const cjk = lower.match(/[\u4e00-\u9fa5]{2,}/g) ?? [];
  const cjkBigrams: string[] = [];
  for (const seg of cjk) {
    if (seg.length <= 4) {
      cjkBigrams.push(seg);
    } else {
      for (let i = 0; i < seg.length - 1; i++) {
        cjkBigrams.push(seg.slice(i, i + 2));
      }
    }
  }
  return Array.from(new Set([...ascii, ...cjkBigrams])).slice(0, 40);
}

function scoreMatch(tokens: string[], haystack: string): number {
  const lower = haystack.toLowerCase();
  let score = 0;
  for (const tok of tokens) {
    if (tok && lower.includes(tok)) {
      score += 1;
    }
  }
  return score;
}

export function retrieveRelevantEvolutionContext(query: string, maxChars: number = 3500): string {
  const tokens = tokenize(query || "");
  if (tokens.length === 0) return "";

  const matchedSkills = listSkillPlaybooks()
    .map((s) => ({
      skill: s,
      score: scoreMatch(tokens, `${s.slug} ${s.title} ${s.description}`),
    }))
    .filter((x) => x.score > 0)
    .sort((a, b) => b.score - a.score)
    .slice(0, 2);

  const matchedLessons = listLessons()
    .map((l) => ({
      lesson: l,
      score: scoreMatch(tokens, `${l.title} ${l.lesson} ${l.tags.join(" ")}`),
    }))
    .filter((x) => x.score > 0)
    .sort((a, b) => b.score - a.score)
    .slice(0, 3);

  if (matchedSkills.length === 0 && matchedLessons.length === 0) {
    return "";
  }

  const sections: string[] = [];
  if (matchedSkills.length > 0) {
    sections.push("## 动态技能手册（来自工作区 ./workspace/skills/）");
    for (const { skill } of matchedSkills) {
      const content = readSkillPlaybookContent(skill.slug);
      if (content) {
        sections.push(`### 技能：${skill.title} (${skill.slug})\n${content.slice(0, 1400)}`);
      }
    }
  }

  if (matchedLessons.length > 0) {
    sections.push("## 历史避坑经验（来自反思账本）");
    for (const { lesson } of matchedLessons) {
      sections.push(`- **${lesson.title}**：${lesson.lesson}`);
    }
  }

  const joined = sections.join("\n\n");
  return joined.length > maxChars ? `${joined.slice(0, maxChars)}\n...（已截断）` : joined;
}

export function formatSkillsSummary(): string {
  const skills = listSkillPlaybooks();
  const lessons = listLessons();

  const skillLines =
    skills.length > 0
      ? skills.slice(0, 15).map((s) => `  - ${s.slug}: ${s.title}`).join("\n")
      : "  （暂无自定义技能手册）";

  const lessonLines =
    lessons.length > 0
      ? lessons.slice(0, 10).map((l) => `  - ${l.title}`).join("\n")
      : "  （暂无反思经验记录）";

  return [
    `🧠 自我进化知识库`,
    `技能手册（${skills.length} 项）：\n${skillLines}`,
    `历史经验（${lessons.length} 条）：\n${lessonLines}`,
    `说明：所有进化内容均安全保存在 ./workspace/skills/ 与 ./data/evolution_lessons.json，不会修改系统核心源码。`,
  ].join("\n\n");
}
