import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const MAX_READ_BYTES = 128 * 1024;
const MAX_WRITE_BYTES = 512 * 1024;
const MAX_LIST_ENTRIES = 200;

export class WorkspaceSecurityError extends Error {
  code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "WorkspaceSecurityError";
    this.code = code;
  }
}

export function getWorkspaceRoot(): string {
  const configured = process.env.WORKSPACE_DIR?.trim();
  const root = configured
    ? path.resolve(configured)
    : path.resolve(process.cwd(), "workspace");
  fs.mkdirSync(root, { recursive: true, mode: 0o700 });
  return fs.realpathSync(root);
}

/**
 * Strictly validates that a relative path resolves strictly inside the workspace root.
 * Uses realpathSync to defeat symlink escapes, .. traversal, null bytes, and absolute paths.
 */
export function resolveSafeWorkspacePath(relativePath: string): string {
  if (typeof relativePath !== "string") {
    throw new WorkspaceSecurityError("INVALID_PATH", "文件路径必须为字符串。");
  }
  const raw = relativePath.trim();
  if (raw.includes("\0")) {
    throw new WorkspaceSecurityError("NULL_BYTE", "检测到非法空字符路径，已拦截。");
  }
  if (path.isAbsolute(raw) || /^[a-zA-Z]:[\\/]/.test(raw) || raw.startsWith("\\")) {
    throw new WorkspaceSecurityError(
      "ABSOLUTE_PATH_BLOCKED",
      "禁止访问绝对路径或系统盘目录，仅允许访问 ./workspace 内相对路径。"
    );
  }

  const realRoot = getWorkspaceRoot();
  const normalizedRel = raw === "" || raw === "." ? "." : path.normalize(raw);
  if (normalizedRel.startsWith("..") || normalizedRel.split(path.sep).includes("..")) {
    throw new WorkspaceSecurityError(
      "PATH_TRAVERSAL_BLOCKED",
      "检测到目录穿越（..），已拦截对工作区外的访问。"
    );
  }

  const candidate = path.resolve(realRoot, normalizedRel);
  if (candidate !== realRoot && !candidate.startsWith(realRoot + path.sep)) {
    throw new WorkspaceSecurityError(
      "PATH_OUTSIDE_WORKSPACE",
      "目标路径超出专属工作区边界，已拦截。"
    );
  }

  // If the target already exists, verify its canonical realpath stays inside workspace
  if (fs.existsSync(candidate)) {
    const lstat = fs.lstatSync(candidate);
    if (lstat.isSymbolicLink()) {
      const resolvedLink = fs.realpathSync(candidate);
      if (resolvedLink !== realRoot && !resolvedLink.startsWith(realRoot + path.sep)) {
        throw new WorkspaceSecurityError(
          "SYMLINK_ESCAPE_BLOCKED",
          "检测到指向工作区外的软链接，已拦截。"
        );
      }
      return resolvedLink;
    }
    const realTarget = fs.realpathSync(candidate);
    if (realTarget !== realRoot && !realTarget.startsWith(realRoot + path.sep)) {
      throw new WorkspaceSecurityError(
        "REALPATH_OUTSIDE_WORKSPACE",
        "解析后的真实路径超出专属工作区，已拦截。"
      );
    }
    return realTarget;
  }

  // Target doesn't exist yet: walk up to nearest existing ancestor and verify its realpath
  let ancestor = path.dirname(candidate);
  while (!fs.existsSync(ancestor) && ancestor !== path.dirname(ancestor)) {
    ancestor = path.dirname(ancestor);
  }
  if (fs.existsSync(ancestor)) {
    const realAncestor = fs.realpathSync(ancestor);
    if (realAncestor !== realRoot && !realAncestor.startsWith(realRoot + path.sep)) {
      throw new WorkspaceSecurityError(
        "PARENT_OUTSIDE_WORKSPACE",
        "父目录真实路径超出专属工作区，已拦截。"
      );
    }
  }

  return candidate;
}

export interface WorkspaceEntry {
  name: string;
  relativePath: string;
  type: "file" | "directory";
  size: number;
  updatedAt: string;
}

export function listWorkspaceFiles(subPath = "."): {
  ok: boolean;
  root: string;
  entries: WorkspaceEntry[];
  truncated: boolean;
} {
  const realRoot = getWorkspaceRoot();
  const targetDir = resolveSafeWorkspacePath(subPath || ".");
  const stat = fs.statSync(targetDir);
  if (!stat.isDirectory()) {
    throw new WorkspaceSecurityError("NOT_A_DIRECTORY", "目标路径不是目录。");
  }

  const dirents = fs.readdirSync(targetDir, { withFileTypes: true });
  const entries: WorkspaceEntry[] = [];
  for (const d of dirents.slice(0, MAX_LIST_ENTRIES)) {
    const full = path.join(targetDir, d.name);
    try {
      const lstat = fs.lstatSync(full);
      if (lstat.isSymbolicLink()) {
        // Only show symlink if it resolves strictly inside workspace
        try {
          const r = fs.realpathSync(full);
          if (r !== realRoot && !r.startsWith(realRoot + path.sep)) continue;
        } catch {
          continue;
        }
      }
      const st = fs.statSync(full);
      entries.push({
        name: d.name,
        relativePath: path.relative(realRoot, full).split(path.sep).join("/"),
        type: st.isDirectory() ? "directory" : "file",
        size: st.isFile() ? st.size : 0,
        updatedAt: st.mtime.toISOString(),
      });
    } catch {
      // Skip unreadable entry safely
    }
  }

  entries.sort((a, b) => {
    if (a.type !== b.type) return a.type === "directory" ? -1 : 1;
    return a.name.localeCompare(b.name);
  });

  return {
    ok: true,
    root: "./workspace",
    entries,
    truncated: dirents.length > MAX_LIST_ENTRIES,
  };
}

export function readWorkspaceFile(relativePath: string): {
  ok: boolean;
  relativePath: string;
  content: string;
  truncated: boolean;
  size: number;
} {
  const realRoot = getWorkspaceRoot();
  const target = resolveSafeWorkspacePath(relativePath);
  if (!fs.existsSync(target)) {
    throw new WorkspaceSecurityError("FILE_NOT_FOUND", `工作区中未找到文件：${relativePath}`);
  }
  const st = fs.statSync(target);
  if (!st.isFile()) {
    throw new WorkspaceSecurityError("NOT_A_FILE", "目标路径不是普通文件。");
  }

  const buf = Buffer.alloc(Math.min(st.size, MAX_READ_BYTES));
  const fd = fs.openSync(target, "r");
  let bytesRead = 0;
  try {
    bytesRead = fs.readSync(fd, buf, 0, buf.length, 0);
  } finally {
    fs.closeSync(fd);
  }

  return {
    ok: true,
    relativePath: path.relative(realRoot, target).split(path.sep).join("/"),
    content: buf.subarray(0, bytesRead).toString("utf-8"),
    truncated: st.size > MAX_READ_BYTES,
    size: st.size,
  };
}

export function workspaceFileExists(relativePath: string): boolean {
  try {
    const target = resolveSafeWorkspacePath(relativePath);
    return fs.existsSync(target) && fs.statSync(target).isFile();
  } catch {
    return false;
  }
}

export function writeWorkspaceFile(
  relativePath: string,
  content: string
): {
  ok: boolean;
  relativePath: string;
  bytesWritten: number;
  overwritten: boolean;
} {
  const realRoot = getWorkspaceRoot();
  const target = resolveSafeWorkspacePath(relativePath);
  if (target === realRoot) {
    throw new WorkspaceSecurityError("INVALID_FILE_TARGET", "不能直接覆盖工作区根目录。");
  }

  const buf = Buffer.from(String(content ?? ""), "utf-8");
  if (buf.byteLength > MAX_WRITE_BYTES) {
    throw new WorkspaceSecurityError(
      "FILE_TOO_LARGE",
      `写入内容过大（${Math.ceil(buf.byteLength / 1024)}KB），单文件上限 512KB。`
    );
  }

  const overwritten = fs.existsSync(target);
  fs.mkdirSync(path.dirname(target), { recursive: true, mode: 0o700 });
  const tmpPath = `${target}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  try {
    fs.writeFileSync(tmpPath, buf, { mode: 0o600 });
    fs.renameSync(tmpPath, target);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // Ignore cleanup failure
    }
    throw err;
  }

  return {
    ok: true,
    relativePath: path.relative(realRoot, target).split(path.sep).join("/"),
    bytesWritten: buf.byteLength,
    overwritten,
  };
}

export function saveBinaryToWorkspace(
  relativePath: string,
  data: Buffer
): { ok: boolean; relativePath: string; bytesWritten: number } {
  const MAX_BINARY_BYTES = 10 * 1024 * 1024;
  if (data.byteLength > MAX_BINARY_BYTES) {
    throw new WorkspaceSecurityError("FILE_TOO_LARGE", "附件体积超出 10MB 上限。");
  }
  const realRoot = getWorkspaceRoot();
  const target = resolveSafeWorkspacePath(relativePath);
  fs.mkdirSync(path.dirname(target), { recursive: true, mode: 0o700 });
  const tmpPath = `${target}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  try {
    fs.writeFileSync(tmpPath, data, { mode: 0o600 });
    fs.renameSync(tmpPath, target);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // Ignore
    }
    throw err;
  }
  return {
    ok: true,
    relativePath: path.relative(realRoot, target).split(path.sep).join("/"),
    bytesWritten: data.byteLength,
  };
}

export function deleteWorkspaceFile(relativePath: string): {
  ok: boolean;
  relativePath: string;
  deleted: boolean;
} {
  const realRoot = getWorkspaceRoot();
  const target = resolveSafeWorkspacePath(relativePath);
  if (target === realRoot) {
    throw new WorkspaceSecurityError("INVALID_FILE_TARGET", "禁止删除工作区根目录。");
  }
  if (!fs.existsSync(target)) {
    return {
      ok: true,
      relativePath: path.relative(realRoot, target).split(path.sep).join("/"),
      deleted: false,
    };
  }
  const st = fs.lstatSync(target);
  if (st.isDirectory()) {
    throw new WorkspaceSecurityError("DIR_DELETE_BLOCKED", "仅允许删除单个文件，不支持递归删除目录。");
  }
  fs.unlinkSync(target);
  return {
    ok: true,
    relativePath: path.relative(realRoot, target).split(path.sep).join("/"),
    deleted: true,
  };
}

/**
 * Deletes inbox attachments older than maxAgeDays (default 30) strictly inside ./workspace/inbox/.
 * Skips symlinks and directories safely.
 */
export function cleanupOldInboxFiles(
  maxAgeDays = 30,
  nowMs: number = Date.now()
): { removed: number; checked: number } {
  const safeDays = Math.max(1, Math.min(3650, Math.floor(maxAgeDays)));
  const maxAgeMs = safeDays * 24 * 60 * 60 * 1000;
  let removed = 0;
  let checked = 0;

  try {
    const inboxDir = resolveSafeWorkspacePath("inbox");
    if (!fs.existsSync(inboxDir)) return { removed: 0, checked: 0 };
    const stDir = fs.lstatSync(inboxDir);
    if (stDir.isSymbolicLink() || !stDir.isDirectory()) return { removed: 0, checked: 0 };

    for (const name of fs.readdirSync(inboxDir)) {
      const full = path.join(inboxDir, name);
      checked += 1;
      try {
        const st = fs.lstatSync(full);
        if (st.isSymbolicLink() || !st.isFile()) continue;
        if (nowMs - st.mtimeMs > maxAgeMs) {
          fs.unlinkSync(full);
          removed += 1;
        }
      } catch {
        // Ignore single entry failure
      }
    }
  } catch {
    // Ignore missing/unreadable inbox
  }

  return { removed, checked };
}

