import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export interface PublicUserIdentity {
  id: string;
  username: string;
  role: "user";
  createdAt: string;
  updatedAt: string;
}

interface StoredUserAccount {
  id: string;
  username: string;
  role: "user";
  passwordHash: string; // scrypt$<saltHex>$<hashHex>
  recoveryCodeHash: string; // sha256$<saltHex>$<hashHex>
  tokenVersion: number;
  createdAt: string;
  updatedAt: string;
}

export class AccountAuthError extends Error {
  statusCode: number;
  code: string;
  constructor(statusCode: number, code: string, message: string) {
    super(message);
    this.name = "AccountAuthError";
    this.statusCode = statusCode;
    this.code = code;
  }
}

const USERNAME_RE = /^[a-zA-Z0-9._@-]{3,48}$/;
const USER_ID_RE = /^usr_[a-f0-9]{24}$/;
const MIN_PASSWORD_LENGTH = 10;
const MAX_PASSWORD_LENGTH = 128;
const MAX_ACCOUNTS = 2000;
const DANGEROUS_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function getLocalDataRoot(): string {
  const configured = process.env.LOCAL_DATA_DIR?.trim();
  return configured ? path.resolve(configured) : path.resolve(process.cwd(), "data");
}

function getAccountsFilePath(): string {
  const root = getLocalDataRoot();
  fs.mkdirSync(root, { recursive: true, mode: 0o700 });
  const resolved = path.resolve(root, "accounts.json");
  if (!resolved.startsWith(root + path.sep)) {
    throw new AccountAuthError(500, "AUTH_STORAGE_ERROR", "账户存储路径配置异常。");
  }
  if (fs.existsSync(resolved)) {
    const st = fs.lstatSync(resolved);
    if (st.isSymbolicLink() || !st.isFile()) {
      throw new AccountAuthError(500, "AUTH_STORAGE_UNSAFE", "账户存储文件类型异常。");
    }
  }
  return resolved;
}

function scryptHashPassword(password: string, saltHex?: string): string {
  const salt = saltHex || crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 }).toString("hex");
  return `scrypt$${salt}$${derived}`;
}

function verifyScryptPassword(password: string, storedHash: string): boolean {
  const parts = String(storedHash || "").split("$");
  if (parts.length !== 3 || parts[0] !== "scrypt") return false;
  const [, saltHex, hashHex] = parts;
  if (!/^[a-f0-9]{32}$/.test(saltHex) || !/^[a-f0-9]{128}$/.test(hashHex)) return false;
  const computedHex = crypto
    .scryptSync(password, saltHex, 64, { N: 16384, r: 8, p: 1 })
    .toString("hex");
  const bufA = Buffer.from(computedHex, "hex");
  const bufB = Buffer.from(hashHex, "hex");
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}

function generateRecoveryCode(): { plaintext: string; hash: string } {
  const rawHex = crypto.randomBytes(16).toString("hex");
  const plaintext = `uai_rec_${rawHex}`;
  const salt = crypto.randomBytes(16).toString("hex");
  const digest = crypto.createHash("sha256").update(`${salt}:${plaintext}`, "utf-8").digest("hex");
  return { plaintext, hash: `sha256$${salt}$${digest}` };
}

function verifyRecoveryCode(code: string, storedHash: string): boolean {
  const parts = String(storedHash || "").split("$");
  if (parts.length !== 3 || parts[0] !== "sha256") return false;
  const [, salt, expectedHex] = parts;
  if (!/^[a-f0-9]{32}$/.test(salt) || !/^[a-f0-9]{64}$/.test(expectedHex)) return false;
  const candidateHex = crypto
    .createHash("sha256")
    .update(`${salt}:${code.trim()}`, "utf-8")
    .digest("hex");
  const bufA = Buffer.from(candidateHex, "hex");
  const bufB = Buffer.from(expectedHex, "hex");
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}

function normalizeUsername(raw: unknown): string {
  if (typeof raw !== "string") return "";
  const trimmed = raw.trim().toLowerCase();
  if (!USERNAME_RE.test(trimmed) || DANGEROUS_KEYS.has(trimmed)) return "";
  return trimmed;
}

function validatePassword(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new AccountAuthError(400, "INVALID_PASSWORD", "密码必须为字符串。");
  }
  if (raw.length < MIN_PASSWORD_LENGTH || raw.length > MAX_PASSWORD_LENGTH) {
    throw new AccountAuthError(
      400,
      "WEAK_PASSWORD",
      `密码长度必须为 ${MIN_PASSWORD_LENGTH}-${MAX_PASSWORD_LENGTH} 个字符。`
    );
  }
  return raw;
}

function loadAccounts(): StoredUserAccount[] {
  const filePath = getAccountsFilePath();
  if (!fs.existsSync(filePath)) return [];
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, "utf-8"));
    const list = Array.isArray(parsed?.accounts) ? parsed.accounts : [];
    const accounts: StoredUserAccount[] = [];
    for (const entry of list.slice(0, MAX_ACCOUNTS)) {
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) continue;
      const r = entry as Record<string, unknown>;
      const id = typeof r.id === "string" ? r.id.trim() : "";
      const username = normalizeUsername(r.username);
      if (!USER_ID_RE.test(id) || !username) continue;
      if (typeof r.passwordHash !== "string" || typeof r.recoveryCodeHash !== "string") continue;
      const tokenVersion = Number.isInteger(r.tokenVersion) && Number(r.tokenVersion) >= 1
        ? Number(r.tokenVersion)
        : 1;
      accounts.push({
        id,
        username,
        role: "user",
        passwordHash: r.passwordHash,
        recoveryCodeHash: r.recoveryCodeHash,
        tokenVersion,
        createdAt: typeof r.createdAt === "string" ? r.createdAt : new Date().toISOString(),
        updatedAt: typeof r.updatedAt === "string" ? r.updatedAt : new Date().toISOString(),
      });
    }
    return accounts;
  } catch {
    return [];
  }
}

function saveAccounts(accounts: StoredUserAccount[]): void {
  const filePath = getAccountsFilePath();
  const payload = JSON.stringify(
    { schemaVersion: 1, updatedAt: new Date().toISOString(), accounts },
    null,
    2
  );
  const tmpPath = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  fs.writeFileSync(tmpPath, payload, { encoding: "utf-8", mode: 0o600 });
  fs.renameSync(tmpPath, filePath);
}

export function toOwnerStorageId(userId: string): string {
  if (!USER_ID_RE.test(userId)) {
    throw new AccountAuthError(403, "INVALID_USER", "非法的认证用户编号。");
  }
  return `user-${userId}`;
}

export function registerUserAccount(params: {
  username: unknown;
  password: unknown;
}): {
  user: PublicUserIdentity;
  tokenVersion: number;
  recoveryCode: string;
} {
  const username = normalizeUsername(params.username);
  if (!username) {
    throw new AccountAuthError(
      400,
      "INVALID_USERNAME",
      "用户名需为 3-48 位字母、数字或 . _ @ - 字符。"
    );
  }
  const password = validatePassword(params.password);
  const accounts = loadAccounts();
  if (accounts.length >= MAX_ACCOUNTS) {
    throw new AccountAuthError(429, "ACCOUNT_LIMIT_REACHED", "当前本地账户数量已达上限。");
  }
  if (accounts.some((a) => a.username === username)) {
    throw new AccountAuthError(409, "USERNAME_EXISTS", "该用户名已被注册。");
  }

  const now = new Date().toISOString();
  const recovery = generateRecoveryCode();
  const created: StoredUserAccount = {
    id: `usr_${crypto.randomBytes(12).toString("hex")}`,
    username,
    role: "user", // Always least-privilege user; ignores any client-supplied role
    passwordHash: scryptHashPassword(password),
    recoveryCodeHash: recovery.hash,
    tokenVersion: 1,
    createdAt: now,
    updatedAt: now,
  };
  accounts.push(created);
  saveAccounts(accounts);

  return {
    user: {
      id: created.id,
      username: created.username,
      role: "user",
      createdAt: created.createdAt,
      updatedAt: created.updatedAt,
    },
    tokenVersion: created.tokenVersion,
    recoveryCode: recovery.plaintext,
  };
}

export function authenticateUserAccount(params: {
  username: unknown;
  password: unknown;
}): {
  user: PublicUserIdentity;
  tokenVersion: number;
} {
  const username = normalizeUsername(params.username);
  const password = typeof params.password === "string" ? params.password : "";
  if (!username || !password) {
    throw new AccountAuthError(401, "INVALID_CREDENTIALS", "用户名或密码错误。");
  }
  const accounts = loadAccounts();
  const found = accounts.find((a) => a.username === username);
  if (!found || !verifyScryptPassword(password, found.passwordHash)) {
    throw new AccountAuthError(401, "INVALID_CREDENTIALS", "用户名或密码错误。");
  }
  return {
    user: {
      id: found.id,
      username: found.username,
      role: "user",
      createdAt: found.createdAt,
      updatedAt: found.updatedAt,
    },
    tokenVersion: found.tokenVersion,
  };
}

export function recoverUserAccount(params: {
  username: unknown;
  recoveryCode: unknown;
  newPassword: unknown;
}): {
  user: PublicUserIdentity;
  tokenVersion: number;
  newRecoveryCode: string;
} {
  const username = normalizeUsername(params.username);
  const code = typeof params.recoveryCode === "string" ? params.recoveryCode.trim() : "";
  if (!username || !code) {
    throw new AccountAuthError(401, "INVALID_RECOVERY_CODE", "用户名或恢复密钥无效。");
  }
  const newPassword = validatePassword(params.newPassword);
  const accounts = loadAccounts();
  const idx = accounts.findIndex((a) => a.username === username);
  if (idx === -1 || !verifyRecoveryCode(code, accounts[idx].recoveryCodeHash)) {
    throw new AccountAuthError(401, "INVALID_RECOVERY_CODE", "用户名或恢复密钥无效。");
  }

  const nextRecovery = generateRecoveryCode();
  const updated: StoredUserAccount = {
    ...accounts[idx],
    passwordHash: scryptHashPassword(newPassword),
    recoveryCodeHash: nextRecovery.hash,
    tokenVersion: accounts[idx].tokenVersion + 1,
    updatedAt: new Date().toISOString(),
  };
  accounts[idx] = updated;
  saveAccounts(accounts);

  return {
    user: {
      id: updated.id,
      username: updated.username,
      role: "user",
      createdAt: updated.createdAt,
      updatedAt: updated.updatedAt,
    },
    tokenVersion: updated.tokenVersion,
    newRecoveryCode: nextRecovery.plaintext,
  };
}

export function revokeUserSessions(userId: string): boolean {
  if (!USER_ID_RE.test(userId)) return false;
  const accounts = loadAccounts();
  const idx = accounts.findIndex((a) => a.id === userId);
  if (idx === -1) return false;
  accounts[idx] = {
    ...accounts[idx],
    tokenVersion: accounts[idx].tokenVersion + 1,
    updatedAt: new Date().toISOString(),
  };
  saveAccounts(accounts);
  return true;
}

export function getVerifiedUserByTokenVersion(
  userId: string,
  tokenVersion: number
): PublicUserIdentity | null {
  if (!USER_ID_RE.test(userId) || !Number.isInteger(tokenVersion) || tokenVersion < 1) {
    return null;
  }
  const accounts = loadAccounts();
  const found = accounts.find((a) => a.id === userId);
  if (!found || found.tokenVersion !== tokenVersion) {
    return null;
  }
  return {
    id: found.id,
    username: found.username,
    role: "user",
    createdAt: found.createdAt,
    updatedAt: found.updatedAt,
  };
}
