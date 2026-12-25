import React, { useState } from "react";
import { KeyRound, LogOut, ShieldCheck, UserCheck, UserPlus, X } from "lucide-react";
import type { AuthenticatedUser } from "../types/universal";
import {
  loginAccountApi,
  logoutAccountApi,
  recoverAccountApi,
  registerAccountApi,
} from "../services/api";

interface AuthModalProps {
  open: boolean;
  onClose: () => void;
  currentUser: AuthenticatedUser | null;
  onAuthStateChanged: (user: AuthenticatedUser | null) => Promise<void>;
}

type AuthTab = "login" | "register" | "recover";

export function AuthModal({
  open,
  onClose,
  currentUser,
  onAuthStateChanged,
}: AuthModalProps) {
  const [tab, setTab] = useState<AuthTab>("login");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [recoveryCodeInput, setRecoveryCodeInput] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [claimAnonymousData, setClaimAnonymousData] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [issuedRecoveryCode, setIssuedRecoveryCode] = useState("");
  const [notice, setNotice] = useState("");

  if (!open) return null;

  const resetMessages = () => {
    setError("");
    setNotice("");
  };

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    resetMessages();
    setBusy(true);
    try {
      const res = await registerAccountApi({
        username: username.trim(),
        password,
        claimAnonymousData,
      });
      setIssuedRecoveryCode(res.recoveryCode);
      setPassword("");
      setNotice(
        `注册并登录成功！请妥善保存上方一次性恢复密钥（仅显示一次）。已迁移匿名会话 ${res.migratedCounts.migratedSessions} 条、记忆 ${res.migratedCounts.migratedMemories} 条、工具 ${res.migratedCounts.migratedTools} 条。`
      );
      await onAuthStateChanged(res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : "注册失败。");
    } finally {
      setBusy(false);
    }
  };

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    resetMessages();
    setBusy(true);
    try {
      const res = await loginAccountApi({
        username: username.trim(),
        password,
        claimAnonymousData,
      });
      setPassword("");
      setNotice(
        `登录成功！已切换到账户 @${res.user.username} 的独立长期记忆与历史会话空间。`
      );
      await onAuthStateChanged(res.user);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "登录失败。");
    } finally {
      setBusy(false);
    }
  };

  const handleRecover = async (e: React.FormEvent) => {
    e.preventDefault();
    resetMessages();
    setBusy(true);
    try {
      const res = await recoverAccountApi({
        username: username.trim(),
        recoveryCode: recoveryCodeInput.trim(),
        newPassword,
      });
      setIssuedRecoveryCode(res.newRecoveryCode);
      setRecoveryCodeInput("");
      setNewPassword("");
      setNotice(
        "账户恢复成功！旧会话令牌已全部作废，并已为您签发新的恢复密钥（请立即保存）。"
      );
      await onAuthStateChanged(res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : "账户恢复失败。");
    } finally {
      setBusy(false);
    }
  };

  const handleLogout = async () => {
    resetMessages();
    setBusy(true);
    try {
      await logoutAccountApi();
      setIssuedRecoveryCode("");
      await onAuthStateChanged(null);
      setNotice("已安全退出账户，当前回退为匿名浏览器会话模式。");
    } catch (err) {
      setError(err instanceof Error ? err.message : "退出登录失败。");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/60 backdrop-blur-xs">
      <div
        className="w-full max-w-md rounded-xl border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#14171F] shadow-xl overflow-hidden"
        role="dialog"
        aria-modal="true"
        aria-label="账户认证与会话恢复"
      >
        <div className="px-5 py-4 border-b border-slate-200 dark:border-zinc-800 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-blue-600 dark:text-blue-400" />
            <h2 className="text-[15px] font-semibold text-slate-900 dark:text-zinc-100">
              账户身份认证与会话恢复
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1 rounded text-slate-500 dark:text-zinc-400 hover:text-slate-900 dark:hover:text-zinc-100 cursor-pointer"
            aria-label="关闭弹窗"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 space-y-4">
          {/* Current Auth Status Banner */}
          <div className="rounded-lg border border-slate-200 dark:border-zinc-800 bg-slate-50 dark:bg-[#0D1117] px-3.5 py-2.5 text-[12px]">
            {currentUser ? (
              <div className="flex items-center justify-between gap-2">
                <div>
                  <div className="font-medium text-emerald-700 dark:text-emerald-400 flex items-center gap-1.5">
                    <UserCheck className="w-3.5 h-3.5" />
                    已认证账户：@{currentUser.username}
                  </div>
                  <div className="text-slate-500 dark:text-zinc-400 mt-0.5">
                    长期记忆、历史会话与外部工具已绑定当前个人账户。
                  </div>
                </div>
                <button
                  type="button"
                  onClick={handleLogout}
                  disabled={busy}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md border border-slate-300 dark:border-zinc-700 bg-white dark:bg-[#14171F] text-slate-700 dark:text-zinc-200 hover:text-red-600 dark:hover:text-red-400 cursor-pointer shrink-0"
                >
                  <LogOut className="w-3.5 h-3.5" />
                  退出
                </button>
              </div>
            ) : (
              <div>
                <div className="font-medium text-amber-700 dark:text-amber-400">
                  当前为匿名浏览器会话（anonymous_hmac_session）
                </div>
                <div className="text-slate-500 dark:text-zinc-400 mt-0.5">
                  仅限当前浏览器会话隔离；注册或登录后可跨浏览器/换设备安全同步长期记忆。
                </div>
              </div>
            )}
          </div>

          {issuedRecoveryCode && (
            <div className="rounded-lg border border-emerald-300 dark:border-emerald-800 bg-emerald-50 dark:bg-emerald-950/30 p-3 text-[12px] space-y-1">
              <div className="font-semibold text-emerald-800 dark:text-emerald-300">
                请立即保存一次性账户恢复密钥（关闭后无法再次查看）：
              </div>
              <div className="font-mono break-all bg-white dark:bg-[#0D1117] px-2.5 py-1.5 rounded border border-emerald-200 dark:border-emerald-800 text-slate-900 dark:text-zinc-100 select-all">
                {issuedRecoveryCode}
              </div>
            </div>
          )}

          {notice && (
            <div className="rounded-lg border border-blue-200 dark:border-blue-900/60 bg-blue-50 dark:bg-blue-950/30 px-3 py-2 text-[12px] text-blue-800 dark:text-blue-300">
              {notice}
            </div>
          )}

          {error && (
            <div className="rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 px-3 py-2 text-[12px] text-red-700 dark:text-red-300">
              {error}
            </div>
          )}

          {!currentUser && (
            <>
              <div className="grid grid-cols-3 gap-1 p-1 rounded-lg bg-slate-100 dark:bg-zinc-900 text-[12px]">
                <button
                  type="button"
                  onClick={() => {
                    setTab("login");
                    resetMessages();
                  }}
                  className={`py-1.5 rounded-md font-medium transition-colors cursor-pointer ${
                    tab === "login"
                      ? "bg-white dark:bg-[#14171F] text-slate-900 dark:text-zinc-100 shadow-xs"
                      : "text-slate-600 dark:text-zinc-400"
                  }`}
                >
                  账户登录
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setTab("register");
                    resetMessages();
                  }}
                  className={`py-1.5 rounded-md font-medium transition-colors cursor-pointer ${
                    tab === "register"
                      ? "bg-white dark:bg-[#14171F] text-slate-900 dark:text-zinc-100 shadow-xs"
                      : "text-slate-600 dark:text-zinc-400"
                  }`}
                >
                  注册账户
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setTab("recover");
                    resetMessages();
                  }}
                  className={`py-1.5 rounded-md font-medium transition-colors cursor-pointer ${
                    tab === "recover"
                      ? "bg-white dark:bg-[#14171F] text-slate-900 dark:text-zinc-100 shadow-xs"
                      : "text-slate-600 dark:text-zinc-400"
                  }`}
                >
                  密钥恢复
                </button>
              </div>

              {tab === "login" && (
                <form onSubmit={handleLogin} className="space-y-3">
                  <div>
                    <label className="block text-[12px] font-medium text-slate-700 dark:text-zinc-300 mb-1">
                      用户名
                    </label>
                    <input
                      type="text"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      placeholder="3-48 位字母、数字或 . _ @ -"
                      className="w-full h-9 rounded-lg border border-slate-300 dark:border-zinc-700 bg-white dark:bg-[#0D1117] px-3 text-[13px] text-slate-900 dark:text-zinc-100"
                      required
                    />
                  </div>
                  <div>
                    <label className="block text-[12px] font-medium text-slate-700 dark:text-zinc-300 mb-1">
                      密码
                    </label>
                    <input
                      type="password"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="输入账户密码"
                      className="w-full h-9 rounded-lg border border-slate-300 dark:border-zinc-700 bg-white dark:bg-[#0D1117] px-3 text-[13px] text-slate-900 dark:text-zinc-100"
                      required
                    />
                  </div>
                  <label className="inline-flex items-center gap-2 text-[12px] text-slate-600 dark:text-zinc-400 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={claimAnonymousData}
                      onChange={(e) => setClaimAnonymousData(e.target.checked)}
                    />
                    <span>合并当前匿名浏览器的本地会话与记忆到我的账户</span>
                  </label>
                  <button
                    type="submit"
                    disabled={busy}
                    className="w-full h-9 inline-flex items-center justify-center gap-1.5 rounded-lg bg-blue-600 text-[13px] font-medium text-white hover:bg-blue-700 disabled:opacity-50 cursor-pointer"
                  >
                    <UserCheck className="w-4 h-4" />
                    {busy ? "验证中..." : "登录账户"}
                  </button>
                </form>
              )}

              {tab === "register" && (
                <form onSubmit={handleRegister} className="space-y-3">
                  <div>
                    <label className="block text-[12px] font-medium text-slate-700 dark:text-zinc-300 mb-1">
                      用户名
                    </label>
                    <input
                      type="text"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      placeholder="例如：kitwong"
                      className="w-full h-9 rounded-lg border border-slate-300 dark:border-zinc-700 bg-white dark:bg-[#0D1117] px-3 text-[13px] text-slate-900 dark:text-zinc-100"
                      required
                    />
                  </div>
                  <div>
                    <label className="block text-[12px] font-medium text-slate-700 dark:text-zinc-300 mb-1">
                      密码（至少 10 位）
                    </label>
                    <input
                      type="password"
                      minLength={10}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="至少 10 位高强度密码"
                      className="w-full h-9 rounded-lg border border-slate-300 dark:border-zinc-700 bg-white dark:bg-[#0D1117] px-3 text-[13px] text-slate-900 dark:text-zinc-100"
                      required
                    />
                  </div>
                  <label className="inline-flex items-center gap-2 text-[12px] text-slate-600 dark:text-zinc-400 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={claimAnonymousData}
                      onChange={(e) => setClaimAnonymousData(e.target.checked)}
                    />
                    <span>将当前匿名会话与记忆导入新账户</span>
                  </label>
                  <button
                    type="submit"
                    disabled={busy}
                    className="w-full h-9 inline-flex items-center justify-center gap-1.5 rounded-lg bg-blue-600 text-[13px] font-medium text-white hover:bg-blue-700 disabled:opacity-50 cursor-pointer"
                  >
                    <UserPlus className="w-4 h-4" />
                    {busy ? "创建中..." : "创建账户并生成恢复密钥"}
                  </button>
                </form>
              )}

              {tab === "recover" && (
                <form onSubmit={handleRecover} className="space-y-3">
                  <div>
                    <label className="block text-[12px] font-medium text-slate-700 dark:text-zinc-300 mb-1">
                      用户名
                    </label>
                    <input
                      type="text"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      placeholder="账户用户名"
                      className="w-full h-9 rounded-lg border border-slate-300 dark:border-zinc-700 bg-white dark:bg-[#0D1117] px-3 text-[13px] text-slate-900 dark:text-zinc-100"
                      required
                    />
                  </div>
                  <div>
                    <label className="block text-[12px] font-medium text-slate-700 dark:text-zinc-300 mb-1">
                      一次性恢复密钥
                    </label>
                    <input
                      type="text"
                      value={recoveryCodeInput}
                      onChange={(e) => setRecoveryCodeInput(e.target.value)}
                      placeholder="uai_rec_..."
                      className="w-full h-9 rounded-lg border border-slate-300 dark:border-zinc-700 bg-white dark:bg-[#0D1117] px-3 font-mono text-[12px] text-slate-900 dark:text-zinc-100"
                      required
                    />
                  </div>
                  <div>
                    <label className="block text-[12px] font-medium text-slate-700 dark:text-zinc-300 mb-1">
                      重置新密码（至少 10 位）
                    </label>
                    <input
                      type="password"
                      minLength={10}
                      value={newPassword}
                      onChange={(e) => setNewPassword(e.target.value)}
                      placeholder="设置新密码并使全部旧会话失效"
                      className="w-full h-9 rounded-lg border border-slate-300 dark:border-zinc-700 bg-white dark:bg-[#0D1117] px-3 text-[13px] text-slate-900 dark:text-zinc-100"
                      required
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={busy}
                    className="w-full h-9 inline-flex items-center justify-center gap-1.5 rounded-lg bg-blue-600 text-[13px] font-medium text-white hover:bg-blue-700 disabled:opacity-50 cursor-pointer"
                  >
                    <KeyRound className="w-4 h-4" />
                    {busy ? "恢复中..." : "验证恢复密钥并重设密码"}
                  </button>
                </form>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
