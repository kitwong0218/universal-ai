import React, { useRef, useState } from "react";
import { AlertTriangle, CheckCircle2, Download, Edit2, HelpCircle, Plus, Search, Trash2, Upload, X } from "lucide-react";
import type { MemoryCategory, MemoryItem } from "../types/universal";
import { checkMemoryConflict } from "../services/memoryStore";

interface MemoryViewProps {
  memories: MemoryItem[];
  onAddMemory: (input: {
    title: string;
    category: MemoryCategory;
    content: string;
    tags: string[];
    authorized: boolean;
    verified?: boolean;
    confidence?: "verified" | "provisional" | "user_asserted";
  }) => void;
  onUpdateMemory: (id: string, patch: Partial<MemoryItem>) => void;
  onToggleAuthorized: (id: string, nextValue: boolean) => void;
  onDeleteMemory: (id: string) => void;
  onExportJson: () => string;
  onImportJson: (raw: string) => { added: number; skipped: number };
}

const CATEGORY_LABELS: Record<MemoryCategory, string> = {
  knowledge: "知识",
  project: "项目资料",
  progress: "任务进度",
};

export function MemoryView({
  memories,
  onAddMemory,
  onUpdateMemory,
  onToggleAuthorized,
  onDeleteMemory,
  onExportJson,
  onImportJson,
}: MemoryViewProps) {
  const [filterCategory, setFilterCategory] = useState<MemoryCategory | "all">("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [showForm, setShowForm] = useState(false);

  // Add form state
  const [title, setTitle] = useState("");
  const [category, setCategory] = useState<MemoryCategory>("knowledge");
  const [content, setContent] = useState("");
  const [tagsInput, setTagsInput] = useState("");
  const [authorized, setAuthorized] = useState(true);
  const [verified, setVerified] = useState(false);
  const [notice, setNotice] = useState("");

  // Edit state
  const [editingItem, setEditingItem] = useState<MemoryItem | null>(null);
  const [editTitle, setEditTitle] = useState("");
  const [editCategory, setEditCategory] = useState<MemoryCategory>("knowledge");
  const [editContent, setEditContent] = useState("");
  const [editTags, setEditTags] = useState("");
  const [editAuthorized, setEditAuthorized] = useState(false);
  const [editVerified, setEditVerified] = useState(false);

  const fileInputRef = useRef<HTMLInputElement>(null);

  const conflictCheck = checkMemoryConflict({ title, content, category }, memories);
  const editConflictCheck = editingItem
    ? checkMemoryConflict({ title: editTitle, content: editContent, category: editCategory }, memories, editingItem.id)
    : { hasDuplicate: false, hasConflict: false };

  const filtered = memories.filter((item) => {
    if (filterCategory !== "all" && item.category !== filterCategory) return false;
    const q = searchQuery.trim().toLowerCase();
    if (!q) return true;
    return (
      item.title.toLowerCase().includes(q) ||
      item.content.toLowerCase().includes(q) ||
      item.tags.some((t) => t.toLowerCase().includes(q))
    );
  });

  const authorizedCount = memories.filter((m) => m.authorized).length;

  const handleAdd = (e: React.FormEvent) => {
    e.preventDefault();
    if (!title.trim() || !content.trim()) return;
    onAddMemory({
      title: title.trim(),
      category,
      content: content.trim(),
      tags: tagsInput
        .split(/[,，\s]+/)
        .map((t) => t.trim())
        .filter(Boolean),
      authorized,
      verified,
      confidence: verified ? "verified" : "provisional",
    });
    setTitle("");
    setContent("");
    setTagsInput("");
    setAuthorized(true);
    setVerified(false);
    setShowForm(false);
    setNotice("已保存长期记忆条目。");
  };

  const handleStartEdit = (item: MemoryItem) => {
    setEditingItem(item);
    setEditTitle(item.title);
    setEditCategory(item.category);
    setEditContent(item.content);
    setEditTags(item.tags.join(", "));
    setEditAuthorized(item.authorized);
    setEditVerified(Boolean(item.verified));
  };

  const handleSaveEdit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!editingItem || !editTitle.trim() || !editContent.trim()) return;
    onUpdateMemory(editingItem.id, {
      title: editTitle.trim(),
      category: editCategory,
      content: editContent.trim(),
      tags: editTags
        .split(/[,，\s]+/)
        .map((t) => t.trim())
        .filter(Boolean),
      authorized: editAuthorized,
      verified: editVerified,
      confidence: editVerified ? "verified" : "provisional",
      conflictWarning: editConflictCheck.warning,
    });
    setEditingItem(null);
    setNotice(`已更新记忆 [${editTitle.trim()}]。`);
  };

  const handleExport = () => {
    const json = onExportJson();
    const blob = new Blob([json], { type: "application/json;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `universal-ai-memory-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    setNotice("已导出长期记忆 JSON 备份文件。");
  };

  const handleImportFile = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const res = onImportJson(text);
      setNotice(
        `已导入 ${res.added} 条记忆（默认设为未授权且待核验，需您审核开启），跳过 ${res.skipped} 条重复或无效项。`
      );
    } catch (err) {
      setNotice(
        err instanceof Error ? `导入失败：${err.message}` : "导入失败：请确认文件是合法的 JSON 备份。"
      );
    } finally {
      e.target.value = "";
    }
  };

  return (
    <div className="h-full overflow-y-auto px-4 lg:px-6 py-6">
      <div className="max-w-5xl mx-auto space-y-6">
        {/* Header Summary */}
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2 className="text-[20px] font-semibold text-slate-900 dark:text-zinc-100">长期记忆管理</h2>
            <p className="mt-1 text-[13px] text-slate-600 dark:text-zinc-400">
              仅「已授权」的记忆会在对话与任务规划中提供给 Agent 检索。当前共{" "}
              <span className="font-mono tabular-nums">{memories.length}</span> 条 · 已授权{" "}
              <span className="font-mono tabular-nums">{authorizedCount}</span> 条。系统会自动执行重复与事实冲突检测。
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleExport}
              className="h-9 inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-zinc-700 bg-white dark:bg-[#14171F] px-3 text-[13px] text-slate-700 dark:text-zinc-300 hover:text-slate-900 dark:text-zinc-100 transition-colors cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              导出
            </button>
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              className="h-9 inline-flex items-center gap-1.5 rounded-lg border border-slate-300 dark:border-zinc-700 bg-white dark:bg-[#14171F] px-3 text-[13px] text-slate-700 dark:text-zinc-300 hover:text-slate-900 dark:text-zinc-100 transition-colors cursor-pointer"
            >
              <Upload className="w-3.5 h-3.5" />
              导入
            </button>
            <input
              ref={fileInputRef}
              type="file"
              accept="application/json"
              className="hidden"
              onChange={handleImportFile}
            />
            <button
              type="button"
              onClick={() => setShowForm((v) => !v)}
              className="h-9 inline-flex items-center gap-1.5 rounded-lg bg-blue-600 dark:bg-blue-600 px-3.5 text-[13px] font-medium text-white hover:bg-blue-700 dark:hover:bg-blue-500 transition-colors cursor-pointer"
            >
              <Plus className="w-4 h-4" />
              新增记忆
            </button>
          </div>
        </div>

        {notice && (
          <div className="rounded-lg border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#14171F] px-4 py-2.5 text-[13px] text-slate-700 dark:text-zinc-300 flex items-center justify-between gap-2 shadow-xs">
            <span>{notice}</span>
            <button
              type="button"
              onClick={() => setNotice("")}
              className="text-[12px] text-slate-500 dark:text-zinc-400 hover:text-slate-900 dark:text-zinc-100 cursor-pointer"
            >
              关闭
            </button>
          </div>
        )}

        {/* Add Memory Form */}
        {showForm && (
          <form onSubmit={handleAdd} className="rounded-xl border border-slate-300 dark:border-zinc-700 bg-white dark:bg-[#14171F] p-5 space-y-4">
            <div className="flex items-center justify-between border-b border-slate-200 dark:border-zinc-800 pb-3">
              <h3 className="text-[16px] font-semibold text-slate-900 dark:text-zinc-100">新增长期记忆</h3>
              <button
                type="button"
                onClick={() => setShowForm(false)}
                className="text-slate-500 dark:text-zinc-400 hover:text-slate-900 dark:text-zinc-100 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {conflictCheck.warning && (
              <div className="rounded-lg border border-amber-200 dark:border-amber-800/60 bg-amber-50 dark:bg-amber-950/30 p-3 text-[13px] text-amber-800 dark:text-amber-300 flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{conflictCheck.warning}</span>
              </div>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-[13px] font-medium text-slate-700 dark:text-zinc-300 mb-1">标题</label>
                <input
                  type="text"
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  placeholder="例如：量子纠错码距离与物理量子比特比率"
                  className="w-full h-9 rounded-lg border border-slate-300 dark:border-zinc-700 px-3 text-[13px] text-slate-900 dark:text-zinc-100 focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                  required
                />
              </div>
              <div>
                <label className="block text-[13px] font-medium text-slate-700 dark:text-zinc-300 mb-1">分类</label>
                <select
                  value={category}
                  onChange={(e) => setCategory(e.target.value as MemoryCategory)}
                  className="w-full h-9 rounded-lg border border-slate-300 dark:border-zinc-700 bg-white dark:bg-[#14171F] px-3 text-[13px] text-slate-900 dark:text-zinc-100 focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8] cursor-pointer"
                >
                  <option value="knowledge">知识（理论、事实、算法定义）</option>
                  <option value="project">项目资料（业务需求、架构规范）</option>
                  <option value="progress">任务进度（多阶段执行里程碑）</option>
                </select>
              </div>
            </div>

            <div>
              <label className="block text-[13px] font-medium text-slate-700 dark:text-zinc-300 mb-1">正文内容</label>
              <textarea
                value={content}
                onChange={(e) => setContent(e.target.value)}
                placeholder="详细记录经核实的知识点、结论或项目资料。不可将猜测当成事实写入。"
                rows={4}
                className="w-full rounded-lg border border-slate-300 dark:border-zinc-700 p-3 text-[13px] text-slate-900 dark:text-zinc-100 focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                required
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 items-center">
              <div>
                <label className="block text-[13px] font-medium text-slate-700 dark:text-zinc-300 mb-1">标签（用逗号或空格分隔）</label>
                <input
                  type="text"
                  value={tagsInput}
                  onChange={(e) => setTagsInput(e.target.value)}
                  placeholder="量子计算, 纠错, 物理比特"
                  className="w-full h-9 rounded-lg border border-slate-300 dark:border-zinc-700 px-3 text-[13px] text-slate-900 dark:text-zinc-100 focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                />
              </div>

              <div className="flex flex-col sm:flex-row gap-4 pt-4 sm:pt-0">
                <label className="inline-flex items-center gap-2 text-[13px] text-slate-700 dark:text-zinc-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={authorized}
                    onChange={(e) => setAuthorized(e.target.checked)}
                    className="rounded border-slate-300 dark:border-zinc-700 text-blue-700 dark:text-blue-400 focus:ring-[#1D4ED8]"
                  />
                  <span>立即授权 Agent 检索使用</span>
                </label>

                <label className="inline-flex items-center gap-2 text-[13px] text-slate-700 dark:text-zinc-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={verified}
                    onChange={(e) => setVerified(e.target.checked)}
                    className="rounded border-slate-300 dark:border-zinc-700 text-blue-700 dark:text-blue-400 focus:ring-[#1D4ED8]"
                  />
                  <span>已核验证据属实</span>
                </label>
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-2 border-t border-slate-200 dark:border-zinc-800">
              <button
                type="button"
                onClick={() => setShowForm(false)}
                className="h-9 px-4 rounded-lg border border-slate-300 dark:border-zinc-700 bg-white dark:bg-[#14171F] text-[13px] text-slate-600 dark:text-zinc-400 hover:text-slate-900 dark:text-zinc-100 transition-colors cursor-pointer"
              >
                取消
              </button>
              <button
                type="submit"
                className="h-9 px-4 rounded-lg bg-blue-600 dark:bg-blue-600 text-[13px] font-medium text-white hover:bg-blue-700 dark:hover:bg-blue-500 transition-colors cursor-pointer"
              >
                确认保存
              </button>
            </div>
          </form>
        )}

        {/* Edit Memory Modal/Form */}
        {editingItem && (
          <form onSubmit={handleSaveEdit} className="rounded-xl border border-blue-500 dark:border-blue-500/70 bg-white dark:bg-[#14171F] p-5 space-y-4 shadow-sm">
            <div className="flex items-center justify-between border-b border-slate-200 dark:border-zinc-800 pb-3">
              <div className="flex items-center gap-2">
                <Edit2 className="w-4 h-4 text-blue-700 dark:text-blue-400" />
                <h3 className="text-[16px] font-semibold text-slate-900 dark:text-zinc-100">编辑长期记忆</h3>
              </div>
              <button
                type="button"
                onClick={() => setEditingItem(null)}
                className="text-slate-500 dark:text-zinc-400 hover:text-slate-900 dark:text-zinc-100 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            {editConflictCheck.warning && (
              <div className="rounded-lg border border-amber-200 dark:border-amber-800/60 bg-amber-50 dark:bg-amber-950/30 p-3 text-[13px] text-amber-800 dark:text-amber-300 flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{editConflictCheck.warning}</span>
              </div>
            )}

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-[13px] font-medium text-slate-700 dark:text-zinc-300 mb-1">标题</label>
                <input
                  type="text"
                  value={editTitle}
                  onChange={(e) => setEditTitle(e.target.value)}
                  className="w-full h-9 rounded-lg border border-slate-300 dark:border-zinc-700 px-3 text-[13px] text-slate-900 dark:text-zinc-100 focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                  required
                />
              </div>
              <div>
                <label className="block text-[13px] font-medium text-slate-700 dark:text-zinc-300 mb-1">分类</label>
                <select
                  value={editCategory}
                  onChange={(e) => setEditCategory(e.target.value as MemoryCategory)}
                  className="w-full h-9 rounded-lg border border-slate-300 dark:border-zinc-700 bg-white dark:bg-[#14171F] px-3 text-[13px] text-slate-900 dark:text-zinc-100 focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8] cursor-pointer"
                >
                  <option value="knowledge">知识（理论、事实、算法定义）</option>
                  <option value="project">项目资料（业务需求、架构规范）</option>
                  <option value="progress">任务进度（多阶段执行里程碑）</option>
                </select>
              </div>
            </div>

            <div>
              <label className="block text-[13px] font-medium text-slate-700 dark:text-zinc-300 mb-1">正文内容</label>
              <textarea
                value={editContent}
                onChange={(e) => setEditContent(e.target.value)}
                rows={4}
                className="w-full rounded-lg border border-slate-300 dark:border-zinc-700 p-3 text-[13px] text-slate-900 dark:text-zinc-100 focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                required
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 items-center">
              <div>
                <label className="block text-[13px] font-medium text-slate-700 dark:text-zinc-300 mb-1">标签</label>
                <input
                  type="text"
                  value={editTags}
                  onChange={(e) => setEditTags(e.target.value)}
                  className="w-full h-9 rounded-lg border border-slate-300 dark:border-zinc-700 px-3 text-[13px] text-slate-900 dark:text-zinc-100 focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
                />
              </div>

              <div className="flex flex-col sm:flex-row gap-4 pt-4 sm:pt-0">
                <label className="inline-flex items-center gap-2 text-[13px] text-slate-700 dark:text-zinc-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={editAuthorized}
                    onChange={(e) => setEditAuthorized(e.target.checked)}
                    className="rounded border-slate-300 dark:border-zinc-700 text-blue-700 dark:text-blue-400 focus:ring-[#1D4ED8]"
                  />
                  <span>授权 Agent 检索</span>
                </label>

                <label className="inline-flex items-center gap-2 text-[13px] text-slate-700 dark:text-zinc-300 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={editVerified}
                    onChange={(e) => setEditVerified(e.target.checked)}
                    className="rounded border-slate-300 dark:border-zinc-700 text-blue-700 dark:text-blue-400 focus:ring-[#1D4ED8]"
                  />
                  <span>已核验证据</span>
                </label>
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-2 border-t border-slate-200 dark:border-zinc-800">
              <button
                type="button"
                onClick={() => setEditingItem(null)}
                className="h-9 px-4 rounded-lg border border-slate-300 dark:border-zinc-700 bg-white dark:bg-[#14171F] text-[13px] text-slate-600 dark:text-zinc-400 hover:text-slate-900 dark:text-zinc-100 transition-colors cursor-pointer"
              >
                取消
              </button>
              <button
                type="submit"
                className="h-9 px-4 rounded-lg bg-blue-600 dark:bg-blue-600 text-[13px] font-medium text-white hover:bg-blue-700 dark:hover:bg-blue-500 transition-colors cursor-pointer"
              >
                保存修改
              </button>
            </div>
          </form>
        )}

        {/* Filter & Search Bar */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-1 p-1 bg-slate-200/60 dark:bg-zinc-900 rounded-lg">
            {(["all", "knowledge", "project", "progress"] as const).map((key) => (
              <button
                key={key}
                type="button"
                onClick={() => setFilterCategory(key)}
                className={`px-3 py-1.5 text-[12px] rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  filterCategory === key
                    ? "bg-white dark:bg-[#14171F] text-slate-900 dark:text-zinc-100 font-medium shadow-xs"
                    : "text-slate-600 dark:text-zinc-400 hover:text-slate-900 dark:text-zinc-100"
                }`}
              >
                {key === "all" ? "全部" : CATEGORY_LABELS[key]}
              </button>
            ))}
          </div>

          <div className="relative w-full sm:w-64">
            <Search className="w-4 h-4 text-slate-400 dark:text-zinc-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="搜索标题、正文或标签…"
              className="w-full h-9 rounded-lg border border-slate-300 dark:border-zinc-700 bg-white dark:bg-[#14171F] pl-9 pr-3 text-[13px] text-slate-900 dark:text-zinc-100 focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]/20 focus:border-[#1D4ED8]"
            />
          </div>
        </div>

        {/* Memory List */}
        {filtered.length === 0 ? (
          <div className="rounded-xl border border-dashed border-slate-300 dark:border-zinc-700 bg-white dark:bg-[#14171F] px-6 py-12 text-center">
            <p className="text-[15px] font-medium text-slate-900 dark:text-zinc-100">暂无符合条件的长期记忆</p>
            <p className="mt-1.5 text-[13px] text-slate-500 dark:text-zinc-400">
              您可以手动点击「新增记忆」，或在多 Agent 协同成果中点击「归档至长期记忆」。数据保存在当前环境 localStorage 中，防冲突与防循环已就绪。
            </p>
          </div>
        ) : (
          <div className="rounded-xl border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#14171F] divide-y divide-slate-200 dark:divide-zinc-800">
            {filtered.map((item) => (
              <div key={item.id} className="p-5 flex flex-col gap-2.5">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <div className="flex items-center gap-2 flex-wrap">
                      <h3 className="text-[15px] font-semibold text-slate-900 dark:text-zinc-100">{item.title}</h3>
                      {item.verified ? (
                        <span className="inline-flex items-center gap-1 rounded bg-emerald-100 dark:bg-emerald-950/40 px-2 py-0.5 text-[11px] font-medium text-emerald-700 dark:text-emerald-400">
                          <CheckCircle2 className="w-3 h-3" />
                          已核实事实
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 rounded bg-amber-100 dark:bg-amber-950/40 px-2 py-0.5 text-[11px] font-medium text-amber-700 dark:text-amber-400">
                          <HelpCircle className="w-3 h-3" />
                          待核验/临时
                        </span>
                      )}
                    </div>

                    <div className="mt-1.5 flex flex-wrap items-center gap-2 text-[12px] text-slate-500 dark:text-zinc-400">
                      <span>{CATEGORY_LABELS[item.category]}</span>
                      <span aria-hidden="true">·</span>
                      <span>{item.source === "agent_proposed" ? "智能体提议" : "人工/任务归档"}</span>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono tabular-nums">
                        {new Date(item.updatedAt).toLocaleDateString("zh-CN")}
                      </span>
                      {item.tags.length > 0 && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span>{item.tags.join(" / ")}</span>
                        </>
                      )}
                    </div>
                  </div>

                  <div className="flex items-center gap-3 shrink-0">
                    <label className="inline-flex items-center gap-1.5 text-[12px] cursor-pointer select-none whitespace-nowrap">
                      <input
                        type="checkbox"
                        checked={item.authorized}
                        onChange={(e) => onToggleAuthorized(item.id, e.target.checked)}
                        className="rounded border-slate-300 dark:border-zinc-700 text-blue-700 dark:text-blue-400 focus:ring-[#1D4ED8]"
                      />
                      <span className={item.authorized ? "text-emerald-700 dark:text-emerald-400 font-medium" : "text-slate-500 dark:text-zinc-400"}>
                        {item.authorized ? "已授权使用" : "未授权"}
                      </span>
                    </label>

                    <button
                      type="button"
                      onClick={() => handleStartEdit(item)}
                      className="p-1.5 text-slate-500 dark:text-zinc-400 hover:text-blue-700 dark:text-blue-400 transition-colors cursor-pointer"
                      title="编辑记忆"
                      aria-label="编辑记忆"
                    >
                      <Edit2 className="w-4 h-4" />
                    </button>

                    <button
                      type="button"
                      onClick={() => onDeleteMemory(item.id)}
                      className="p-1.5 text-slate-400 dark:text-zinc-500 hover:text-red-700 dark:text-red-400 transition-colors cursor-pointer"
                      title="删除记忆"
                      aria-label="删除记忆"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
                </div>

                {item.conflictWarning && (
                  <div className="rounded border border-amber-200 dark:border-amber-800/60 bg-amber-50 dark:bg-amber-950/30 px-3 py-1.5 text-[12px] text-amber-800 dark:text-amber-300 flex items-center gap-1.5">
                    <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                    <span>{item.conflictWarning}</span>
                  </div>
                )}

                <p className="text-[14px] leading-relaxed text-slate-700 dark:text-zinc-300 whitespace-pre-wrap break-words">
                  {item.content}
                </p>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
