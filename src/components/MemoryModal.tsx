import React, { useEffect } from "react";
import { X } from "lucide-react";
import type { MemoryCategory, MemoryItem } from "../types/universal";
import { MemoryView } from "./MemoryView";

interface MemoryModalProps {
  open: boolean;
  onClose: () => void;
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

export function MemoryModal({ open, onClose, ...memoryProps }: MemoryModalProps) {
  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-3 sm:p-6"
      role="dialog"
      aria-modal="true"
      aria-label="长期记忆管理"
    >
      <div
        className="fixed inset-0 bg-slate-950/60 backdrop-blur-[2px]"
        onClick={onClose}
      />
      <div className="relative z-10 w-full max-w-5xl h-[86vh] flex flex-col rounded-2xl border border-slate-200 dark:border-zinc-800 bg-white dark:bg-[#11141C] overflow-hidden shadow-2xl">
        <div className="shrink-0 h-13 px-5 flex items-center justify-between border-b border-slate-200 dark:border-zinc-800 bg-slate-50 dark:bg-[#161922]">
          <div className="flex items-center gap-2 text-[14px] font-semibold text-slate-900 dark:text-zinc-100">
            <span>长期记忆管理</span>
            <span className="text-[12px] font-normal text-slate-500 dark:text-zinc-400">
              · 按 Esc 关闭
            </span>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-500 dark:text-zinc-400 hover:text-slate-900 dark:hover:text-zinc-100 hover:bg-slate-200/70 dark:hover:bg-zinc-800 transition-colors cursor-pointer"
            aria-label="关闭长期记忆弹窗"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
        <div className="flex-1 min-h-0 overflow-hidden">
          <MemoryView {...memoryProps} />
        </div>
      </div>
    </div>
  );
}
