import React from "react";
import { AlertTriangle, CheckCircle2, Info, X } from "lucide-react";
import { useI18n } from "../i18n";

export interface ToastItem {
  id: string;
  tone: "success" | "error" | "info";
  message: string;
}

interface ToastRegionProps {
  toasts: ToastItem[];
  onDismiss: (id: string) => void;
}

export const ToastRegion: React.FC<ToastRegionProps> = ({ toasts, onDismiss }) => {
  const { t } = useI18n();
  if (toasts.length === 0) return null;

  return (
    <div
      aria-live="polite"
      aria-atomic="false"
      className="fixed bottom-4 right-4 z-50 flex flex-col gap-2 max-w-sm w-[calc(100vw-2rem)]"
    >
      {toasts.map((toast) => (
        <div
          key={toast.id}
          role="status"
          className={`rounded-xl border px-3.5 py-2.5 shadow-xl text-xs sm:text-sm flex items-start gap-2.5 backdrop-blur ${
            toast.tone === "success"
              ? "bg-slate-900/95 border-emerald-500/40 text-emerald-100"
              : toast.tone === "error"
              ? "bg-slate-900/95 border-rose-500/45 text-rose-100"
              : "bg-slate-900/95 border-sky-500/40 text-sky-100"
          }`}
        >
          {toast.tone === "success" ? (
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
          ) : toast.tone === "error" ? (
            <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
          ) : (
            <Info className="w-4 h-4 text-sky-400 shrink-0 mt-0.5" />
          )}
          <span className="flex-1 leading-snug">{toast.message}</span>
          <button
            type="button"
            aria-label={t("app.dismissToast")}
            onClick={() => onDismiss(toast.id)}
            className="text-slate-400 hover:text-slate-200 p-0.5 shrink-0"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      ))}
    </div>
  );
};
