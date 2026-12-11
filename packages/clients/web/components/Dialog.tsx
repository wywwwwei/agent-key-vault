import React, { useEffect, useId, useRef } from "react";
import { X } from "lucide-react";
import { useI18n } from "../i18n";

interface DialogProps {
  open: boolean;
  onClose: () => void;
  title: React.ReactNode;
  icon?: React.ReactNode;
  children: React.ReactNode;
  footer?: React.ReactNode;
  preventClose?: boolean;
  maxWidthClass?: string;
  onResetSensitiveState?: () => void;
}

const FOCUSABLE_SELECTOR =
  'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

export const Dialog: React.FC<DialogProps> = ({
  open,
  onClose,
  title,
  icon,
  children,
  footer,
  preventClose = false,
  maxWidthClass = "max-w-lg",
  onResetSensitiveState,
}) => {
  const { t } = useI18n();
  const titleId = useId();
  const containerRef = useRef<HTMLDivElement | null>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);
  const wasOpenRef = useRef(false);
  const resetRef = useRef(onResetSensitiveState);
  resetRef.current = onResetSensitiveState;
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const preventCloseRef = useRef(preventClose);
  preventCloseRef.current = preventClose;

  // CP03: Auto-focus and capture restore target ONLY on closed -> open transition
  useEffect(() => {
    if (!open) {
      if (wasOpenRef.current) {
        wasOpenRef.current = false;
        resetRef.current?.();
        if (previousFocusRef.current && typeof previousFocusRef.current.focus === "function") {
          previousFocusRef.current.focus();
          previousFocusRef.current = null;
        }
      }
      return;
    }

    if (!wasOpenRef.current) {
      wasOpenRef.current = true;
      previousFocusRef.current = document.activeElement as HTMLElement | null;

      const frame = requestAnimationFrame(() => {
        const root = containerRef.current;
        if (!root) return;
        const firstInput = root.querySelector<HTMLElement>(
          "input:not([disabled]), select:not([disabled]), textarea:not([disabled])"
        );
        const fallback = root.querySelector<HTMLElement>(FOCUSABLE_SELECTOR);
        (firstInput ?? fallback ?? root).focus();
      });

      const handleKeyDown = (e: KeyboardEvent) => {
        if (e.key === "Escape") {
          if (!preventCloseRef.current) {
            e.preventDefault();
            resetRef.current?.();
            onCloseRef.current();
          }
          return;
        }

        if (e.key === "Tab" && containerRef.current) {
          const focusables = Array.from(
            containerRef.current.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)
          ).filter((el) => el.offsetParent !== null || el === document.activeElement);
          if (focusables.length === 0) return;
          const first = focusables[0];
          const last = focusables[focusables.length - 1];
          if (e.shiftKey) {
            if (
              document.activeElement === first ||
              !containerRef.current.contains(document.activeElement)
            ) {
              e.preventDefault();
              last.focus();
            }
          } else if (
            document.activeElement === last ||
            !containerRef.current.contains(document.activeElement)
          ) {
            e.preventDefault();
            first.focus();
          }
        }
      };

      window.addEventListener("keydown", handleKeyDown);
      return () => {
        cancelAnimationFrame(frame);
        window.removeEventListener("keydown", handleKeyDown);
      };
    }
  }, [open]);

  // Ensure unmount also wipes sensitive state
  useEffect(() => {
    return () => {
      resetRef.current?.();
    };
  }, []);

  if (!open) return null;

  const handleCloseClick = () => {
    if (preventClose) return;
    resetRef.current?.();
    onClose();
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-2 sm:p-4"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget && !preventClose) {
          handleCloseClick();
        }
      }}
    >
      <div
        ref={containerRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        tabIndex={-1}
        className={`w-full ${maxWidthClass} max-h-[calc(100dvh-1rem)] sm:max-h-[calc(100dvh-2rem)] flex flex-col rounded-xl bg-slate-900 border border-slate-700/80 shadow-2xl overflow-hidden focus:outline-none`}
      >
        <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between shrink-0 bg-slate-900">
          <div className="flex items-center gap-2 min-w-0">
            {icon}
            <h3 id={titleId} className="text-sm sm:text-base font-semibold text-slate-100 truncate">
              {title}
            </h3>
          </div>
          <button
            type="button"
            disabled={preventClose}
            onClick={handleCloseClick}
            aria-label={t("app.closeDialog")}
            className="min-h-[44px] min-w-[44px] -mr-2 flex items-center justify-center text-slate-400 hover:text-slate-100 rounded-lg hover:bg-slate-800/70 transition-colors disabled:opacity-40"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-4 sm:p-5 overflow-y-auto flex-1 space-y-4 text-xs sm:text-sm">
          {children}
        </div>

        {footer && (
          <div className="px-4 py-3 border-t border-slate-800 bg-slate-900/95 shrink-0 flex items-center justify-end gap-2">
            {footer}
          </div>
        )}
      </div>
    </div>
  );
};
