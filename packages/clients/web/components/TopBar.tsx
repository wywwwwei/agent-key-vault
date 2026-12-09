import React from "react";
import {
  Cloud,
  FileCheck2,
  HardDrive,
  KeyRound,
  Languages,
  Loader2,
  Lock,
  Server,
  Settings,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import type { AuthorityStatusView, VaultLockStatus } from "@agent-key-vault/client-vaultd-api";
import { UI_MESSAGES, type UiLocale } from "../i18n/messages";

export type ActiveTab = "vault" | "audit";

interface TopBarProps {
  activeTab: ActiveTab;
  onSelectTab: (tab: ActiveTab) => void;
  locale: UiLocale;
  onToggleLocale: () => void;
  backendStatus: AuthorityStatusView;
  lockStatus: VaultLockStatus;
  daemonConnected: boolean;
  locking?: boolean;
  defaultProfileId: string;
  secretCount: number;
  auditCount: number;
  deniedCount: number;
  onOpenProfilesModal: () => void;
  onOpenMcpModal: () => void;
  onOpenSecurityModal: () => void;
  onLockVault: () => void;
}

export const TopBar: React.FC<TopBarProps> = ({
  activeTab,
  onSelectTab,
  locale,
  onToggleLocale,
  backendStatus,
  lockStatus,
  daemonConnected,
  locking = false,
  defaultProfileId,
  secretCount,
  auditCount,
  deniedCount,
  onOpenProfilesModal,
  onOpenMcpModal,
  onOpenSecurityModal,
  onLockVault,
}) => {
  const t = UI_MESSAGES[locale];
  const isConnected = daemonConnected && backendStatus.connected;
  const isT3 = isConnected && backendStatus.kind === "t3-cloud";
  const isAttestedTee = isT3 && backendStatus.hardwareTeeAttested;

  // UI-P0-07: Never claim "TEE" unless hardware attestation was explicitly verified
  const providerPillLabel = !isConnected
    ? "Disconnected"
    : isAttestedTee
    ? "T3 Hardware TEE Verified"
    : isT3
    ? "T3 (Attestation not verified)"
    : `Default: ${defaultProfileId}`;

  return (
    <header className="border-b border-slate-800/80 bg-slate-950/90 backdrop-blur sticky top-0 z-30">
      <div className="max-w-[1600px] mx-auto px-4 sm:px-8 py-3 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3 min-w-0">
          <div className="w-10 h-10 rounded-xl bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center text-emerald-400 shrink-0">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="font-semibold text-base sm:text-lg tracking-tight text-slate-100">
                {t.appName}
              </span>
              <span className="text-xs font-mono px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">
                {t.badge}
              </span>
            </div>
            <p className="text-xs sm:text-sm text-slate-400 truncate max-w-2xl">
              {t.subtitle}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          <button
            type="button"
            onClick={onToggleLocale}
            aria-label="Toggle language"
            className="min-h-[40px] inline-flex items-center gap-1.5 text-xs px-2.5 py-1.5 rounded-lg border bg-slate-900 border-slate-700 text-slate-300 hover:border-slate-500 transition-colors"
          >
            <Languages className="w-3.5 h-3.5 text-slate-400" />
            <span>{t.langToggle}</span>
          </button>

          {daemonConnected && lockStatus.initialized && !lockStatus.locked && (
            <>
              <button
                type="button"
                disabled={locking}
                onClick={onOpenSecurityModal}
                className="min-h-[40px] inline-flex items-center gap-1.5 text-xs px-3 py-1.5 rounded-lg border bg-slate-900 border-slate-700 text-slate-200 hover:border-slate-500 transition-colors disabled:opacity-50"
                title="Change Master Password, Rotate DEK, Idle Auto-Lock"
              >
                <Settings className="w-3.5 h-3.5 text-slate-400" />
                <span>{t.btnKeys}</span>
              </button>

              <button
                type="button"
                disabled={locking}
                onClick={onLockVault}
                className="min-h-[40px] inline-flex items-center gap-1.5 text-xs px-3 py-1.5 rounded-lg border bg-slate-900 border-slate-700 text-amber-300 hover:border-amber-500/40 transition-colors disabled:opacity-60"
                title="Lock Vault and revoke active ExecutionPermits"
              >
                {locking ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Lock className="w-3.5 h-3.5" />
                )}
                <span>{locking ? t.btnLocking : t.btnLock}</span>
              </button>
            </>
          )}

          <button
            type="button"
            disabled={locking}
            onClick={onOpenMcpModal}
            className="min-h-[40px] inline-flex items-center gap-1.5 text-xs px-3 py-1.5 rounded-lg border bg-slate-900 border-slate-700 text-slate-200 hover:border-emerald-500/40 hover:text-emerald-300 transition-colors disabled:opacity-50"
          >
            <Terminal className="w-3.5 h-3.5 text-emerald-400" />
            <span>{t.btnMcp}</span>
          </button>

          <button
            type="button"
            disabled={locking}
            onClick={onOpenProfilesModal}
            title={backendStatus.subtitle}
            className={`min-h-[40px] inline-flex items-center gap-1.5 text-xs px-3 py-1.5 rounded-lg border transition-colors ${
              isAttestedTee
                ? "bg-sky-500/15 border-sky-500/40 text-sky-300 hover:bg-sky-500/25"
                : isT3
                ? "bg-amber-500/15 border-amber-500/40 text-amber-200 hover:bg-amber-500/25"
                : isConnected
                ? "bg-emerald-500/15 border-emerald-500/40 text-emerald-300 hover:bg-emerald-500/25"
                : "bg-slate-900 border-slate-700 text-slate-300 hover:border-slate-500"
            }`}
          >
            {isT3 ? (
              <Cloud className={`w-3.5 h-3.5 ${isAttestedTee ? "text-sky-400" : "text-amber-400"}`} />
            ) : isConnected ? (
              <HardDrive className="w-3.5 h-3.5 text-emerald-400" />
            ) : (
              <Server className="w-3.5 h-3.5 text-slate-400" />
            )}
            <span className="font-medium">{providerPillLabel}</span>
            <span
              className={`w-2 h-2 rounded-full ${
                isAttestedTee
                  ? "bg-sky-400 animate-pulse"
                  : isConnected
                  ? "bg-emerald-400"
                  : "bg-amber-400"
              }`}
            />
          </button>
        </div>
      </div>

      {daemonConnected && lockStatus.initialized && !lockStatus.locked && (
        <div
          role="tablist"
          aria-label="Control Plane views"
          className="max-w-[1600px] mx-auto px-4 sm:px-8 pb-3 pt-1 flex items-center gap-2.5 border-t border-slate-900/80 overflow-x-auto"
        >
          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "vault"}
            onClick={() => onSelectTab("vault")}
            className={`min-h-[42px] inline-flex items-center gap-2 text-sm px-3.5 py-2 rounded-lg font-medium transition-colors shrink-0 ${
              activeTab === "vault"
                ? "bg-emerald-500/15 text-emerald-300 border border-emerald-500/35"
                : "text-slate-400 hover:text-slate-200 hover:bg-slate-900 border border-transparent"
            }`}
          >
            <KeyRound className="w-4 h-4" />
            <span>{t.tabCredentials}</span>
            <span className="text-xs font-mono px-2 py-0.5 rounded-full bg-slate-800 text-slate-200">
              {secretCount}
            </span>
          </button>

          <button
            type="button"
            role="tab"
            aria-selected={activeTab === "audit"}
            onClick={() => onSelectTab("audit")}
            className={`min-h-[42px] inline-flex items-center gap-2 text-sm px-3.5 py-2 rounded-lg font-medium transition-colors shrink-0 ${
              activeTab === "audit"
                ? "bg-emerald-500/15 text-emerald-300 border border-emerald-500/35"
                : "text-slate-400 hover:text-slate-200 hover:bg-slate-900 border border-transparent"
            }`}
          >
            <FileCheck2 className="w-4 h-4" />
            <span>{t.tabAudit}</span>
            <span className="text-xs font-mono px-2 py-0.5 rounded-full bg-slate-800 text-slate-200">
              {auditCount}
            </span>
            {deniedCount > 0 && (
              <span className="text-xs font-mono px-2 py-0.5 rounded-full bg-rose-500/20 text-rose-300 border border-rose-500/30">
                {deniedCount} {t.blockedBadge}
              </span>
            )}
          </button>
        </div>
      )}
    </header>
  );
};
