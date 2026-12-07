import React from "react";
import {
  Cloud,
  FileCheck2,
  Globe,
  HardDrive,
  KeyRound,
  Lock,
  Server,
  Settings,
  ShieldCheck,
  Terminal,
} from "lucide-react";
import { VaultLockStatus } from "../core/types";
import { VaultBackendStatus } from "../core/vaultBackend";

export type ActiveTab = "vault" | "audit";

interface TopBarProps {
  activeTab: ActiveTab;
  onSelectTab: (tab: ActiveTab) => void;
  backendStatus: VaultBackendStatus;
  lockStatus: VaultLockStatus;
  secretCount: number;
  auditCount: number;
  deniedCount: number;
  compact?: boolean;
  activeHost?: string;
  onOpenBackendModal: () => void;
  onOpenMcpModal: () => void;
  onOpenSecurityModal: () => void;
  onLockVault: () => void;
}

export const TopBar: React.FC<TopBarProps> = ({
  activeTab,
  onSelectTab,
  backendStatus,
  lockStatus,
  secretCount,
  auditCount,
  deniedCount,
  compact = false,
  activeHost,
  onOpenBackendModal,
  onOpenMcpModal,
  onOpenSecurityModal,
  onLockVault,
}) => {
  const isAttestedTee = backendStatus.hardwareTeeAttested && backendStatus.connected;
  const isT3Remote = backendStatus.kind === "t3-cloud" && backendStatus.connected;
  const isRemoteProxy = backendStatus.kind === "remote-proxy" && backendStatus.connected;

  return (
    <header className="border-b border-slate-800/80 bg-slate-950/90 backdrop-blur sticky top-0 z-30">
      <div className="max-w-[1600px] mx-auto px-5 sm:px-10 py-3.5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center text-emerald-400">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div>
            <div className="flex items-center gap-2.5">
              <span className="font-semibold text-base sm:text-lg tracking-tight text-slate-100">
                Agent Key Vault
              </span>
              <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">
                {compact ? "EXT MV3" : "CONTROL PLANE"}
              </span>
            </div>
            {!compact && (
              <p className="text-xs sm:text-sm text-slate-400">
                Placeholder-Based AI Credential Vault · Domain &amp; Method Guardrails · Hash-Chained Audit Log
              </p>
            )}
          </div>
        </div>

        <div className="flex items-center gap-2 flex-wrap">
          {activeHost && (
            <span
              className="hidden sm:inline-flex items-center gap-1 text-[11px] font-mono px-2 py-1 rounded-md bg-slate-900 text-slate-300 border border-slate-800"
              title="Active browser tab host"
            >
              <Globe className="w-3 h-3 text-sky-400" />
              {activeHost}
            </span>
          )}

          {lockStatus.initialized && !lockStatus.locked && (
            <>
              <button
                type="button"
                onClick={onOpenSecurityModal}
                className="inline-flex items-center gap-1 text-xs px-2.5 py-1.5 rounded-lg border bg-slate-900 border-slate-700 text-slate-200 hover:border-slate-500 transition-colors"
                title="Change Master Password, Rotate DEK, Idle Auto-Lock"
              >
                <Settings className="w-3.5 h-3.5 text-slate-400" />
                <span>Keys</span>
              </button>

              <button
                type="button"
                onClick={onLockVault}
                className="inline-flex items-center gap-1 text-xs px-2.5 py-1.5 rounded-lg border bg-slate-900 border-slate-700 text-amber-300 hover:border-amber-500/40 transition-colors"
                title="Lock Vault and clear in-memory DEK references"
              >
                <Lock className="w-3.5 h-3.5" />
                <span>Lock</span>
              </button>
            </>
          )}

          <button
            type="button"
            onClick={onOpenMcpModal}
            className="inline-flex items-center gap-1.5 text-xs px-2.5 py-1.5 rounded-lg border bg-slate-900 border-slate-700 text-slate-200 hover:border-emerald-500/40 hover:text-emerald-300 transition-colors"
          >
            <Terminal className="w-3.5 h-3.5 text-emerald-400" />
            <span>MCP Setup</span>
          </button>

          <button
            type="button"
            onClick={onOpenBackendModal}
            title={backendStatus.subtitle}
            className={`inline-flex items-center gap-1.5 text-xs px-2.5 py-1.5 rounded-lg border transition-colors ${
              isAttestedTee
                ? "bg-sky-500/15 border-sky-500/40 text-sky-300 hover:bg-sky-500/25"
                : isRemoteProxy
                ? "bg-violet-500/15 border-violet-500/40 text-violet-300 hover:bg-violet-500/25"
                : isT3Remote
                ? "bg-amber-500/15 border-amber-500/40 text-amber-300 hover:bg-amber-500/25"
                : "bg-slate-900 border-slate-700 text-slate-200 hover:border-slate-500"
            }`}
          >
            {isT3Remote ? (
              <Cloud className={`w-3.5 h-3.5 ${isAttestedTee ? "text-sky-400" : "text-amber-400"}`} />
            ) : isRemoteProxy ? (
              <Server className="w-3.5 h-3.5 text-violet-400" />
            ) : (
              <HardDrive className="w-3.5 h-3.5 text-emerald-400" />
            )}
            <span className="font-medium">{backendStatus.label}</span>
            <span
              className={`w-1.5 h-1.5 rounded-full ${
                isAttestedTee
                  ? "bg-sky-400 animate-pulse"
                  : isRemoteProxy
                  ? "bg-violet-400"
                  : isT3Remote
                  ? "bg-amber-400"
                  : "bg-emerald-400"
              }`}
            />
          </button>
        </div>
      </div>

      {/* Primary Page Tab Bar: Credentials & Domain Policies vs Access & Denial Audit Log */}
      {lockStatus.initialized && !lockStatus.locked && (
        <div className="max-w-[1600px] mx-auto px-5 sm:px-10 pb-3 pt-1 flex items-center gap-2.5 border-t border-slate-900/80">
          <button
            type="button"
            onClick={() => onSelectTab("vault")}
            className={`inline-flex items-center gap-2 text-sm px-3.5 py-2 rounded-lg font-medium transition-colors ${
              activeTab === "vault"
                ? "bg-emerald-500/15 text-emerald-300 border border-emerald-500/35"
                : "text-slate-400 hover:text-slate-200 hover:bg-slate-900 border border-transparent"
            }`}
          >
            <KeyRound className="w-4 h-4" />
            <span>{compact ? "Vault & Policies" : "Credentials & Domain Policies"}</span>
            <span className="text-xs font-mono px-2 py-0.5 rounded-full bg-slate-800 text-slate-200">
              {secretCount}
            </span>
          </button>

          <button
            type="button"
            onClick={() => onSelectTab("audit")}
            className={`inline-flex items-center gap-2 text-sm px-3.5 py-2 rounded-lg font-medium transition-colors ${
              activeTab === "audit"
                ? "bg-emerald-500/15 text-emerald-300 border border-emerald-500/35"
                : "text-slate-400 hover:text-slate-200 hover:bg-slate-900 border border-transparent"
            }`}
          >
            <FileCheck2 className="w-4 h-4" />
            <span>{compact ? "Audit Log" : "Access & Denial Audit Log"}</span>
            <span className="text-xs font-mono px-2 py-0.5 rounded-full bg-slate-800 text-slate-200">
              {auditCount}
            </span>
            {deniedCount > 0 && (
              <span className="text-xs font-mono px-2 py-0.5 rounded-full bg-rose-500/20 text-rose-300 border border-rose-500/30">
                {deniedCount} blocked
              </span>
            )}
          </button>
        </div>
      )}
    </header>
  );
};
