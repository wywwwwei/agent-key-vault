import React from "react";
import {
  Cpu,
  FileCheck2,
  KeyRound,
  ShieldCheck,
  Sparkles,
  Terminal,
} from "lucide-react";
import { EnclaveMode, T3nConnectionState } from "../core/types";

export type ActiveTab = "workbench" | "vault" | "audit";

interface TopBarProps {
  activeTab: ActiveTab;
  onSelectTab: (tab: ActiveTab) => void;
  enclaveMode: EnclaveMode;
  t3nState: T3nConnectionState;
  secretCount: number;
  auditCount: number;
  deniedCount: number;
  compact?: boolean;
  activeTabRepo?: string;
  onOpenT3nModal: () => void;
}

export const TopBar: React.FC<TopBarProps> = ({
  activeTab,
  onSelectTab,
  enclaveMode,
  t3nState,
  secretCount,
  auditCount,
  deniedCount,
  compact = false,
  activeTabRepo,
  onOpenT3nModal,
}) => {
  return (
    <header className="border-b border-slate-800/80 bg-slate-950/90 backdrop-blur sticky top-0 z-30">
      <div className="max-w-7xl mx-auto px-3 sm:px-5 py-2.5 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2.5">
          <div className="w-8 h-8 rounded-lg bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center text-emerald-400">
            <ShieldCheck className="w-4 h-4" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="font-semibold text-sm tracking-tight text-slate-100">
                T3 VaultGuard
              </span>
              <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700">
                {compact ? "EXT MV3" : "TEE WORKBENCH"}
              </span>
            </div>
            {!compact && (
              <p className="text-[11px] text-slate-400">
                Zero-Plaintext AI Credential Vault · Terminal 3 TEE Enclave Least-Privilege Proxy
              </p>
            )}
          </div>
        </div>

        <div className="flex items-center gap-2">
          {activeTabRepo && (
            <span
              className="hidden sm:inline-flex items-center gap-1 text-[11px] font-mono px-2 py-1 rounded-md bg-sky-500/10 text-sky-300 border border-sky-500/25"
              title="Detected repository from active browser tab"
            >
              <Terminal className="w-3 h-3" />
              {activeTabRepo}
            </span>
          )}

          <button
            type="button"
            onClick={onOpenT3nModal}
            className={`inline-flex items-center gap-1.5 text-xs px-2.5 py-1.5 rounded-lg border transition-colors ${
              enclaveMode === "t3n-live" && t3nState.connected
                ? "bg-emerald-500/15 border-emerald-500/40 text-emerald-300 hover:bg-emerald-500/25"
                : "bg-slate-900 border-slate-700 text-slate-300 hover:border-slate-500"
            }`}
          >
            <Cpu className="w-3.5 h-3.5 text-emerald-400" />
            <span className="font-medium">
              {enclaveMode === "t3n-live" && t3nState.connected
                ? `T3N ${t3nState.environment}`
                : "Local TEE Enclave"}
            </span>
            <span
              className={`w-1.5 h-1.5 rounded-full ${
                enclaveMode === "t3n-live" && t3nState.connected
                  ? "bg-emerald-400 animate-pulse"
                  : "bg-amber-400"
              }`}
            />
          </button>
        </div>
      </div>

      {/* Navigation tabs */}
      <div className="max-w-7xl mx-auto px-3 sm:px-5 pb-2 flex items-center gap-1.5 overflow-x-auto">
        <button
          type="button"
          onClick={() => onSelectTab("workbench")}
          className={`inline-flex items-center gap-1.5 text-xs px-3 py-1.5 rounded-md font-medium transition-colors whitespace-nowrap ${
            activeTab === "workbench"
              ? "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30"
              : "text-slate-400 hover:text-slate-200 hover:bg-slate-900 border border-transparent"
          }`}
        >
          <Sparkles className="w-3.5 h-3.5" />
          Agent Workbench
        </button>

        <button
          type="button"
          onClick={() => onSelectTab("vault")}
          className={`inline-flex items-center gap-1.5 text-xs px-3 py-1.5 rounded-md font-medium transition-colors whitespace-nowrap ${
            activeTab === "vault"
              ? "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30"
              : "text-slate-400 hover:text-slate-200 hover:bg-slate-900 border border-transparent"
          }`}
        >
          <KeyRound className="w-3.5 h-3.5" />
          TEE Vault
          <span className="text-[10px] font-mono px-1.5 py-0.2 rounded-full bg-slate-800 text-slate-300">
            {secretCount}
          </span>
        </button>

        <button
          type="button"
          onClick={() => onSelectTab("audit")}
          className={`inline-flex items-center gap-1.5 text-xs px-3 py-1.5 rounded-md font-medium transition-colors whitespace-nowrap ${
            activeTab === "audit"
              ? "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30"
              : "text-slate-400 hover:text-slate-200 hover:bg-slate-900 border border-transparent"
          }`}
        >
          <FileCheck2 className="w-3.5 h-3.5" />
          Immutable Audit Log
          <span className="text-[10px] font-mono px-1.5 py-0.2 rounded-full bg-slate-800 text-slate-300">
            {auditCount}
          </span>
          {deniedCount > 0 && (
            <span className="text-[10px] font-mono px-1.5 py-0.2 rounded-full bg-rose-500/20 text-rose-300 border border-rose-500/30">
              {deniedCount} Blocked
            </span>
          )}
        </button>
      </div>
    </header>
  );
};
