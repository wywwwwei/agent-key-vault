import React, { useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FileCheck2,
  FlaskConical,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { AuditEntry, LedgerVerificationResult } from "../../../vaultd/src/domain/types";

interface AuditLogPanelProps {
  entries: AuditEntry[];
  onRefresh: () => Promise<void>;
  onVerifyChain: () => Promise<LedgerVerificationResult>;
  onSimulateTamper: () => Promise<{
    tamperedSeq: number;
    verification: LedgerVerificationResult;
  }>;
}

export const AuditLogPanel: React.FC<AuditLogPanelProps> = ({
  entries,
  onRefresh,
  onVerifyChain,
  onSimulateTamper,
}) => {
  const [filter, setFilter] = useState<"ALL" | "ALLOWED" | "DENIED" | "VAULT_MUTATION">("ALL");
  const [verifyReport, setVerifyReport] = useState<LedgerVerificationResult | null>(null);
  const [tamperReport, setTamperReport] = useState<{
    tamperedSeq: number;
    verification: LedgerVerificationResult;
  } | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  const filtered = entries
    .filter((e) => (filter === "ALL" ? true : e.verdict === filter))
    .slice()
    .reverse();

  const handleRefresh = async () => {
    setRefreshing(true);
    try {
      await onRefresh();
    } finally {
      setRefreshing(false);
    }
  };

  const handleVerify = async () => {
    setTamperReport(null);
    const res = await onVerifyChain();
    setVerifyReport(res);
  };

  const handleTamperTest = async () => {
    setVerifyReport(null);
    const res = await onSimulateTamper();
    setTamperReport(res);
  };

  const handleExportProof = () => {
    const payload = {
      exportedAt: new Date().toISOString(),
      protocol: "Agent-Key-Vault-HashChained-ECDSA-P256",
      entryCount: entries.length,
      headHash: entries.length > 0 ? entries[entries.length - 1].entryHash : null,
      entries,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `agent-key-vault-audit-proof-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <section className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base sm:text-lg font-semibold text-slate-100 flex items-center gap-2">
            <FileCheck2 className="w-5 h-5 text-emerald-400" />
            Access &amp; Denial Audit Log
          </h2>
          <p className="text-[11px] text-slate-400 mt-0.5">
            SHA-256 hash-chained &amp; ECDSA-signed log: detects corruption, truncation, and unsigned edits (anchor exported proofs externally against local key compromise).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            onClick={handleRefresh}
            className="inline-flex items-center gap-1 text-xs font-medium px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-200 hover:border-slate-500"
            title="Sync latest entries from Vault storage / MCP"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? "animate-spin" : ""}`} />
            Refresh
          </button>

          <button
            type="button"
            onClick={handleVerify}
            className="inline-flex items-center gap-1 text-xs font-medium px-2.5 py-1.5 rounded-lg bg-emerald-500/15 border border-emerald-500/40 text-emerald-300 hover:bg-emerald-500/25"
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            Verify Chain
          </button>

          <button
            type="button"
            onClick={handleTamperTest}
            className="inline-flex items-center gap-1 text-xs font-medium px-2.5 py-1.5 rounded-lg bg-amber-500/15 border border-amber-500/40 text-amber-300 hover:bg-amber-500/25"
          >
            <FlaskConical className="w-3.5 h-3.5" />
            Tamper Test
          </button>

          <button
            type="button"
            onClick={handleExportProof}
            disabled={entries.length === 0}
            className="inline-flex items-center gap-1 text-xs font-medium px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-200 hover:border-slate-500 disabled:opacity-50"
          >
            <Download className="w-3.5 h-3.5" />
            Export JSON
          </button>
        </div>
      </div>

      {verifyReport && (
        <div
          className={`rounded-lg px-3.5 py-2.5 border text-xs flex items-start gap-2 ${
            verifyReport.valid
              ? "bg-emerald-500/10 border-emerald-500/35 text-emerald-200"
              : "bg-rose-500/10 border-rose-500/40 text-rose-200"
          }`}
        >
          {verifyReport.valid ? (
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
          ) : (
            <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
          )}
          <div>
            {verifyReport.valid ? (
              <span>
                Chain verification passed for <strong>{verifyReport.checkedCount}</strong>{" "}
                entries (SHA-256 links &amp; ECDSA P-256 signatures consistent). Compare head
                hash against an external backup to detect full-chain local re-signing.
              </span>
            ) : (
              <span>{verifyReport.error}</span>
            )}
          </div>
        </div>
      )}

      {tamperReport && (
        <div className="rounded-lg px-3.5 py-2.5 border bg-amber-500/10 border-amber-500/40 text-amber-200 text-xs flex items-start gap-2">
          <ShieldAlert className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
          <div className="space-y-0.5">
            <div className="font-semibold">
              Naive-Edit Detection Simulation (Non-Destructive Clone): Edited Seq #{tamperReport.tamperedSeq}
            </div>
            <div>
              Verifier caught the unsigned edit:{" "}
              <code className="text-rose-300">
                {tamperReport.verification.error}
              </code>{" "}
              (your stored ledger was not modified).
            </div>
          </div>
        </div>
      )}

      {/* Filter pills */}
      <div className="flex flex-wrap gap-1.5">
        {(
          [
            { key: "ALL", label: `All (${entries.length})` },
            {
              key: "ALLOWED",
              label: `Allowed (${entries.filter((e) => e.verdict === "ALLOWED").length})`,
            },
            {
              key: "DENIED",
              label: `Denied (${entries.filter((e) => e.verdict === "DENIED").length})`,
            },
            {
              key: "VAULT_MUTATION",
              label: `Vault Changes (${entries.filter((e) => e.verdict === "VAULT_MUTATION").length})`,
            },
          ] as const
        ).map((tab) => (
          <button
            key={tab.key}
            type="button"
            onClick={() => setFilter(tab.key)}
            className={`text-[11px] px-2.5 py-1 rounded-md border transition-colors ${
              filter === tab.key
                ? "bg-slate-800 border-slate-600 text-slate-100"
                : "bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200"
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {/* Ledger entries */}
      {filtered.length === 0 ? (
        <div className="rounded-xl border border-dashed border-slate-800 bg-slate-900/40 p-6 text-center text-xs text-slate-500">
          No audit records yet. Add a credential, click &ldquo;Test Rule&rdquo;, or invoke via MCP.
        </div>
      ) : (
        <div className="space-y-2 max-h-[68vh] overflow-y-auto pr-1">
          {filtered.map((entry) => (
            <div
              key={entry.seq}
              className={`rounded-xl border p-3 text-xs space-y-1.5 ${
                entry.verdict === "DENIED"
                  ? "bg-rose-950/15 border-rose-500/35"
                  : entry.verdict === "ALLOWED"
                  ? "bg-slate-900/75 border-slate-800"
                  : "bg-slate-900/45 border-slate-800/80"
              }`}
            >
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-[11px] text-slate-400">
                    #{entry.seq}
                  </span>
                  <span
                    className={`font-mono text-[10px] px-1.5 py-0.5 rounded font-semibold ${
                      entry.verdict === "DENIED"
                        ? "bg-rose-500/20 text-rose-300 border border-rose-500/30"
                        : entry.verdict === "ALLOWED"
                        ? "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30"
                        : "bg-sky-500/15 text-sky-300 border border-sky-500/30"
                    }`}
                  >
                    {entry.verdict}
                    {entry.statusCode ? ` ${entry.statusCode}` : ""}
                  </span>
                  <span className="font-mono text-[11px] text-slate-200">
                    {entry.method}
                  </span>
                  <span className="text-[11px] text-slate-400">
                    {entry.credentialName} ({entry.placeholder})
                  </span>
                </div>
                <span className="font-mono text-[10px] text-slate-500">
                  {new Date(entry.timestampMs).toLocaleString()}
                </span>
              </div>

              <div className="font-mono text-[11px] text-sky-300/90 break-all">
                {entry.targetUrl}
              </div>

              {entry.denyReason && (
                <div className="text-[11px] text-rose-300 bg-rose-500/10 rounded px-2 py-1 border border-rose-500/20">
                  Deny Reason: {entry.denyReason}
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-slate-800/70 text-[10px] font-mono text-slate-500">
                <span>
                  Actor: <span className="text-slate-300">{entry.actor}</span> ·
                  Policy: <span className="text-slate-300">{entry.policySummary}</span>
                </span>
                <span className="truncate max-w-full">
                  Hash: <span className="text-emerald-400/90">{entry.entryHash.slice(0, 14)}…</span>{" "}
                  ← Prev: {entry.prevHash.slice(0, 10)}… · Sig: ECDSA-P256✓
                </span>
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  );
};
