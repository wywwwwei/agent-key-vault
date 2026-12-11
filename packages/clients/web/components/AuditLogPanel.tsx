import React, { useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Download,
  FileCheck2,
  FlaskConical,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import type { AuditEntry, LedgerVerificationResult } from "@agent-key-vault/client-vaultd-api";
import { useI18n } from "../i18n";

interface AuditLogPanelProps {
  entries: AuditEntry[];
  totalCount: number;
  hasMore: boolean;
  auditError?: string | null;
  onRefresh: () => Promise<void>;
  onLoadMore: () => Promise<void>;
  onVerifyChain: () => Promise<LedgerVerificationResult>;
  onSimulateTamper: () => Promise<{
    tamperedSeq: number;
    verification: LedgerVerificationResult;
  }>;
}

export const AuditLogPanel: React.FC<AuditLogPanelProps> = ({
  entries,
  totalCount,
  hasMore,
  auditError,
  onRefresh,
  onLoadMore,
  onVerifyChain,
  onSimulateTamper,
}) => {
  const { t } = useI18n();
  const [filter, setFilter] = useState<"ALL" | "ALLOWED" | "DENIED" | "VAULT_MUTATION">("ALL");
  const [useUtc, setUseUtc] = useState(false);
  const [verifyReport, setVerifyReport] = useState<LedgerVerificationResult | null>(null);
  const [tamperReport, setTamperReport] = useState<{
    tamperedSeq: number;
    verification: LedgerVerificationResult;
  } | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [tampering, setTampering] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  const filtered = entries
    .filter((e) => (filter === "ALL" ? true : e.verdict === filter))
    .slice()
    .reverse();

  const handleRefresh = async () => {
    setRefreshing(true);
    setActionError(null);
    try {
      await onRefresh();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : t("audit.errRefresh"));
    } finally {
      setRefreshing(false);
    }
  };

  const handleLoadMore = async () => {
    setLoadingMore(true);
    setActionError(null);
    try {
      await onLoadMore();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : t("audit.errLoadMore"));
    } finally {
      setLoadingMore(false);
    }
  };

  const handleVerify = async () => {
    if (verifying) return;
    setVerifyReport(null);
    setTamperReport(null);
    setActionError(null);
    setVerifying(true);
    try {
      const res = await onVerifyChain();
      setVerifyReport(res);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : t("audit.errVerify"));
    } finally {
      setVerifying(false);
    }
  };

  const handleTamperTest = async () => {
    if (tampering) return;
    setVerifyReport(null);
    setTamperReport(null);
    setActionError(null);
    setTampering(true);
    try {
      const res = await onSimulateTamper();
      setTamperReport(res);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : t("audit.errTamper"));
    } finally {
      setTampering(false);
    }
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

  const formatTimestamp = (entry: AuditEntry) =>
    useUtc ? new Date(entry.timestampMs).toISOString() : new Date(entry.timestampMs).toLocaleString();

  return (
    <section className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base sm:text-lg font-semibold text-slate-100 flex items-center gap-2">
            <FileCheck2 className="w-5 h-5 text-emerald-400" />
            {t("audit.title")}
          </h2>
          <p className="text-xs sm:text-sm text-slate-400 mt-0.5">
            {t("audit.subtitle", {
              shown: entries.length,
              total: totalCount || entries.length,
            })}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            onClick={() => setUseUtc((u) => !u)}
            className="min-h-[38px] inline-flex items-center gap-1 text-xs font-medium px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-200 hover:border-slate-500"
            title={t("audit.timeSwitchTitle")}
          >
            <Clock className="w-3.5 h-3.5 text-slate-400" />
            {useUtc ? t("nav.utcLabel") : t("nav.localTimeLabel")}
          </button>

          <button
            type="button"
            onClick={() => void handleRefresh()}
            className="min-h-[38px] inline-flex items-center gap-1 text-xs font-medium px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-200 hover:border-slate-500"
            title={t("audit.refreshTitle")}
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? "animate-spin" : ""}`} />
            {t("audit.refreshBtn")}
          </button>

          <button
            type="button"
            disabled={verifying}
            onClick={() => void handleVerify()}
            className="min-h-[38px] inline-flex items-center gap-1 text-xs font-medium px-2.5 py-1.5 rounded-lg bg-emerald-500/15 border border-emerald-500/40 text-emerald-300 hover:bg-emerald-500/25 disabled:opacity-50"
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            {verifying ? t("audit.verifyPending") : t("audit.verifyBtn")}
          </button>

          <button
            type="button"
            disabled={tampering}
            onClick={() => void handleTamperTest()}
            className="min-h-[38px] inline-flex items-center gap-1 text-xs font-medium px-2.5 py-1.5 rounded-lg bg-amber-500/15 border border-amber-500/40 text-amber-300 hover:bg-amber-500/25 disabled:opacity-50"
          >
            <FlaskConical className="w-3.5 h-3.5" />
            {t("audit.tamperBtn")}
          </button>

          <button
            type="button"
            onClick={handleExportProof}
            disabled={entries.length === 0}
            className="min-h-[38px] inline-flex items-center gap-1 text-xs font-medium px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-200 hover:border-slate-500 disabled:opacity-50"
          >
            <Download className="w-3.5 h-3.5" />
            {t("audit.exportBtn")}
          </button>
        </div>
      </div>

      {(auditError || actionError) && (
        <div className="rounded-lg px-3.5 py-2.5 border bg-rose-500/10 border-rose-500/40 text-rose-200 text-xs sm:text-sm">
          {t("audit.actionErrorPrefix")} {actionError ?? auditError}
        </div>
      )}

      {verifyReport && (
        <div
          className={`rounded-lg px-3.5 py-2.5 border text-xs sm:text-sm flex items-start gap-2 ${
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
              <span>{t("audit.verifyPassed", { count: verifyReport.checkedCount })}</span>
            ) : (
              <span>{t("audit.verifyFailed", { reason: verifyReport.error ?? "unknown" })}</span>
            )}
          </div>
        </div>
      )}

      {tamperReport && (
        <div className="rounded-lg px-3.5 py-2.5 border bg-amber-500/10 border-amber-500/40 text-amber-200 text-xs sm:text-sm flex items-start gap-2">
          <ShieldAlert className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
          <div className="space-y-0.5">
            <div className="font-semibold">
              {t("audit.tamperTitle", { seq: tamperReport.tamperedSeq })}
            </div>
            <div>
              {t("audit.tamperCaughtPrefix")}{" "}
              <code className="text-rose-300">{tamperReport.verification.error}</code>{" "}
              {t("audit.tamperCaughtSuffix")}
            </div>
          </div>
        </div>
      )}

      {/* Filter pills */}
      <div className="flex flex-wrap gap-1.5">
        {(
          [
            { key: "ALL", label: t("audit.filterAll", { count: entries.length }) },
            {
              key: "ALLOWED",
              label: t("audit.filterAllowed", {
                count: entries.filter((e) => e.verdict === "ALLOWED").length,
              }),
            },
            {
              key: "DENIED",
              label: t("audit.filterDenied", {
                count: entries.filter((e) => e.verdict === "DENIED").length,
              }),
            },
            {
              key: "VAULT_MUTATION",
              label: t("audit.filterMutations", {
                count: entries.filter((e) => e.verdict === "VAULT_MUTATION").length,
              }),
            },
          ] as const
        ).map((tab) => (
          <button
            key={tab.key}
            type="button"
            onClick={() => setFilter(tab.key)}
            className={`min-h-[36px] text-xs px-3 py-1 rounded-md border transition-colors ${
              filter === tab.key
                ? "bg-slate-800 border-slate-600 text-slate-100"
                : "bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200"
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {filtered.length === 0 ? (
        <div className="rounded-xl border border-dashed border-slate-800 bg-slate-900/40 p-8 text-center text-xs sm:text-sm text-slate-400">
          {t("audit.emptyFilter")}
        </div>
      ) : (
        <div className="space-y-2.5 max-h-[68vh] overflow-y-auto pr-1">
          {filtered.map((entry) => (
            <div
              key={entry.seq}
              className={`rounded-xl border p-3.5 text-xs space-y-2 ${
                entry.verdict === "DENIED" || entry.phase === "UNKNOWN" || entry.phase === "FAILED"
                  ? "bg-rose-950/15 border-rose-500/35"
                  : entry.verdict === "ALLOWED"
                  ? "bg-slate-900/75 border-slate-800"
                  : "bg-slate-900/45 border-slate-800/80"
              }`}
            >
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="font-mono text-xs text-slate-400">#{entry.seq}</span>
                  <span
                    className={`font-mono text-[11px] px-2 py-0.5 rounded font-semibold ${
                      entry.verdict === "DENIED"
                        ? "bg-rose-500/20 text-rose-300 border border-rose-500/30"
                        : entry.verdict === "ALLOWED"
                        ? "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30"
                        : "bg-sky-500/15 text-sky-300 border border-sky-500/30"
                    }`}
                  >
                    {entry.phase ?? entry.verdict}
                    {entry.statusCode ? ` ${entry.statusCode}` : ""}
                  </span>
                  {entry.outcome && (
                    <span className="font-mono text-[11px] px-1.5 py-0.5 rounded bg-slate-950 border border-slate-800 text-slate-300">
                      {entry.outcome}
                    </span>
                  )}
                  {entry.sent === false && (
                    <span className="font-mono text-[11px] px-1.5 py-0.5 rounded bg-amber-500/10 border border-amber-500/30 text-amber-300">
                      {t("audit.notSentBadge")}
                    </span>
                  )}
                  <span className="font-mono text-xs text-slate-200">{entry.method}</span>
                  <span className="text-xs text-slate-400">
                    {entry.credentialName} ({entry.placeholder})
                  </span>
                </div>
                <span className="font-mono text-[11px] text-slate-400">
                  {formatTimestamp(entry)}
                </span>
              </div>

              <div className="font-mono text-xs text-sky-300/90 break-all">{entry.targetUrl}</div>

              {entry.denyReason && (
                <div className="text-xs text-rose-300 bg-rose-500/10 rounded px-2.5 py-1.5 border border-rose-500/20">
                  {t("audit.denyReasonPrefix")} {entry.denyReason}
                </div>
              )}

              <div className="flex flex-wrap items-center justify-between gap-2 pt-1.5 border-t border-slate-800/70 text-[11px] font-mono text-slate-400">
                <span className="flex flex-wrap gap-x-2">
                  <span>
                    {t("audit.actorLabel")} <span className="text-slate-200">{entry.actor}</span>
                  </span>
                  {entry.sessionId && (
                    <span>
                      {t("audit.sessionLabel")}{" "}
                      <span className="text-slate-300">{entry.sessionId}</span>
                    </span>
                  )}
                  <span>
                    {t("audit.providerLabel")}{" "}
                    <span className="text-slate-300">
                      {entry.effectiveProvider ?? entry.executionMode}
                    </span>
                  </span>
                  {entry.intentSeq !== undefined && (
                    <span>
                      {t("audit.intentLabel")}{" "}
                      <span className="text-slate-300">#{entry.intentSeq}</span>
                    </span>
                  )}
                </span>
                <span className="truncate max-w-full">
                  {t("audit.hashLabel")}{" "}
                  <span className="text-emerald-400/90">{entry.entryHash.slice(0, 14)}…</span> ·{" "}
                  {t("audit.sigLabel")}
                </span>
              </div>
            </div>
          ))}

          {hasMore && (
            <div className="pt-2 text-center">
              <button
                type="button"
                disabled={loadingMore}
                onClick={() => void handleLoadMore()}
                className="min-h-[40px] px-4 py-2 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-200 hover:border-emerald-500/40 disabled:opacity-50"
              >
                {loadingMore ? t("audit.loadingOlderBtn") : t("audit.loadOlderBtn")}
              </button>
            </div>
          )}
        </div>
      )}
    </section>
  );
};
