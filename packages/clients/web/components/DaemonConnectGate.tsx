import React, { useState } from "react";
import { HardDrive, KeyRound, Loader2, Server, ShieldCheck } from "lucide-react";
import { useI18n } from "../i18n";

interface DaemonConnectGateProps {
  hasLoopbackToken?: boolean;
  onReconnectLocal?: () => Promise<void>;
  onConnect: (params: { baseUrl: string; token: string; label?: string }) => Promise<void>;
}

export const DaemonConnectGate: React.FC<DaemonConnectGateProps> = ({
  hasLoopbackToken = false,
  onReconnectLocal,
  onConnect,
}) => {
  const { t } = useI18n();
  const [baseUrl, setBaseUrl] = useState(
    typeof window !== "undefined" && window.location.port === "8787"
      ? window.location.origin
      : "http://127.0.0.1:8787"
  );
  const [token, setToken] = useState("");
  const [label, setLabel] = useState(() => t("connect.defaultLabel"));
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleReconnectLocal = async () => {
    if (!onReconnectLocal) return;
    setLoading(true);
    setError(null);
    try {
      await onReconnectLocal();
    } catch (err) {
      setError(err instanceof Error ? err.message : t("connect.errReconnect"));
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!baseUrl.trim() || !token.trim()) {
      setError(t("connect.errRequired"));
      return;
    }
    setLoading(true);
    setError(null);
    try {
      await onConnect({
        baseUrl: baseUrl.trim(),
        token: token.trim(),
        label: label.trim() || undefined,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : t("connect.errConnect"));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="max-w-lg w-full mx-auto bg-slate-900/90 border border-slate-800 rounded-2xl p-6 sm:p-8 shadow-2xl">
      <div className="flex items-center gap-3 mb-5">
        <div className="w-11 h-11 rounded-xl bg-violet-500/15 border border-violet-500/30 flex items-center justify-center text-violet-400">
          <Server className="w-5 h-5" />
        </div>
        <div>
          <h2 className="text-lg font-semibold text-slate-100">{t("connect.title")}</h2>
          <p className="text-xs text-slate-400">
            {t("connect.subtitlePrefix")} <code className="text-slate-200">vaultd</code>
          </p>
        </div>
      </div>

      {hasLoopbackToken && onReconnectLocal && (
        <button
          type="button"
          onClick={handleReconnectLocal}
          disabled={loading}
          className="w-full mb-5 inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-60 text-sm font-medium text-white transition-colors"
        >
          {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <HardDrive className="w-4 h-4" />}
          <span>{t("connect.reconnectLocal")}</span>
        </button>
      )}

      <div className="mb-5 rounded-xl bg-slate-950/80 border border-slate-800 px-3.5 py-2.5 text-xs text-slate-300 space-y-1">
        <div className="flex items-center gap-1.5 text-emerald-300 font-medium">
          <ShieldCheck className="w-3.5 h-3.5" />
          <span>{hasLoopbackToken ? t("connect.hintRemoteTitle") : t("connect.hintLocalTitle")}</span>
        </div>
        <p className="text-slate-400">
          {t("connect.hintBodyPrefix")} <code className="text-slate-200">npm run daemon</code>{" "}
          {t("connect.hintBodyMiddle")}{" "}
          <code className="text-slate-200">http://127.0.0.1:8787</code>{" "}
          {t("connect.hintBodySuffix")}
        </p>
      </div>

      <form onSubmit={handleSubmit} className="space-y-4">
        <div>
          <label className="block text-xs font-medium text-slate-300 mb-1.5">
            {t("connect.urlLabel")}
          </label>
          <input
            type="url"
            value={baseUrl}
            onChange={(e) => setBaseUrl(e.target.value)}
            placeholder={t("connect.urlPlaceholder")}
            className="w-full px-3.5 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm text-slate-100 font-mono focus:outline-none focus:border-violet-500"
          />
        </div>

        <div>
          <label className="block text-xs font-medium text-slate-300 mb-1.5">
            {t("connect.tokenLabel")}
          </label>
          <div className="relative">
            <KeyRound className="w-4 h-4 text-slate-500 absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              type="password"
              value={token}
              onChange={(e) => setToken(e.target.value)}
              placeholder={t("connect.tokenPlaceholder")}
              className="w-full pl-10 pr-3.5 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-sm text-slate-100 font-mono focus:outline-none focus:border-violet-500"
            />
          </div>
        </div>

        <div>
          <label className="block text-xs font-medium text-slate-300 mb-1.5">
            {t("connect.labelField")} <span className="text-slate-500">{t("connect.optional")}</span>
          </label>
          <input
            type="text"
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            placeholder={t("connect.defaultLabel")}
            className="w-full px-3.5 py-2 rounded-xl bg-slate-950 border border-slate-700 text-sm text-slate-100 focus:outline-none focus:border-violet-500"
          />
        </div>

        {error && (
          <div className="rounded-xl bg-rose-500/10 border border-rose-500/30 px-3.5 py-2.5 text-xs text-rose-200">
            {error}
          </div>
        )}

        <button
          type="submit"
          disabled={loading}
          className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-violet-600 hover:bg-violet-500 disabled:opacity-60 text-sm font-medium text-white transition-colors"
        >
          {loading ? <Loader2 className="w-4 h-4 animate-spin" /> : <Server className="w-4 h-4" />}
          <span>{loading ? t("connect.submittingBtn") : t("connect.submitBtn")}</span>
        </button>
      </form>
    </div>
  );
};
