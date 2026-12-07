import React, { useEffect, useState } from "react";
import { CheckCircle2, KeyRound, LogOut, Server, ShieldCheck, X } from "lucide-react";
import type { VaultBackendStatus } from "../core/vaultBackend";

interface VaultBackendModalProps {
  open: boolean;
  onClose: () => void;
  status: VaultBackendStatus;
  connected: boolean;
  onConnectDaemon: (params: {
    baseUrl: string;
    token: string;
    label?: string;
  }) => Promise<void>;
  onDisconnectDaemon: () => void;
}

export const VaultBackendModal: React.FC<VaultBackendModalProps> = ({
  open,
  onClose,
  status,
  connected,
  onConnectDaemon,
  onDisconnectDaemon,
}) => {
  const [proxyUrl, setProxyUrl] = useState(
    status.remoteState?.baseUrl || "http://127.0.0.1:8787"
  );
  const [proxyToken, setProxyToken] = useState("");
  const [proxyLabel, setProxyLabel] = useState(status.remoteState?.label || "Local vaultd");
  const [loading, setLoading] = useState(false);
  const [feedback, setFeedback] = useState<{ ok: boolean; msg: string } | null>(null);

  useEffect(() => {
    if (open) {
      setProxyUrl(status.remoteState?.baseUrl || "http://127.0.0.1:8787");
      setProxyLabel(status.remoteState?.label || "Local vaultd");
      setFeedback(null);
    }
  }, [open, status.remoteState?.baseUrl, status.remoteState?.label]);

  if (!open) return null;

  const handleConnect = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!proxyUrl.trim() || !proxyToken.trim()) {
      setFeedback({ ok: false, msg: "Daemon URL and Admin Bearer Token are required." });
      return;
    }
    setLoading(true);
    setFeedback(null);
    try {
      await onConnectDaemon({
        baseUrl: proxyUrl.trim(),
        token: proxyToken.trim(),
        label: proxyLabel.trim() || undefined,
      });
      setProxyToken("");
      setFeedback({ ok: true, msg: `Connected to ${proxyUrl.trim()}` });
    } catch (err) {
      setFeedback({
        ok: false,
        msg: err instanceof Error ? err.message : "Failed to connect to vaultd.",
      });
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="w-full max-w-xl bg-slate-900 border border-slate-700/80 rounded-2xl shadow-2xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-xl bg-violet-500/15 border border-violet-500/30 flex items-center justify-center text-violet-400">
              <Server className="w-4 h-4" />
            </div>
            <div>
              <h2 className="text-base font-semibold text-slate-100">
                vaultd Daemon Connection
              </h2>
              <p className="text-xs text-slate-400">
                Authoritative Node.js runtime · Full DNS Pinning &amp; 0600 File Storage
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-200 hover:bg-slate-800"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-6 space-y-5">
          {connected && (
            <div className="rounded-xl bg-emerald-500/10 border border-emerald-500/30 p-3.5 flex items-center justify-between gap-3">
              <div className="flex items-start gap-2.5">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                <div className="text-xs">
                  <div className="font-medium text-emerald-200">
                    Connected: {status.label}
                  </div>
                  <div className="text-emerald-300/80 font-mono mt-0.5">
                    {status.remoteState?.baseUrl} · role: {status.remoteState?.role || "admin"}
                  </div>
                </div>
              </div>
              <button
                type="button"
                onClick={() => {
                  onDisconnectDaemon();
                  onClose();
                }}
                className="inline-flex items-center gap-1.5 text-xs px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-300 hover:text-rose-300 hover:border-rose-500/40"
              >
                <LogOut className="w-3.5 h-3.5" />
                <span>Disconnect</span>
              </button>
            </div>
          )}

          <div className="rounded-xl bg-slate-950/70 border border-slate-800 p-3.5 text-xs text-slate-300 flex items-start gap-2.5">
            <ShieldCheck className="w-4 h-4 text-sky-400 shrink-0 mt-0.5" />
            <div>
              Non-loopback deployments must use <code className="text-sky-300">https://</code> (TLS). Plaintext{" "}
              <code className="text-slate-200">http://</code> is permitted only for loopback (<code className="text-slate-200">127.0.0.1</code> / <code className="text-slate-200">localhost</code>).
            </div>
          </div>

          <form onSubmit={handleConnect} className="space-y-3.5">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">
                Daemon Endpoint URL
              </label>
              <input
                type="url"
                value={proxyUrl}
                onChange={(e) => setProxyUrl(e.target.value)}
                placeholder="http://127.0.0.1:8787 or https://vault.example.com:8787"
                className="w-full px-3 py-2 rounded-xl bg-slate-950 border border-slate-700 text-sm text-slate-100 font-mono focus:outline-none focus:border-violet-500"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">
                Admin Bearer Token
              </label>
              <div className="relative">
                <KeyRound className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="password"
                  value={proxyToken}
                  onChange={(e) => setProxyToken(e.target.value)}
                  placeholder="Enter new Admin Token to switch daemon"
                  className="w-full pl-9 pr-3 py-2 rounded-xl bg-slate-950 border border-slate-700 text-sm text-slate-100 font-mono focus:outline-none focus:border-violet-500"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">
                Label
              </label>
              <input
                type="text"
                value={proxyLabel}
                onChange={(e) => setProxyLabel(e.target.value)}
                placeholder="Local vaultd"
                className="w-full px-3 py-2 rounded-xl bg-slate-950 border border-slate-700 text-sm text-slate-100 focus:outline-none focus:border-violet-500"
              />
            </div>

            {feedback && (
              <div
                className={`rounded-xl px-3.5 py-2.5 text-xs border ${
                  feedback.ok
                    ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-200"
                    : "bg-rose-500/10 border-rose-500/30 text-rose-200"
                }`}
              >
                {feedback.msg}
              </div>
            )}

            <div className="flex justify-end gap-2 pt-1">
              <button
                type="button"
                onClick={onClose}
                className="px-4 py-2 rounded-xl text-xs font-medium text-slate-300 hover:bg-slate-800"
              >
                Close
              </button>
              <button
                type="submit"
                disabled={loading}
                className="px-4 py-2 rounded-xl text-xs font-medium bg-violet-600 hover:bg-violet-500 disabled:opacity-60 text-white"
              >
                {loading ? "Connecting..." : "Switch / Connect Daemon"}
              </button>
            </div>
          </form>
        </div>
      </div>
    </div>
  );
};
