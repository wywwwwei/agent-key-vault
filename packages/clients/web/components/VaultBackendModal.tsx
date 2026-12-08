import React, { useEffect, useState } from "react";
import {
  CheckCircle2,
  Cloud,
  HardDrive,
  KeyRound,
  LogOut,
  Radio,
  Server,
  ShieldAlert,
  ShieldCheck,
  X,
} from "lucide-react";
import { testRemoteIsolatedProxy } from "../../shared/remoteProxyBackend";
import type { T3nEnvironment } from "../../../vaultd/src/domain/types";
import type { VaultBackendKind, VaultBackendStatus } from "../../../vaultd/src/profiles/vaultBackend";

interface VaultBackendModalProps {
  open: boolean;
  onClose: () => void;
  status: VaultBackendStatus;
  connected: boolean;
  hasLoopbackToken: boolean;
  onReconnectLocal: () => Promise<void>;
  onSwitchDaemonToLocal: () => Promise<void>;
  onConnectDaemon: (params: {
    baseUrl: string;
    token: string;
    label?: string;
  }) => Promise<void>;
  onDisconnectDaemon: () => void;
  onProbeT3n: (env: T3nEnvironment, customUrl?: string) => Promise<void>;
  onConnectEth: (params: {
    env: T3nEnvironment;
    ethPrivateKey: string;
    customUrl?: string;
    orgDid?: string;
  }) => Promise<void>;
  onConnectApiKey: (params: {
    env: T3nEnvironment;
    apiKey: string;
    customUrl?: string;
  }) => Promise<void>;
}

const T3N_DEFAULT_URLS: Record<T3nEnvironment, string> = {
  testnet: "https://t3n-testnet.terminal3.io",
  sandbox: "https://t3n-sandbox.terminal3.io",
  production: "https://t3n.terminal3.io",
};

export const VaultBackendModal: React.FC<VaultBackendModalProps> = ({
  open,
  onClose,
  status,
  connected,
  hasLoopbackToken,
  onReconnectLocal,
  onSwitchDaemonToLocal,
  onConnectDaemon,
  onDisconnectDaemon,
  onProbeT3n,
  onConnectEth,
  onConnectApiKey,
}) => {
  const isConnectedToLocalOrigin =
    connected &&
    typeof window !== "undefined" &&
    status.remoteState?.baseUrl === window.location.origin &&
    status.remoteState?.label === "Local vaultd";
  const isConnectedToRemote = connected && !isConnectedToLocalOrigin;

  const [selectedPanel, setSelectedPanel] = useState<VaultBackendKind>(status.kind);

  const [proxyUrl, setProxyUrl] = useState(
    isConnectedToRemote ? status.remoteState?.baseUrl || "" : ""
  );
  const [proxyToken, setProxyToken] = useState("");
  const [proxyLabel, setProxyLabel] = useState(
    isConnectedToRemote ? status.remoteState?.label || "Remote vaultd" : "Remote vaultd"
  );

  const [env, setEnv] = useState<T3nEnvironment>(status.t3nState.environment);
  const [customUrl, setCustomUrl] = useState("");
  const [authTab, setAuthTab] = useState<"probe" | "eth" | "apikey">("probe");
  const [ethKey, setEthKey] = useState("");
  const [orgDid, setOrgDid] = useState("");
  const [apiKey, setApiKey] = useState("");

  const [loading, setLoading] = useState(false);
  const [feedback, setFeedback] = useState<{ ok: boolean; msg: string } | null>(null);

  useEffect(() => {
    if (open) {
      setSelectedPanel(isConnectedToRemote ? "remote-proxy" : status.kind);
      setProxyUrl(isConnectedToRemote ? status.remoteState?.baseUrl || "" : "");
      setProxyLabel(
        isConnectedToRemote ? status.remoteState?.label || "Remote vaultd" : "Remote vaultd"
      );
      setEnv(status.t3nState.environment);
      setFeedback(null);
    }
  }, [
    open,
    isConnectedToRemote,
    status.kind,
    status.remoteState?.baseUrl,
    status.remoteState?.label,
    status.t3nState.environment,
  ]);

  if (!open) return null;

  const handleActivateLocal = async () => {
    setLoading(true);
    setFeedback(null);
    try {
      if (!connected && hasLoopbackToken) {
        await onReconnectLocal();
      } else if (connected) {
        await onSwitchDaemonToLocal();
      } else {
        throw new Error("Connect to a vaultd daemon first or use Remote vaultd.");
      }
      setSelectedPanel("local-vault");
      setFeedback({
        ok: true,
        msg: "Active execution backend set to Local Vault inside vaultd (Node DNS Pinning + 0600 file storage).",
      });
    } catch (err) {
      setFeedback({
        ok: false,
        msg: err instanceof Error ? err.message : "Failed to switch to Local Vault.",
      });
    } finally {
      setLoading(false);
    }
  };

  const handleTestRemote = async () => {
    if (!proxyUrl.trim() || !proxyToken.trim()) {
      setFeedback({ ok: false, msg: "Daemon URL and Admin Bearer Token are required to test." });
      return;
    }
    setLoading(true);
    setFeedback(null);
    try {
      const res = await testRemoteIsolatedProxy({
        baseUrl: proxyUrl.trim(),
        token: proxyToken.trim(),
        label: proxyLabel.trim() || undefined,
      });
      if (!res.ok) {
        setFeedback({ ok: false, msg: res.error || "Remote connection test failed." });
        return;
      }
      if (res.role !== "admin") {
        setFeedback({
          ok: false,
          msg: `Reachable, but token role is "${res.role}". Control Plane requires an Admin token.`,
        });
        return;
      }
      setFeedback({
        ok: true,
        msg: `Test Passed (${res.baseUrl}) · role: ${res.role} · vault: ${
          res.initialized ? (res.locked ? "locked" : "unlocked") : "uninitialized"
        } · backend: ${res.backendKind}`,
      });
    } catch (err) {
      setFeedback({
        ok: false,
        msg: err instanceof Error ? err.message : "Failed to test remote vaultd.",
      });
    } finally {
      setLoading(false);
    }
  };

  const handleConnectRemote = async (e: React.FormEvent) => {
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
      setFeedback({ ok: true, msg: `Connected Control Plane to ${proxyUrl.trim()}` });
    } catch (err) {
      setFeedback({
        ok: false,
        msg: err instanceof Error ? err.message : "Failed to connect to vaultd.",
      });
    } finally {
      setLoading(false);
    }
  };

  const handleProbeT3 = async () => {
    setLoading(true);
    setFeedback(null);
    try {
      await onProbeT3n(env, customUrl.trim() || undefined);
      setFeedback({
        ok: true,
        msg: "Probed Terminal 3 DKG Attestation via vaultd. Active backend was not switched.",
      });
    } catch (err) {
      setFeedback({ ok: false, msg: err instanceof Error ? err.message : "T3 probe failed." });
    } finally {
      setLoading(false);
    }
  };

  const handleConnectEth = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ethKey.trim()) {
      setFeedback({ ok: false, msg: "ETH Private Key is required." });
      return;
    }
    setLoading(true);
    setFeedback(null);
    try {
      await onConnectEth({
        env,
        ethPrivateKey: ethKey.trim(),
        customUrl: customUrl.trim() || undefined,
        orgDid: orgDid.trim() || undefined,
      });
      setEthKey("");
      setFeedback({
        ok: true,
        msg: `Connected vaultd to Terminal 3 (${env}) via ML-KEM + SIWE.`,
      });
    } catch (err) {
      setFeedback({
        ok: false,
        msg: err instanceof Error ? err.message : "Terminal 3 ETH connection failed.",
      });
    } finally {
      setLoading(false);
    }
  };

  const handleConnectApiKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!apiKey.trim()) {
      setFeedback({ ok: false, msg: "Agent API Key is required." });
      return;
    }
    setLoading(true);
    setFeedback(null);
    try {
      await onConnectApiKey({
        env,
        apiKey: apiKey.trim(),
        customUrl: customUrl.trim() || undefined,
      });
      setApiKey("");
      setFeedback({
        ok: true,
        msg: "Verified Agent API Key inside vaultd (stateless; ETH handshake required for TEE execution).",
      });
    } catch (err) {
      setFeedback({
        ok: false,
        msg: err instanceof Error ? err.message : "API Key verification failed.",
      });
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="w-full max-w-2xl bg-slate-900 border border-slate-700/80 rounded-2xl shadow-2xl overflow-hidden max-h-[90vh] flex flex-col">
        <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between shrink-0">
          <div className="flex items-center gap-2.5">
            <div className="w-9 h-9 rounded-xl bg-violet-500/15 border border-violet-500/30 flex items-center justify-center text-violet-400">
              <Server className="w-4 h-4" />
            </div>
            <div>
              <h2 className="text-base font-semibold text-slate-100">
                Vault Backend Provider (3-Tier Switcher)
              </h2>
              <p className="text-xs text-slate-400">
                Managed inside authoritative Node.js <code className="text-slate-200">vaultd</code>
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

        <div className="p-6 space-y-5 overflow-y-auto">
          {/* 3-Tier Switcher */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
            <button
              type="button"
              onClick={() => setSelectedPanel("local-vault")}
              className={`p-3 rounded-xl border text-left transition-all ${
                selectedPanel === "local-vault"
                  ? "bg-emerald-500/15 border-emerald-500/50 text-emerald-200"
                  : "bg-slate-950/60 border-slate-800 text-slate-300 hover:border-slate-700"
              }`}
            >
              <div className="flex items-center justify-between">
                <HardDrive className="w-4 h-4 text-emerald-400" />
                {status.kind === "local-vault" && connected && (
                  <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-300">
                    ACTIVE
                  </span>
                )}
              </div>
              <div className="mt-2 text-xs font-semibold">Local Vault (vaultd)</div>
              <div className="text-[11px] text-slate-400 mt-0.5">
                Node DNS Pinning + 0600 file
              </div>
            </button>

            <button
              type="button"
              onClick={() => setSelectedPanel("remote-proxy")}
              className={`p-3 rounded-xl border text-left transition-all ${
                selectedPanel === "remote-proxy"
                  ? "bg-violet-500/15 border-violet-500/50 text-violet-200"
                  : "bg-slate-950/60 border-slate-800 text-slate-300 hover:border-slate-700"
              }`}
            >
              <div className="flex items-center justify-between">
                <Server className="w-4 h-4 text-violet-400" />
                {status.kind === "remote-proxy" && connected && (
                  <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-violet-500/20 text-violet-300">
                    ACTIVE
                  </span>
                )}
              </div>
              <div className="mt-2 text-xs font-semibold">Remote vaultd (TLS)</div>
              <div className="text-[11px] text-slate-400 mt-0.5">
                Docker / LAN / Aliyun ECS
              </div>
            </button>

            <button
              type="button"
              onClick={() => setSelectedPanel("t3-cloud")}
              className={`p-3 rounded-xl border text-left transition-all ${
                selectedPanel === "t3-cloud"
                  ? "bg-sky-500/15 border-sky-500/50 text-sky-200"
                  : "bg-slate-950/60 border-slate-800 text-slate-300 hover:border-slate-700"
              }`}
            >
              <div className="flex items-center justify-between">
                <Cloud className="w-4 h-4 text-sky-400" />
                {status.kind === "t3-cloud" && connected && (
                  <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-sky-500/20 text-sky-300">
                    ACTIVE
                  </span>
                )}
              </div>
              <div className="mt-2 text-xs font-semibold">Terminal 3 (TEE)</div>
              <div className="text-[11px] text-slate-400 mt-0.5">
                Attested remote enclave
              </div>
            </button>
          </div>

          {selectedPanel === "local-vault" && (
            <div className="rounded-xl bg-slate-950/70 border border-slate-800 p-4 space-y-3">
              <div className="flex items-start gap-2.5 text-xs text-slate-300">
                <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                <div>
                  <div className="font-medium text-slate-100">
                    Local Software Vault inside <code className="text-emerald-300">vaultd</code>
                  </div>
                  <p className="text-slate-400 mt-1">
                    Secrets are encrypted with AES-256-GCM + OS Keychain/Argon2id in{" "}
                    <code className="text-slate-200">~/.agent-key-vault/vault.json</code>, with full Node.js DNS Pinning.
                  </p>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2 pt-1">
                <button
                  type="button"
                  onClick={handleActivateLocal}
                  disabled={loading}
                  className="px-4 py-2 rounded-xl text-xs font-medium bg-emerald-600 hover:bg-emerald-500 disabled:opacity-60 text-white"
                >
                  {!connected && hasLoopbackToken
                    ? "Reconnect Local vaultd"
                    : "Use Local Vault on vaultd"}
                </button>
                {connected && (
                  <button
                    type="button"
                    onClick={() => {
                      onDisconnectDaemon();
                      onClose();
                    }}
                    className="inline-flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs bg-slate-900 border border-slate-700 text-slate-300 hover:text-rose-300"
                  >
                    <LogOut className="w-3.5 h-3.5" />
                    <span>Disconnect UI</span>
                  </button>
                )}
              </div>
            </div>
          )}

          {selectedPanel === "remote-proxy" && (
            <form onSubmit={handleConnectRemote} className="space-y-3.5">
              {isConnectedToRemote && status.remoteState?.baseUrl && (
                <div className="rounded-xl bg-emerald-500/10 border border-emerald-500/30 p-3 flex items-center justify-between gap-2 text-xs">
                  <div className="flex items-center gap-2 text-emerald-200">
                    <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                    <span className="font-mono">Connected: {status.remoteState.baseUrl}</span>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      onDisconnectDaemon();
                      onClose();
                    }}
                    className="text-xs text-slate-300 hover:text-rose-300"
                  >
                    Disconnect
                  </button>
                </div>
              )}

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">
                  Remote vaultd URL
                </label>
                <input
                  type="url"
                  value={proxyUrl}
                  onChange={(e) => setProxyUrl(e.target.value)}
                  placeholder="https://vault.example.com:8787"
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
                    placeholder="Paste Remote Admin Bearer Token"
                    className="w-full pl-9 pr-3 py-2 rounded-xl bg-slate-950 border border-slate-700 text-sm text-slate-100 font-mono focus:outline-none focus:border-violet-500"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Label</label>
                <input
                  type="text"
                  value={proxyLabel}
                  onChange={(e) => setProxyLabel(e.target.value)}
                  className="w-full px-3 py-2 rounded-xl bg-slate-950 border border-slate-700 text-sm text-slate-100 focus:outline-none focus:border-violet-500"
                />
              </div>

              <div className="flex flex-wrap items-center gap-2.5 pt-1">
                <button
                  type="button"
                  onClick={handleTestRemote}
                  disabled={loading}
                  className="px-4 py-2 rounded-xl text-xs font-medium bg-slate-800 hover:bg-slate-700 border border-slate-600 disabled:opacity-60 text-slate-100"
                >
                  {loading ? "Testing..." : "Test Connection"}
                </button>
                <button
                  type="submit"
                  disabled={loading}
                  className="px-4 py-2 rounded-xl text-xs font-medium bg-violet-600 hover:bg-violet-500 disabled:opacity-60 text-white"
                >
                  {loading ? "Connecting..." : "Connect to Remote vaultd"}
                </button>
              </div>
            </form>
          )}

          {selectedPanel === "t3-cloud" && (
            <div className="space-y-4">
              {!connected && (
                <div className="rounded-xl bg-amber-500/10 border border-amber-500/30 p-3 text-xs text-amber-200 flex items-center gap-2">
                  <ShieldAlert className="w-4 h-4 shrink-0" />
                  <span>Connect to a running vaultd daemon first; Terminal 3 SDK executes inside vaultd.</span>
                </div>
              )}

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">
                    Environment
                  </label>
                  <select
                    value={env}
                    onChange={(e) => setEnv(e.target.value as T3nEnvironment)}
                    className="w-full px-3 py-2 rounded-xl bg-slate-950 border border-slate-700 text-sm text-slate-100"
                  >
                    <option value="testnet">testnet</option>
                    <option value="sandbox">sandbox</option>
                    <option value="production">production</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">
                    Custom Node URL <span className="text-slate-500">(optional)</span>
                  </label>
                  <input
                    type="url"
                    value={customUrl}
                    onChange={(e) => setCustomUrl(e.target.value)}
                    placeholder={T3N_DEFAULT_URLS[env]}
                    className="w-full px-3 py-2 rounded-xl bg-slate-950 border border-slate-700 text-sm text-slate-100 font-mono"
                  />
                </div>
              </div>

              <div className="flex gap-2 border-b border-slate-800 pb-2">
                {(["probe", "eth", "apikey"] as const).map((tab) => (
                  <button
                    key={tab}
                    type="button"
                    onClick={() => setAuthTab(tab)}
                    className={`px-3 py-1.5 rounded-lg text-xs font-medium ${
                      authTab === tab
                        ? "bg-sky-500/20 text-sky-300 border border-sky-500/40"
                        : "text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    {tab === "probe" ? "Probe Attestation" : tab === "eth" ? "ETH Key (TEE)" : "Agent API Key"}
                  </button>
                ))}
              </div>

              {authTab === "probe" && (
                <button
                  type="button"
                  disabled={!connected || loading}
                  onClick={handleProbeT3}
                  className="inline-flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-medium bg-sky-600 hover:bg-sky-500 disabled:opacity-60 text-white"
                >
                  <Radio className="w-3.5 h-3.5" />
                  <span>Probe DKG Attestation via vaultd</span>
                </button>
              )}

              {authTab === "eth" && (
                <form onSubmit={handleConnectEth} className="space-y-3">
                  <input
                    type="password"
                    value={ethKey}
                    onChange={(e) => setEthKey(e.target.value)}
                    placeholder="0x... ETH Private Key (sent only to vaultd)"
                    className="w-full px-3 py-2 rounded-xl bg-slate-950 border border-slate-700 text-sm text-slate-100 font-mono"
                  />
                  <input
                    type="text"
                    value={orgDid}
                    onChange={(e) => setOrgDid(e.target.value)}
                    placeholder="did:t3n:... (optional)"
                    className="w-full px-3 py-2 rounded-xl bg-slate-950 border border-slate-700 text-sm text-slate-100 font-mono"
                  />
                  <button
                    type="submit"
                    disabled={!connected || loading}
                    className="px-4 py-2 rounded-xl text-xs font-medium bg-sky-600 hover:bg-sky-500 disabled:opacity-60 text-white"
                  >
                    Connect Terminal 3 (ML-KEM + SIWE)
                  </button>
                </form>
              )}

              {authTab === "apikey" && (
                <form onSubmit={handleConnectApiKey} className="space-y-3">
                  <input
                    type="password"
                    value={apiKey}
                    onChange={(e) => setApiKey(e.target.value)}
                    placeholder="Terminal 3 Agent API Key"
                    className="w-full px-3 py-2 rounded-xl bg-slate-950 border border-slate-700 text-sm text-slate-100 font-mono"
                  />
                  <button
                    type="submit"
                    disabled={!connected || loading}
                    className="px-4 py-2 rounded-xl text-xs font-medium bg-sky-600 hover:bg-sky-500 disabled:opacity-60 text-white"
                  >
                    Verify API Key via vaultd
                  </button>
                </form>
              )}
            </div>
          )}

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
        </div>
      </div>
    </div>
  );
};
