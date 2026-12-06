import React, { useEffect, useState } from "react";
import {
  CheckCircle2,
  Cloud,
  HardDrive,
  KeyRound,
  Radio,
  Server,
  ShieldAlert,
  X,
} from "lucide-react";
import { getT3nNodeUrl } from "../core/t3nAdapter";
import { T3nEnvironment } from "../core/types";
import { VaultBackendKind, VaultBackendStatus } from "../core/vaultBackend";

interface VaultBackendModalProps {
  open: boolean;
  onClose: () => void;
  status: VaultBackendStatus;
  onSwitchLocal: () => void;
  onConnectRemoteProxy: (params: {
    baseUrl: string;
    token: string;
    label?: string;
  }) => Promise<void>;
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

export const VaultBackendModal: React.FC<VaultBackendModalProps> = ({
  open,
  onClose,
  status,
  onSwitchLocal,
  onConnectRemoteProxy,
  onProbeT3n,
  onConnectEth,
  onConnectApiKey,
}) => {
  const [selectedPanel, setSelectedPanel] = useState<VaultBackendKind>(status.kind);

  useEffect(() => {
    if (open) {
      setSelectedPanel(status.kind);
      setFeedback(null);
    }
  }, [open, status.kind]);

  // Self-Hosted Isolated Proxy state
  const [proxyUrl, setProxyUrl] = useState(
    status.remoteState?.baseUrl || "http://127.0.0.1:8787"
  );
  const [proxyToken, setProxyToken] = useState("");
  const [proxyLabel, setProxyLabel] = useState(status.remoteState?.label || "");

  // Terminal 3 state
  const [env, setEnv] = useState<T3nEnvironment>(status.t3nState.environment);
  const [customUrl, setCustomUrl] = useState("");
  const [authTab, setAuthTab] = useState<"probe" | "eth" | "apikey">("probe");
  const [ethKey, setEthKey] = useState("");
  const [orgDid, setOrgDid] = useState("");
  const [apiKey, setApiKey] = useState("");

  const [loading, setLoading] = useState(false);
  const [feedback, setFeedback] = useState<{ ok: boolean; msg: string } | null>(null);

  if (!open) return null;

  const handleSelectLocal = () => {
    onSwitchLocal();
    setSelectedPanel("local-vault");
    setFeedback({
      ok: true,
      msg: "Active backend set to Local Vault (local AES-256-GCM storage, zero external dependencies).",
    });
  };

  const handleConnectRemoteProxy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!proxyUrl.trim() || !proxyToken.trim()) {
      setFeedback({ ok: false, msg: "Remote Proxy URL and Bearer Token are required." });
      return;
    }
    setLoading(true);
    setFeedback(null);
    try {
      await onConnectRemoteProxy({
        baseUrl: proxyUrl.trim(),
        token: proxyToken.trim(),
        label: proxyLabel.trim() || undefined,
      });
      setFeedback({
        ok: true,
        msg: `Connected to Self-Hosted Isolated Proxy at ${proxyUrl.trim()}.`,
      });
    } catch (err) {
      setFeedback({
        ok: false,
        msg: err instanceof Error ? err.message : "Failed to connect to Remote Isolated Proxy",
      });
    } finally {
      setLoading(false);
    }
  };

  const handleProbe = async () => {
    setLoading(true);
    setFeedback(null);
    try {
      await onProbeT3n(env, customUrl);
      setFeedback({
        ok: true,
        msg: "Terminal 3 node probe completed. Review verified TEE vs. Unattested status above.",
      });
    } catch (err) {
      setFeedback({
        ok: false,
        msg: err instanceof Error ? err.message : "Failed to probe T3N cluster",
      });
    } finally {
      setLoading(false);
    }
  };

  const handleEthSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ethKey.trim()) return;
    setLoading(true);
    setFeedback(null);
    try {
      await onConnectEth({ env, ethPrivateKey: ethKey, customUrl, orgDid });
      setEthKey("");
      setFeedback({
        ok: true,
        msg: "Connected to Terminal 3 via ML-KEM + SIWE. Check backend status badge for attestation state.",
      });
    } catch (err) {
      setFeedback({
        ok: false,
        msg: err instanceof Error ? err.message : "T3N SIWE authentication failed",
      });
    } finally {
      setLoading(false);
    }
  };

  const handleApiKeySubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!apiKey.trim()) return;
    setLoading(true);
    setFeedback(null);
    try {
      await onConnectApiKey({ env, apiKey, customUrl });
      setApiKey("");
      setFeedback({
        ok: true,
        msg: "T3N Agent API Key verified over HTTPS (Unattested mode — no hardware quote checked).",
      });
    } catch (err) {
      setFeedback({
        ok: false,
        msg: err instanceof Error ? err.message : "T3N Agent API Key verification failed",
      });
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="w-full max-w-2xl rounded-xl bg-slate-900 border border-slate-700/80 shadow-2xl overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              Vault Backend Provider (3-Tier Switcher)
            </h3>
            <p className="text-[11px] text-slate-400">
              Switch between Local Vault, Self-Hosted Isolated Proxy (Localhost / LAN / Cloud), and Terminal 3 TEE.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="text-slate-400 hover:text-slate-200 p-1"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-4 space-y-4 max-h-[84vh] overflow-y-auto text-xs">
          {/* 3-Tier Provider Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
            <button
              type="button"
              onClick={() => {
                setSelectedPanel("local-vault");
                setFeedback(null);
              }}
              className={`text-left rounded-xl p-3 border transition-colors space-y-1 ${
                status.kind === "local-vault"
                  ? "bg-emerald-500/10 border-emerald-500/50"
                  : selectedPanel === "local-vault"
                  ? "bg-slate-950 border-emerald-500/35"
                  : "bg-slate-950 border-slate-800 hover:border-slate-700"
              }`}
            >
              <div className="flex items-center justify-between gap-1">
                <span className="inline-flex items-center gap-1.5 font-semibold text-slate-100">
                  <HardDrive className="w-3.5 h-3.5 text-emerald-400" />
                  Local Vault
                </span>
                {status.kind === "local-vault" && (
                  <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-300">
                    ACTIVE
                  </span>
                )}
              </div>
              <p className="text-[11px] text-slate-400 leading-relaxed">
                Zero-dependency local AES-256-GCM vault + OS Keychain. Best for quick local setup.
              </p>
            </button>

            <button
              type="button"
              onClick={() => setSelectedPanel("remote-proxy")}
              className={`text-left rounded-xl p-3 border transition-colors space-y-1 ${
                status.kind === "remote-proxy"
                  ? "bg-violet-500/10 border-violet-500/50"
                  : selectedPanel === "remote-proxy"
                  ? "bg-slate-950 border-violet-500/30"
                  : "bg-slate-950 border-slate-800 hover:border-slate-700"
              }`}
            >
              <div className="flex items-center justify-between gap-1">
                <span className="inline-flex items-center gap-1.5 font-semibold text-slate-100">
                  <Server className="w-3.5 h-3.5 text-violet-400" />
                  Isolated Proxy
                </span>
                {status.kind === "remote-proxy" && (
                  <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-violet-500/20 text-violet-300">
                    ACTIVE
                  </span>
                )}
              </div>
              <p className="text-[11px] text-slate-400 leading-relaxed">
                Self-hosted daemon on Docker, LAN, or Cloud (e.g. Aliyun). Isolates keys from Agent host.
              </p>
            </button>

            <button
              type="button"
              onClick={() => setSelectedPanel("t3-cloud")}
              className={`text-left rounded-xl p-3 border transition-colors space-y-1 ${
                status.kind === "t3-cloud"
                  ? status.hardwareTeeAttested
                    ? "bg-sky-500/10 border-sky-500/50"
                    : "bg-amber-500/10 border-amber-500/50"
                  : selectedPanel === "t3-cloud"
                  ? "bg-slate-950 border-sky-500/30"
                  : "bg-slate-950 border-slate-800 hover:border-slate-700"
              }`}
            >
              <div className="flex items-center justify-between gap-1">
                <span className="inline-flex items-center gap-1.5 font-semibold text-slate-100">
                  <Cloud className="w-3.5 h-3.5 text-sky-400" />
                  Terminal 3
                </span>
                {status.kind === "t3-cloud" && (
                  <span
                    className={`text-[10px] font-mono px-1.5 py-0.5 rounded ${
                      status.hardwareTeeAttested
                        ? "bg-sky-500/20 text-sky-300"
                        : "bg-amber-500/20 text-amber-300"
                    }`}
                  >
                    {status.hardwareTeeAttested ? "TEE" : "UNATTESTED"}
                  </span>
                )}
              </div>
              <p className="text-[11px] text-slate-400 leading-relaxed">
                Decentralized hardware enclave (<code className="text-slate-300">@terminal3/t3n-sdk</code>) with quote attestation.
              </p>
            </button>
          </div>

          {/* Panel: Local Vault */}
          {selectedPanel === "local-vault" && (
            <div className="rounded-xl bg-slate-950/80 border border-slate-800 p-4 space-y-3">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-slate-100 text-sm">
                  Local Vault (Default Software Vault)
                </span>
                {status.kind === "local-vault" && (
                  <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                    CURRENTLY ACTIVE
                  </span>
                )}
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs text-slate-300">
                <div className="rounded-lg bg-slate-900/80 border border-slate-800 p-2.5 space-y-1">
                  <div className="text-[11px] text-slate-400">Storage &amp; Key Protection</div>
                  <div>
                    Envelope-encrypted <code className="text-emerald-300">~/.agent-key-vault/vault.json</code> (AES-256-GCM DEK wrapped by OS Keychain or Argon2id/scrypt).
                  </div>
                </div>
                <div className="rounded-lg bg-slate-900/80 border border-slate-800 p-2.5 space-y-1">
                  <div className="text-[11px] text-slate-400">Recommended Companion</div>
                  <div>
                    Local stdio MCP (<code className="text-emerald-300">npm run build:mcp</code>) with Fail-Closed DNS &amp; IP Pinning.
                  </div>
                </div>
              </div>
              {status.kind !== "local-vault" ? (
                <button
                  type="button"
                  onClick={handleSelectLocal}
                  className="w-full inline-flex items-center justify-center gap-2 py-2 rounded-lg bg-emerald-500 text-slate-950 font-semibold hover:bg-emerald-400"
                >
                  <HardDrive className="w-4 h-4" />
                  Switch Back to Local Vault
                </button>
              ) : (
                <p className="text-[11px] text-slate-400">
                  Zero external dependencies. To isolate keys from the Agent&apos;s OS user or host, switch to <strong>Isolated Proxy</strong> or <strong>Terminal 3</strong> above.
                </p>
              )}
            </div>
          )}

          {/* Panel: Self-Hosted Isolated Proxy */}
          {selectedPanel === "remote-proxy" && (
            <form
              onSubmit={handleConnectRemoteProxy}
              className="rounded-xl bg-slate-950/80 border border-slate-800 p-3.5 space-y-3"
            >
              <div className="flex items-center justify-between">
                <span className="font-semibold text-slate-200">
                  Connect Self-Hosted Isolated Proxy
                </span>
                <span className="text-[10px] font-mono text-violet-300">
                  npm run daemon
                </span>
              </div>

              <div className="flex flex-wrap gap-1.5">
                {[
                  { label: "Local Daemon", url: "http://127.0.0.1:8787" },
                  { label: "LAN Server", url: "http://192.168.1.100:8787" },
                  { label: "Cloud / Aliyun HTTPS", url: "https://vault.example.com" },
                ].map((preset) => (
                  <button
                    key={preset.label}
                    type="button"
                    onClick={() => setProxyUrl(preset.url)}
                    className="px-2 py-1 rounded bg-slate-900 border border-slate-800 text-[10px] text-slate-300 hover:border-violet-500/40"
                  >
                    {preset.label}: <span className="font-mono text-slate-400">{preset.url}</span>
                  </button>
                ))}
              </div>

              <div className="space-y-2">
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">
                    Daemon Endpoint URL
                  </label>
                  <input
                    type="text"
                    value={proxyUrl}
                    onChange={(e) => setProxyUrl(e.target.value)}
                    placeholder="http://127.0.0.1:8787 or https://vault.your-domain.com"
                    className="w-full rounded-lg bg-slate-900 border border-slate-800 px-3 py-1.5 font-mono text-slate-200 focus:outline-none focus:border-violet-500"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">
                    Bearer Token (Admin Token for Control Plane, or Agent Token for Execution-Only)
                  </label>
                  <input
                    type="password"
                    value={proxyToken}
                    onChange={(e) => setProxyToken(e.target.value)}
                    placeholder="AGENT_VAULT_ADMIN_TOKEN or AGENT_VAULT_AGENT_TOKEN"
                    className="w-full rounded-lg bg-slate-900 border border-slate-800 px-3 py-1.5 font-mono text-slate-200 focus:outline-none focus:border-violet-500"
                  />
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">
                    Display Label (Optional, e.g. Aliyun-ECS / Docker-Local)
                  </label>
                  <input
                    type="text"
                    value={proxyLabel}
                    onChange={(e) => setProxyLabel(e.target.value)}
                    placeholder="Aliyun ECS Vault"
                    className="w-full rounded-lg bg-slate-900 border border-slate-800 px-3 py-1.5 text-slate-200 focus:outline-none focus:border-violet-500"
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={loading}
                className="w-full inline-flex items-center justify-center gap-2 py-2 rounded-lg bg-violet-500 text-slate-950 font-semibold hover:bg-violet-400 disabled:opacity-50"
              >
                <Server className="w-3.5 h-3.5" />
                {loading ? "Testing & Connecting..." : "Connect & Switch to Isolated Proxy"}
              </button>
            </form>
          )}

          {/* Panel: Terminal 3 (T3N) */}
          {selectedPanel === "t3-cloud" && (
            <div className="rounded-xl bg-slate-950/80 border border-slate-800 p-3.5 space-y-3">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-slate-200">
                  Connect External Provider: Terminal 3 (T3N)
                </span>
                {status.t3nState.did && (
                  <span className="font-mono text-[10px] text-emerald-400 truncate max-w-[200px]">
                    {status.t3nState.did}
                  </span>
                )}
              </div>

              <div className="grid grid-cols-3 gap-1.5">
                {(["testnet", "sandbox", "production"] as T3nEnvironment[]).map((e) => (
                  <button
                    key={e}
                    type="button"
                    onClick={() => setEnv(e)}
                    className={`py-1.5 rounded-md border font-mono capitalize ${
                      env === e
                        ? "bg-sky-500/15 border-sky-500/40 text-sky-300"
                        : "bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    {e}
                  </button>
                ))}
              </div>

              <div>
                <label className="block text-[11px] text-slate-400 mb-1">
                  T3N Node URL (defaults to <code className="text-slate-300">{getT3nNodeUrl(env)}</code>)
                </label>
                <input
                  type="text"
                  value={customUrl}
                  onChange={(e) => setCustomUrl(e.target.value)}
                  placeholder={getT3nNodeUrl(env)}
                  className="w-full rounded-lg bg-slate-900 border border-slate-800 px-3 py-1.5 font-mono text-slate-200 focus:outline-none focus:border-sky-500"
                />
              </div>

              <div className="flex gap-1.5 border-b border-slate-800 pb-2">
                <button
                  type="button"
                  onClick={() => setAuthTab("probe")}
                  className={`px-2.5 py-1 rounded-md ${
                    authTab === "probe"
                      ? "bg-slate-800 text-slate-100"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  Probe Attestation
                </button>
                <button
                  type="button"
                  onClick={() => setAuthTab("eth")}
                  className={`px-2.5 py-1 rounded-md ${
                    authTab === "eth"
                      ? "bg-slate-800 text-slate-100"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  ETH Key / SIWE
                </button>
                <button
                  type="button"
                  onClick={() => setAuthTab("apikey")}
                  className={`px-2.5 py-1 rounded-md ${
                    authTab === "apikey"
                      ? "bg-slate-800 text-slate-100"
                      : "text-slate-400 hover:text-slate-200"
                  }`}
                >
                  T3N Agent Key
                </button>
              </div>

              {authTab === "probe" && (
                <div className="space-y-2.5">
                  <p className="text-slate-400 leading-relaxed">
                    Fetches <code className="text-sky-300">fetchDkgAttestation</code> and{" "}
                    <code className="text-sky-300">resolveTrustAnchor</code> to verify Intel TDX / AMD SEV-SNP quotes before labeling the backend as TEE.
                  </p>
                  <button
                    type="button"
                    onClick={handleProbe}
                    disabled={loading}
                    className="w-full inline-flex items-center justify-center gap-2 py-2 rounded-lg bg-sky-500 text-slate-950 font-semibold hover:bg-sky-400 disabled:opacity-50"
                  >
                    <Radio className="w-3.5 h-3.5" />
                    {loading ? "Probing T3N cluster..." : "Probe T3N & Verify Hardware Attestation"}
                  </button>
                </div>
              )}

              {authTab === "eth" && (
                <form onSubmit={handleEthSubmit} className="space-y-2.5">
                  <input
                    type="password"
                    value={ethKey}
                    onChange={(e) => setEthKey(e.target.value)}
                    placeholder="T3N Testnet ETH Private Key (0x...)"
                    className="w-full rounded-lg bg-slate-900 border border-slate-800 px-3 py-1.5 font-mono text-slate-100 focus:outline-none focus:border-sky-500"
                  />
                  <input
                    type="text"
                    value={orgDid}
                    onChange={(e) => setOrgDid(e.target.value)}
                    placeholder="Optional: Org DID (did:t3n:...) for secretWrite / setAgentEgress sync"
                    className="w-full rounded-lg bg-slate-900 border border-slate-800 px-3 py-1.5 font-mono text-slate-100 focus:outline-none focus:border-sky-500"
                  />
                  <button
                    type="submit"
                    disabled={loading}
                    className="w-full py-2 rounded-lg bg-sky-500 text-slate-950 font-semibold hover:bg-sky-400 disabled:opacity-50"
                  >
                    {loading ? "Authenticating..." : "Connect via SIWE + ML-KEM"}
                  </button>
                </form>
              )}

              {authTab === "apikey" && (
                <form onSubmit={handleApiKeySubmit} className="space-y-2.5">
                  <input
                    type="password"
                    value={apiKey}
                    onChange={(e) => setApiKey(e.target.value)}
                    placeholder="t3n_key_..."
                    className="w-full rounded-lg bg-slate-900 border border-slate-800 px-3 py-1.5 font-mono text-slate-100 focus:outline-none focus:border-sky-500"
                  />
                  <button
                    type="submit"
                    disabled={loading}
                    className="w-full inline-flex items-center justify-center gap-2 py-2 rounded-lg bg-sky-500 text-slate-950 font-semibold hover:bg-sky-400 disabled:opacity-50"
                  >
                    <KeyRound className="w-3.5 h-3.5" />
                    {loading ? "Verifying..." : "Verify & Connect T3N (Unattested HTTPS)"}
                  </button>
                </form>
              )}
            </div>
          )}

          {feedback && (
            <div
              className={`rounded-lg px-3 py-2 border flex items-start gap-2 ${
                feedback.ok
                  ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-200"
                  : "bg-amber-500/10 border-amber-500/30 text-amber-200"
              }`}
            >
              {feedback.ok ? (
                <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-emerald-400" />
              ) : (
                <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-amber-400" />
              )}
              <span className="break-all">{feedback.msg}</span>
            </div>
          )}

          <div className="flex justify-end">
            <button
              type="button"
              onClick={onClose}
              className="px-3.5 py-1.5 rounded-lg bg-slate-800 text-slate-200 hover:bg-slate-700"
            >
              Close
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
