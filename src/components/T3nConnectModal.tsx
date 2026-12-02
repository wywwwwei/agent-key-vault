import React, { useState } from "react";
import { CheckCircle2, Cpu, KeyRound, Radio, ShieldAlert, X } from "lucide-react";
import {
  connectT3nWithPrivateKey,
  disconnectT3nSession,
  getT3nNodeUrl,
  probeT3nEnclave,
  verifyT3nAgentApiKey,
} from "../core/t3nAdapter";
import { EnclaveMode, T3nConnectionState, T3nEnvironment } from "../core/types";

interface T3nConnectModalProps {
  open: boolean;
  onClose: () => void;
  enclaveMode: EnclaveMode;
  t3nState: T3nConnectionState;
  onUpdateState: (mode: EnclaveMode, state: T3nConnectionState) => void;
}

export const T3nConnectModal: React.FC<T3nConnectModalProps> = ({
  open,
  onClose,
  enclaveMode,
  t3nState,
  onUpdateState,
}) => {
  const [env, setEnv] = useState<T3nEnvironment>(t3nState.environment);
  const [customUrl, setCustomUrl] = useState("");
  const [authTab, setAuthTab] = useState<"probe" | "eth" | "apikey">("probe");
  const [ethKey, setEthKey] = useState("");
  const [orgDid, setOrgDid] = useState("");
  const [apiKey, setApiKey] = useState("");
  const [loading, setLoading] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  if (!open) return null;

  const handleProbe = async () => {
    setLoading(true);
    setStatusMsg(null);
    const res = await probeT3nEnclave(env, customUrl);
    onUpdateState(res.connected ? "t3n-live" : enclaveMode, res);
    setStatusMsg(
      res.connected
        ? res.attestationSummary || "T3N node probe succeeded"
        : `Node unreachable or timed out (${res.error ?? "network"}); Local Confidential TEE remains active`
    );
    setLoading(false);
  };

  const handleEthAuth = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ethKey.trim()) return;
    setLoading(true);
    setStatusMsg(null);
    try {
      const res = await connectT3nWithPrivateKey({
        env,
        ethPrivateKey: ethKey,
        customUrl,
        orgDid,
      });
      onUpdateState("t3n-live", res);
      setEthKey("");
      setStatusMsg(res.attestationSummary ?? "T3N session connected");
    } catch (err) {
      setStatusMsg(
        `T3N SIWE handshake failed: ${err instanceof Error ? err.message : String(err)}`
      );
    } finally {
      setLoading(false);
    }
  };

  const handleApiKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!apiKey.trim()) return;
    setLoading(true);
    setStatusMsg(null);
    try {
      const res = await verifyT3nAgentApiKey({
        env,
        apiKey,
        customUrl,
      });
      onUpdateState("t3n-live", res);
      setApiKey("");
      setStatusMsg(res.attestationSummary ?? "Agent Key verified");
    } catch (err) {
      setStatusMsg(
        `Agent Key verification failed: ${err instanceof Error ? err.message : String(err)}`
      );
    } finally {
      setLoading(false);
    }
  };

  const handleSwitchLocal = () => {
    disconnectT3nSession();
    onUpdateState("local-tee", {
      ...t3nState,
      connected: false,
      attestationVerified: false,
      attestationSummary: "Switched to local WebCrypto Confidential TEE Simulator",
    });
    setStatusMsg("Switched to Local Confidential TEE Enclave mode");
  };

  return (
    <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="w-full max-w-lg rounded-xl bg-slate-900 border border-slate-700/80 shadow-2xl overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Cpu className="w-4 h-4 text-emerald-400" />
            <h3 className="text-sm font-semibold text-slate-100">
              Terminal 3 (T3N) TEE Enclave Connection & Attestation
            </h3>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="text-slate-400 hover:text-slate-200 p-1"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-4 space-y-4 max-h-[82vh] overflow-y-auto text-xs">
          <div className="rounded-lg bg-slate-950 border border-slate-800 p-3 space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Active Mode</span>
              <span className="font-mono text-emerald-300">
                {enclaveMode === "t3n-live" && t3nState.connected
                  ? `T3N Live (${t3nState.environment})`
                  : "Local Confidential TEE (WebCrypto AES-GCM + ECDSA)"}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Target Node URL</span>
              <span className="font-mono text-slate-300 truncate max-w-[270px]">
                {getT3nNodeUrl(env, customUrl)}
              </span>
            </div>
            {t3nState.did && (
              <div className="flex items-center justify-between">
                <span className="text-slate-400">Authenticated DID</span>
                <span className="font-mono text-emerald-400 truncate max-w-[270px]">
                  {t3nState.did}
                </span>
              </div>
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
                    ? "bg-emerald-500/15 border-emerald-500/40 text-emerald-300"
                    : "bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200"
                }`}
              >
                {e}
              </button>
            ))}
          </div>

          <div>
            <label className="block text-slate-400 mb-1">
              Custom T3N Node URL (leave blank for official @terminal3/t3n-sdk cluster)
            </label>
            <input
              type="text"
              value={customUrl}
              onChange={(e) => setCustomUrl(e.target.value)}
              placeholder={getT3nNodeUrl(env)}
              className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-1.5 font-mono text-slate-200 focus:outline-none focus:border-emerald-500"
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
              1. Probe DKG Attestation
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
              2. ETH Key / SIWE Auth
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
              3. T3N Agent Key
            </button>
          </div>

          {authTab === "probe" && (
            <div className="space-y-3">
              <p className="text-slate-400 leading-relaxed">
                Invokes <code className="text-emerald-300">fetchDkgAttestation</code> and{" "}
                <code className="text-emerald-300">resolveTrustAnchor</code> to inspect
                the T3N cluster&apos;s Intel TDX / AMD SEV-SNP hardware attestation quotes.
              </p>
              <button
                type="button"
                onClick={handleProbe}
                disabled={loading}
                className="w-full inline-flex items-center justify-center gap-2 py-2 rounded-lg bg-emerald-500 text-slate-950 font-semibold hover:bg-emerald-400 disabled:opacity-50"
              >
                <Radio className="w-3.5 h-3.5" />
                {loading ? "Probing T3N node..." : "Probe T3N DKG Attestation"}
              </button>
            </div>
          )}

          {authTab === "eth" && (
            <form onSubmit={handleEthAuth} className="space-y-3">
              <p className="text-slate-400 leading-relaxed">
                Runs local WASM <code className="text-emerald-300">T3nClient</code>{" "}
                ML-KEM key exchange and SIWE signing (private key signs locally and never
                leaves your browser).
              </p>
              <input
                type="password"
                value={ethKey}
                onChange={(e) => setEthKey(e.target.value)}
                placeholder="T3N Testnet ETH Private Key (0x...)"
                className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-1.5 font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
              />
              <input
                type="text"
                value={orgDid}
                onChange={(e) => setOrgDid(e.target.value)}
                placeholder="Optional: Org DID (did:t3n:...) for secretWrite / setAgentEgress sync"
                className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-1.5 font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
              />
              <button
                type="submit"
                disabled={loading}
                className="w-full py-2 rounded-lg bg-emerald-500 text-slate-950 font-semibold hover:bg-emerald-400 disabled:opacity-50"
              >
                {loading ? "Running ML-KEM handshake..." : "Open T3N TEE Encrypted Session"}
              </button>
            </form>
          )}

          {authTab === "apikey" && (
            <form onSubmit={handleApiKey} className="space-y-3">
              <p className="text-slate-400 leading-relaxed">
                Verifies a stateless T3N Agent API Key (
                <code className="text-slate-300">t3n_key_...</code>) via{" "}
                <code className="text-emerald-300">discoverWhoami</code>.
              </p>
              <input
                type="password"
                value={apiKey}
                onChange={(e) => setApiKey(e.target.value)}
                placeholder="t3n_key_..."
                className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-1.5 font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
              />
              <button
                type="submit"
                disabled={loading}
                className="w-full inline-flex items-center justify-center gap-2 py-2 rounded-lg bg-emerald-500 text-slate-950 font-semibold hover:bg-emerald-400 disabled:opacity-50"
              >
                <KeyRound className="w-3.5 h-3.5" />
                {loading ? "Verifying..." : "Verify T3N Agent API Key"}
              </button>
            </form>
          )}

          {statusMsg && (
            <div
              className={`rounded-lg px-3 py-2 border flex items-start gap-2 ${
                t3nState.connected
                  ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-200"
                  : "bg-amber-500/10 border-amber-500/30 text-amber-200"
              }`}
            >
              {t3nState.connected ? (
                <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-emerald-400" />
              ) : (
                <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-amber-400" />
              )}
              <span className="break-all">{statusMsg}</span>
            </div>
          )}

          <div className="pt-2 border-t border-slate-800 flex items-center justify-between">
            <button
              type="button"
              onClick={handleSwitchLocal}
              className="text-slate-400 hover:text-slate-200 underline underline-offset-2"
            >
              Switch to Local Confidential TEE Simulator
            </button>
            <button
              type="button"
              onClick={onClose}
              className="px-3 py-1.5 rounded-lg bg-slate-800 text-slate-200 hover:bg-slate-700"
            >
              Done
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
