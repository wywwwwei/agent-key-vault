import React, { useState } from "react";
import { CheckCircle2, KeyRound, RefreshCw, ShieldAlert, Timer, X } from "lucide-react";
import { VaultLockStatus } from "../../../vaultd/src/domain/types";

interface VaultSecurityModalProps {
  open: boolean;
  onClose: () => void;
  status: VaultLockStatus;
  onSetIdleTimeout: (ms: number) => void;
  onChangePassword: (oldPassword: string, newPassword: string) => Promise<void>;
  onRotateDek: (password?: string) => Promise<void>;
}

const IDLE_PRESETS = [
  { label: "1 min", ms: 60_000 },
  { label: "5 min", ms: 5 * 60_000 },
  { label: "15 min", ms: 15 * 60_000 },
  { label: "30 min", ms: 30 * 60_000 },
  { label: "Off", ms: 0 },
];

export const VaultSecurityModal: React.FC<VaultSecurityModalProps> = ({
  open,
  onClose,
  status,
  onSetIdleTimeout,
  onChangePassword,
  onRotateDek,
}) => {
  const [oldPw, setOldPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [confirmPw, setConfirmPw] = useState("");
  const [rotatePw, setRotatePw] = useState("");
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<{ ok: boolean; msg: string } | null>(null);

  if (!open) return null;

  const isKeychainMode = status.kdfAlgorithm === "os-keychain";

  const handlePasswordChange = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    if (newPw.length < 12) {
      setFeedback({ ok: false, msg: "New master password must be at least 12 characters." });
      return;
    }
    if (newPw !== confirmPw) {
      setFeedback({ ok: false, msg: "New passwords do not match." });
      return;
    }
    setBusy(true);
    try {
      await onChangePassword(isKeychainMode ? "" : oldPw, newPw);
      setOldPw("");
      setNewPw("");
      setConfirmPw("");
      setFeedback({
        ok: true,
        msg: "Master password updated! Only the wrapped DEK was re-wrapped (secrets untouched).",
      });
    } catch (err) {
      setFeedback({
        ok: false,
        msg: err instanceof Error ? err.message : "Failed to update master password",
      });
    } finally {
      setBusy(false);
    }
  };

  const handleRotateDek = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    setBusy(true);
    try {
      await onRotateDek(isKeychainMode ? undefined : rotatePw);
      setRotatePw("");
      setFeedback({
        ok: true,
        msg: "DEK rotated! All secrets were re-encrypted with fresh random nonces.",
      });
    } catch (err) {
      setFeedback({
        ok: false,
        msg: err instanceof Error ? err.message : "Failed to rotate DEK",
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-sm flex items-center justify-center p-4">
      <div className="w-full max-w-lg rounded-xl bg-slate-900 border border-slate-700/80 shadow-2xl overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-emerald-400" />
            <h3 className="text-sm font-semibold text-slate-100">
              Vault Key &amp; Lock Settings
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
          {/* Idle Auto-Lock */}
          <div className="rounded-lg bg-slate-950 border border-slate-800 p-3 space-y-2">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-slate-200 inline-flex items-center gap-1.5">
                <Timer className="w-3.5 h-3.5 text-emerald-400" />
                Idle Auto-Lock Timeout
              </span>
              <span className="font-mono text-[10px] text-slate-400">
                KDF: {status.kdfAlgorithm ?? "none"}
              </span>
            </div>
            <div className="flex flex-wrap gap-1.5">
              {IDLE_PRESETS.map((opt) => (
                <button
                  key={opt.label}
                  type="button"
                  onClick={() => onSetIdleTimeout(opt.ms)}
                  className={`px-2.5 py-1 rounded-md border text-[11px] ${
                    status.idleTimeoutMs === opt.ms
                      ? "bg-emerald-500/20 border-emerald-500/50 text-emerald-300"
                      : "bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>
          </div>

          {/* Change Master Password */}
          <form
            onSubmit={handlePasswordChange}
            className="rounded-lg bg-slate-950 border border-slate-800 p-3 space-y-2.5"
          >
            <div className="font-semibold text-slate-200">
              {isKeychainMode
                ? "Switch from Keychain to Master Password"
                : "Change Master Password (Re-wraps DEK Only)"}
            </div>
            {!isKeychainMode && (
              <input
                type="password"
                value={oldPw}
                onChange={(e) => setOldPw(e.target.value)}
                placeholder="Current master password"
                className="w-full rounded-lg bg-slate-900 border border-slate-800 px-3 py-1.5 text-slate-100 focus:outline-none focus:border-emerald-500"
              />
            )}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              <input
                type="password"
                value={newPw}
                onChange={(e) => setNewPw(e.target.value)}
                placeholder="New password (>=6 chars)"
                className="w-full rounded-lg bg-slate-900 border border-slate-800 px-3 py-1.5 text-slate-100 focus:outline-none focus:border-emerald-500"
              />
              <input
                type="password"
                value={confirmPw}
                onChange={(e) => setConfirmPw(e.target.value)}
                placeholder="Confirm new password"
                className="w-full rounded-lg bg-slate-900 border border-slate-800 px-3 py-1.5 text-slate-100 focus:outline-none focus:border-emerald-500"
              />
            </div>
            <button
              type="submit"
              disabled={busy}
              className="px-3 py-1.5 rounded-lg bg-slate-800 text-slate-100 hover:bg-slate-700 font-medium disabled:opacity-50"
            >
              Update Master Password
            </button>
          </form>

          {/* Rotate DEK */}
          <form
            onSubmit={handleRotateDek}
            className="rounded-lg bg-slate-950 border border-slate-800 p-3 space-y-2.5"
          >
            <div className="font-semibold text-slate-200 inline-flex items-center gap-1.5">
              <RefreshCw className="w-3.5 h-3.5 text-sky-400" />
              Rotate Data Encryption Key (DEK)
            </div>
            <p className="text-[11px] text-slate-400">
              Generates a new 256-bit DEK and re-encrypts all stored secrets with fresh AES-GCM nonces.
            </p>
            {!isKeychainMode && (
              <input
                type="password"
                value={rotatePw}
                onChange={(e) => setRotatePw(e.target.value)}
                placeholder="Confirm current master password to rotate DEK"
                className="w-full rounded-lg bg-slate-900 border border-slate-800 px-3 py-1.5 text-slate-100 focus:outline-none focus:border-sky-500"
              />
            )}
            <button
              type="submit"
              disabled={busy || (!isKeychainMode && !rotatePw)}
              className="px-3 py-1.5 rounded-lg bg-sky-500/20 border border-sky-500/40 text-sky-300 hover:bg-sky-500/30 font-medium disabled:opacity-50"
            >
              Rotate DEK Now
            </button>
          </form>

          {feedback && (
            <div
              className={`rounded-lg px-3 py-2 border flex items-start gap-2 ${
                feedback.ok
                  ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-200"
                  : "bg-rose-500/10 border-rose-500/30 text-rose-200"
              }`}
            >
              {feedback.ok ? (
                <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5 text-emerald-400" />
              ) : (
                <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-rose-400" />
              )}
              <span>{feedback.msg}</span>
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
