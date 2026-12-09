import React, { useCallback, useId, useState } from "react";
import { AlertTriangle, CheckCircle2, KeyRound, RefreshCw, ShieldAlert, Timer } from "lucide-react";
import { VaultLockStatus } from "../../../vaultd/src/domain/types";
import { Dialog } from "./Dialog";

interface VaultSecurityModalProps {
  open: boolean;
  onClose: () => void;
  status: VaultLockStatus;
  onSetIdleTimeout: (ms: number) => Promise<void> | void;
  onChangePassword: (oldPassword: string, newPassword: string) => Promise<void>;
  onRotateDek: (password?: string) => Promise<void>;
}

const MIN_MASTER_PASSWORD_LENGTH = 12;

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
  const formId = useId();
  const [oldPw, setOldPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [confirmPw, setConfirmPw] = useState("");
  const [rotatePw, setRotatePw] = useState("");
  const [confirmDisableIdle, setConfirmDisableIdle] = useState(false);
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<{ ok: boolean; msg: string } | null>(null);

  const resetSensitiveState = useCallback(() => {
    setOldPw("");
    setNewPw("");
    setConfirmPw("");
    setRotatePw("");
    setConfirmDisableIdle(false);
    setFeedback(null);
    setBusy(false);
  }, []);

  const isKeychainMode = status.kdfAlgorithm === "os-keychain";

  const handleSelectIdle = async (ms: number) => {
    setFeedback(null);
    if (ms === 0) {
      setConfirmDisableIdle(true);
      return;
    }
    setConfirmDisableIdle(false);
    setBusy(true);
    try {
      await onSetIdleTimeout(ms);
      setFeedback({ ok: true, msg: `Auto-lock timer updated to ${Math.round(ms / 60_000)} min.` });
    } catch (err) {
      setFeedback({
        ok: false,
        msg: err instanceof Error ? err.message : "Failed to update auto-lock timeout.",
      });
    } finally {
      setBusy(false);
    }
  };

  const confirmOffIdle = async () => {
    setBusy(true);
    setFeedback(null);
    try {
      await onSetIdleTimeout(0);
      setConfirmDisableIdle(false);
      setFeedback({ ok: true, msg: "Idle auto-lock disabled; lock manually when finished." });
    } catch (err) {
      setFeedback({
        ok: false,
        msg: err instanceof Error ? err.message : "Failed to disable auto-lock.",
      });
    } finally {
      setBusy(false);
    }
  };

  const handlePasswordChange = async (e: React.FormEvent) => {
    e.preventDefault();
    setFeedback(null);
    if (newPw.length < MIN_MASTER_PASSWORD_LENGTH) {
      setFeedback({
        ok: false,
        msg: `New master password must be at least ${MIN_MASTER_PASSWORD_LENGTH} characters.`,
      });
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
    <Dialog
      open={open}
      onClose={onClose}
      preventClose={busy}
      onResetSensitiveState={resetSensitiveState}
      title="Vault Key &amp; Lock Settings"
      icon={<KeyRound className="w-4 h-4 text-emerald-400 shrink-0" />}
    >
      <div className="space-y-4">
        {/* Idle Auto-Lock */}
        <div className="rounded-lg bg-slate-950 border border-slate-800 p-3.5 space-y-2.5">
          <div className="flex items-center justify-between">
            <span className="font-semibold text-slate-200 inline-flex items-center gap-1.5 text-xs sm:text-sm">
              <Timer className="w-3.5 h-3.5 text-emerald-400" />
              Idle Auto-Lock Timeout
            </span>
            <span className="font-mono text-xs text-slate-400">
              KDF: {status.kdfAlgorithm ?? "none"}
            </span>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {IDLE_PRESETS.map((opt) => (
              <button
                key={opt.label}
                type="button"
                disabled={busy}
                onClick={() => void handleSelectIdle(opt.ms)}
                className={`min-h-[38px] px-3 py-1.5 rounded-md border text-xs ${
                  status.idleTimeoutMs === opt.ms
                    ? "bg-emerald-500/20 border-emerald-500/50 text-emerald-300"
                    : "bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200"
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>
          {confirmDisableIdle && (
            <div className="rounded-lg bg-amber-500/10 border border-amber-500/35 p-2.5 text-xs text-amber-200 space-y-2">
              <div className="flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                <span>
                  Disabling auto-lock keeps the active DEK handle unlocked in memory until you click Lock manually.
                </span>
              </div>
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setConfirmDisableIdle(false)}
                  className="px-2.5 py-1 rounded bg-slate-800 text-slate-300"
                >
                  Keep Timer
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void confirmOffIdle()}
                  className="px-2.5 py-1 rounded bg-amber-500 text-slate-950 font-semibold"
                >
                  Confirm Disable Auto-Lock
                </button>
              </div>
            </div>
          )}
        </div>

        {/* Change Master Password */}
        <form
          onSubmit={handlePasswordChange}
          className="rounded-lg bg-slate-950 border border-slate-800 p-3.5 space-y-2.5"
        >
          <div className="font-semibold text-slate-200 text-xs sm:text-sm">
            {isKeychainMode
              ? "Switch from Keychain to Master Password"
              : "Change Master Password (Re-wraps DEK Only)"}
          </div>
          {!isKeychainMode && (
            <div>
              <label htmlFor={`${formId}-oldpw`} className="sr-only">
                Current master password
              </label>
              <input
                id={`${formId}-oldpw`}
                type="password"
                autoComplete="current-password"
                value={oldPw}
                onChange={(e) => setOldPw(e.target.value)}
                placeholder="Current master password"
                className="w-full min-h-[40px] rounded-lg bg-slate-900 border border-slate-800 px-3 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-emerald-500"
              />
            </div>
          )}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            <div>
              <label htmlFor={`${formId}-newpw`} className="sr-only">
                New master password
              </label>
              <input
                id={`${formId}-newpw`}
                type="password"
                autoComplete="new-password"
                value={newPw}
                onChange={(e) => setNewPw(e.target.value)}
                placeholder={`New password (>=${MIN_MASTER_PASSWORD_LENGTH} chars)`}
                className="w-full min-h-[40px] rounded-lg bg-slate-900 border border-slate-800 px-3 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-emerald-500"
              />
            </div>
            <div>
              <label htmlFor={`${formId}-confirmpw`} className="sr-only">
                Confirm new master password
              </label>
              <input
                id={`${formId}-confirmpw`}
                type="password"
                autoComplete="new-password"
                value={confirmPw}
                onChange={(e) => setConfirmPw(e.target.value)}
                placeholder="Confirm new password"
                className="w-full min-h-[40px] rounded-lg bg-slate-900 border border-slate-800 px-3 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-emerald-500"
              />
            </div>
          </div>
          <button
            type="submit"
            disabled={busy}
            className="min-h-[40px] px-3.5 py-1.5 rounded-lg bg-slate-800 text-xs text-slate-100 hover:bg-slate-700 font-medium disabled:opacity-50"
          >
            Update Master Password
          </button>
        </form>

        {/* Rotate DEK */}
        <form
          onSubmit={handleRotateDek}
          className="rounded-lg bg-slate-950 border border-slate-800 p-3.5 space-y-2.5"
        >
          <div className="font-semibold text-slate-200 inline-flex items-center gap-1.5 text-xs sm:text-sm">
            <RefreshCw className="w-3.5 h-3.5 text-sky-400" />
            Rotate Data Encryption Key (DEK)
          </div>
          <p className="text-xs text-slate-400">
            Generates a new 256-bit DEK and re-encrypts all stored secrets with fresh AES-GCM nonces.
          </p>
          {!isKeychainMode && (
            <div>
              <label htmlFor={`${formId}-rotpw`} className="sr-only">
                Confirm current master password to rotate DEK
              </label>
              <input
                id={`${formId}-rotpw`}
                type="password"
                autoComplete="current-password"
                value={rotatePw}
                onChange={(e) => setRotatePw(e.target.value)}
                placeholder="Confirm current master password to rotate DEK"
                className="w-full min-h-[40px] rounded-lg bg-slate-900 border border-slate-800 px-3 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-sky-500"
              />
            </div>
          )}
          <button
            type="submit"
            disabled={busy || (!isKeychainMode && !rotatePw)}
            className="min-h-[40px] px-3.5 py-1.5 rounded-lg bg-sky-500/20 border border-sky-500/40 text-xs text-sky-300 hover:bg-sky-500/30 font-medium disabled:opacity-50"
          >
            Rotate DEK Now
          </button>
        </form>

        {feedback && (
          <div
            className={`rounded-lg px-3 py-2 border flex items-start gap-2 text-xs ${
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
            disabled={busy}
            onClick={() => {
              resetSensitiveState();
              onClose();
            }}
            className="min-h-[44px] px-4 py-2 rounded-lg bg-slate-800 text-xs sm:text-sm text-slate-200 hover:bg-slate-700"
          >
            Close
          </button>
        </div>
      </div>
    </Dialog>
  );
};
