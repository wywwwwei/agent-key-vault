import React, { useCallback, useId, useState } from "react";
import { AlertTriangle, CheckCircle2, KeyRound, RefreshCw, ShieldAlert, Timer } from "lucide-react";
import {
  MIN_MASTER_PASSWORD_LENGTH,
  type VaultLockStatus,
} from "@agent-key-vault/client-vaultd-api";
import { useI18n } from "../i18n";
import { Dialog } from "./Dialog";

interface VaultSecurityModalProps {
  open: boolean;
  onClose: () => void;
  status: VaultLockStatus;
  onSetIdleTimeout: (ms: number) => Promise<void> | void;
  onChangePassword: (oldPassword: string, newPassword: string) => Promise<void>;
  onRotateDek: (password?: string) => Promise<void>;
}

const IDLE_PRESETS = [
  { min: 1, ms: 60_000 },
  { min: 5, ms: 5 * 60_000 },
  { min: 15, ms: 15 * 60_000 },
  { min: 30, ms: 30 * 60_000 },
  { min: 0, ms: 0 },
];

export const VaultSecurityModal: React.FC<VaultSecurityModalProps> = ({
  open,
  onClose,
  status,
  onSetIdleTimeout,
  onChangePassword,
  onRotateDek,
}) => {
  const { t } = useI18n();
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
      setFeedback({ ok: true, msg: t("security.idleUpdated", { min: Math.round(ms / 60_000) }) });
    } catch (err) {
      setFeedback({
        ok: false,
        msg: err instanceof Error ? err.message : t("security.errIdleUpdate"),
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
      setFeedback({ ok: true, msg: t("security.idleDisabled") });
    } catch (err) {
      setFeedback({
        ok: false,
        msg: err instanceof Error ? err.message : t("security.errIdleDisable"),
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
        msg: t("security.errPwMin", { min: MIN_MASTER_PASSWORD_LENGTH }),
      });
      return;
    }
    if (newPw !== confirmPw) {
      setFeedback({ ok: false, msg: t("security.errPwMismatch") });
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
        msg: t("security.pwUpdated"),
      });
    } catch (err) {
      setFeedback({
        ok: false,
        msg: err instanceof Error ? err.message : t("security.errPwUpdate"),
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
        msg: t("security.rotateSuccess"),
      });
    } catch (err) {
      setFeedback({
        ok: false,
        msg: err instanceof Error ? err.message : t("security.errRotate"),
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
      title={t("security.title")}
      icon={<KeyRound className="w-4 h-4 text-emerald-400 shrink-0" />}
    >
      <div className="space-y-4">
        {/* Idle Auto-Lock */}
        <div className="rounded-lg bg-slate-950 border border-slate-800 p-3.5 space-y-2.5">
          <div className="flex items-center justify-between">
            <span className="font-semibold text-slate-200 inline-flex items-center gap-1.5 text-xs sm:text-sm">
              <Timer className="w-3.5 h-3.5 text-emerald-400" />
              {t("security.idleTitle")}
            </span>
            <span className="font-mono text-xs text-slate-400">
              {t("security.kdfLabel", { kdf: status.kdfAlgorithm ?? t("security.kdfNone") })}
            </span>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {IDLE_PRESETS.map((opt) => (
              <button
                key={opt.ms}
                type="button"
                disabled={busy}
                onClick={() => void handleSelectIdle(opt.ms)}
                className={`min-h-[38px] px-3 py-1.5 rounded-md border text-xs ${
                  status.idleTimeoutMs === opt.ms
                    ? "bg-emerald-500/20 border-emerald-500/50 text-emerald-300"
                    : "bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200"
                }`}
              >
                {opt.ms === 0 ? t("security.presetOff") : t("security.presetMin", { min: opt.min })}
              </button>
            ))}
          </div>
          {confirmDisableIdle && (
            <div className="rounded-lg bg-amber-500/10 border border-amber-500/35 p-2.5 text-xs text-amber-200 space-y-2">
              <div className="flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                <span>{t("security.disableIdleWarn")}</span>
              </div>
              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setConfirmDisableIdle(false)}
                  className="px-2.5 py-1 rounded bg-slate-800 text-slate-300"
                >
                  {t("security.keepTimerBtn")}
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void confirmOffIdle()}
                  className="px-2.5 py-1 rounded bg-amber-500 text-slate-950 font-semibold"
                >
                  {t("security.confirmDisableBtn")}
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
              ? t("security.switchToPasswordTitle")
              : t("security.changePasswordTitle")}
          </div>
          {!isKeychainMode && (
            <div>
              <label htmlFor={`${formId}-oldpw`} className="sr-only">
                {t("security.oldPwAria")}
              </label>
              <input
                id={`${formId}-oldpw`}
                type="password"
                autoComplete="current-password"
                value={oldPw}
                onChange={(e) => setOldPw(e.target.value)}
                placeholder={t("security.oldPwPlaceholder")}
                className="w-full min-h-[40px] rounded-lg bg-slate-900 border border-slate-800 px-3 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-emerald-500"
              />
            </div>
          )}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            <div>
              <label htmlFor={`${formId}-newpw`} className="sr-only">
                {t("security.newPwAria")}
              </label>
              <input
                id={`${formId}-newpw`}
                type="password"
                autoComplete="new-password"
                value={newPw}
                onChange={(e) => setNewPw(e.target.value)}
                placeholder={t("security.newPwPlaceholder", { min: MIN_MASTER_PASSWORD_LENGTH })}
                className="w-full min-h-[40px] rounded-lg bg-slate-900 border border-slate-800 px-3 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-emerald-500"
              />
            </div>
            <div>
              <label htmlFor={`${formId}-confirmpw`} className="sr-only">
                {t("security.confirmPwAria")}
              </label>
              <input
                id={`${formId}-confirmpw`}
                type="password"
                autoComplete="new-password"
                value={confirmPw}
                onChange={(e) => setConfirmPw(e.target.value)}
                placeholder={t("security.confirmPwPlaceholder")}
                className="w-full min-h-[40px] rounded-lg bg-slate-900 border border-slate-800 px-3 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-emerald-500"
              />
            </div>
          </div>
          <button
            type="submit"
            disabled={busy}
            className="min-h-[40px] px-3.5 py-1.5 rounded-lg bg-slate-800 text-xs text-slate-100 hover:bg-slate-700 font-medium disabled:opacity-50"
          >
            {t("security.updatePwBtn")}
          </button>
        </form>

        {/* Rotate DEK */}
        <form
          onSubmit={handleRotateDek}
          className="rounded-lg bg-slate-950 border border-slate-800 p-3.5 space-y-2.5"
        >
          <div className="font-semibold text-slate-200 inline-flex items-center gap-1.5 text-xs sm:text-sm">
            <RefreshCw className="w-3.5 h-3.5 text-sky-400" />
            {t("security.rotateTitle")}
          </div>
          <p className="text-xs text-slate-400">{t("security.rotateDesc")}</p>
          {!isKeychainMode && (
            <div>
              <label htmlFor={`${formId}-rotpw`} className="sr-only">
                {t("security.rotatePwAria")}
              </label>
              <input
                id={`${formId}-rotpw`}
                type="password"
                autoComplete="current-password"
                value={rotatePw}
                onChange={(e) => setRotatePw(e.target.value)}
                placeholder={t("security.rotatePwPlaceholder")}
                className="w-full min-h-[40px] rounded-lg bg-slate-900 border border-slate-800 px-3 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-sky-500"
              />
            </div>
          )}
          <button
            type="submit"
            disabled={busy || (!isKeychainMode && !rotatePw)}
            className="min-h-[40px] px-3.5 py-1.5 rounded-lg bg-sky-500/20 border border-sky-500/40 text-xs text-sky-300 hover:bg-sky-500/30 font-medium disabled:opacity-50"
          >
            {t("security.rotateBtn")}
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
            {t("security.closeBtn")}
          </button>
        </div>
      </div>
    </Dialog>
  );
};
