import React, { useState } from "react";
import { KeyRound, Lock, ShieldAlert, ShieldCheck, Unlock } from "lucide-react";
import {
  MIN_MASTER_PASSWORD_LENGTH,
  type VaultInitOptions,
  type VaultLockStatus,
} from "@agent-key-vault/client-vaultd-api";
import { useI18n } from "../i18n";

interface VaultLockGateProps {
  status: VaultLockStatus;
  onInitialize: (options: VaultInitOptions) => Promise<void>;
  onUnlock: (password?: string) => Promise<void>;
}

export const VaultLockGate: React.FC<VaultLockGateProps> = ({
  status,
  onInitialize,
  onUnlock,
}) => {
  const { t } = useI18n();
  const [initMode, setInitMode] = useState<"keychain" | "password">(
    status.keychainAvailable ? "keychain" : "password"
  );
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleInitSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (initMode === "password") {
      if (password.length < MIN_MASTER_PASSWORD_LENGTH) {
        setError(t("lockGate.errMinLength", { min: MIN_MASTER_PASSWORD_LENGTH }));
        return;
      }
      if (password !== confirmPassword) {
        setError(t("lockGate.errMismatch"));
        return;
      }
    }

    setBusy(true);
    try {
      await onInitialize({
        mode: initMode,
        masterPassword: initMode === "password" ? password : undefined,
        kdfAlgorithm: "argon2id",
      });
      setPassword("");
      setConfirmPassword("");
    } catch (err) {
      setError(err instanceof Error ? err.message : t("lockGate.errInit"));
    } finally {
      setBusy(false);
    }
  };

  const handleUnlockSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await onUnlock(status.kdfAlgorithm === "os-keychain" ? undefined : password);
      setPassword("");
    } catch (err) {
      setError(err instanceof Error ? err.message : t("lockGate.errUnlock"));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="w-full max-w-xl mx-auto rounded-2xl bg-slate-900/90 border border-slate-800 p-6 sm:p-8 shadow-2xl space-y-6">
      {status.recoveryMode || status.corrupted ? (
        <div className="space-y-4">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-rose-500/15 border border-rose-500/30 flex items-center justify-center text-rose-400">
              <ShieldAlert className="w-5 h-5" />
            </div>
            <div>
              <h2 className="text-base font-semibold text-slate-100">
                {t("lockGate.recoveryTitle")}
              </h2>
              <p className="text-xs text-slate-400">
                {t("lockGate.recoverySubtitle")}
              </p>
            </div>
          </div>

          <div className="rounded-lg bg-rose-950/50 border border-rose-500/40 px-3 py-2.5 text-xs text-rose-200 space-y-1">
            <div className="font-mono font-semibold">
              {status.errorCode || "VAULT_CORRUPTED"}
            </div>
            <div>{status.errorMessage || t("lockGate.recoveryDefaultError")}</div>
          </div>

          <div className="rounded-lg bg-slate-950/70 border border-slate-800 px-3 py-2.5 text-[11px] text-slate-300 space-y-1">
            <p className="font-medium text-slate-200">{t("lockGate.recoveryStepsTitle")}</p>
            <p>
              {t("lockGate.recoveryStep1Prefix")}{" "}
              <code className="text-slate-200">~/.agent-key-vault/vault.json</code>{" "}
              {t("lockGate.recoveryStep1Suffix")}
            </p>
            <p>
              {t("lockGate.recoveryStep2Prefix")}
              <code className="text-slate-200">chmod 600</code>
              {t("lockGate.recoveryStep2Suffix")}
            </p>
            <p>{t("lockGate.recoveryStep3")}</p>
          </div>
        </div>
      ) : !status.initialized ? (
        <>
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-emerald-500/15 border border-emerald-500/30 flex items-center justify-center text-emerald-400">
              <ShieldCheck className="w-5 h-5" />
            </div>
            <div>
              <h2 className="text-base font-semibold text-slate-100">
                {t("lockGate.initTitle")}
              </h2>
              <p className="text-xs text-slate-400">
                {t("lockGate.initSubtitlePrefix")}{" "}
                <code className="text-slate-300">vault.json</code>.
              </p>
            </div>
          </div>

          <form onSubmit={handleInitSubmit} className="space-y-4 text-xs">
            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                disabled={!status.keychainAvailable}
                onClick={() => setInitMode("keychain")}
                className={`p-2.5 rounded-xl border text-left transition-colors ${
                  initMode === "keychain" && status.keychainAvailable
                    ? "bg-emerald-500/15 border-emerald-500/50 text-emerald-200"
                    : "bg-slate-950 border-slate-800 text-slate-400 disabled:opacity-40"
                }`}
              >
                <div className="font-semibold">{t("lockGate.keychainTitle")}</div>
                <div className="text-[10px] text-slate-400 mt-0.5">
                  {status.keychainAvailable
                    ? t("lockGate.keychainRecommended", { platform: status.keychainPlatform })
                    : t("lockGate.keychainUnavailable")}
                </div>
              </button>

              <button
                type="button"
                onClick={() => setInitMode("password")}
                className={`p-2.5 rounded-xl border text-left transition-colors ${
                  initMode === "password" || !status.keychainAvailable
                    ? "bg-emerald-500/15 border-emerald-500/50 text-emerald-200"
                    : "bg-slate-950 border-slate-800 text-slate-400"
                }`}
              >
                <div className="font-semibold">{t("lockGate.passwordTitle")}</div>
                <div className="text-[10px] text-slate-400 mt-0.5">
                  {t("lockGate.passwordKdf")}
                </div>
              </button>
            </div>

            {(initMode === "password" || !status.keychainAvailable) && (
              <div className="space-y-2.5">
                {!status.keychainAvailable && (
                  <p className="text-[11px] text-amber-300 bg-amber-500/10 border border-amber-500/30 rounded-lg px-3 py-2">
                    {t("lockGate.noKeychainHint")}
                  </p>
                )}
                <div>
                  <label className="block text-slate-400 mb-1">
                    {t("lockGate.masterPwMinLabel", { min: MIN_MASTER_PASSWORD_LENGTH })}
                  </label>
                  <input
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder={t("lockGate.masterPwPlaceholder")}
                    className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-slate-100 focus:outline-none focus:border-emerald-500"
                  />
                </div>
                <div>
                  <label className="block text-slate-400 mb-1">
                    {t("lockGate.confirmPwLabel")}
                  </label>
                  <input
                    type="password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    placeholder={t("lockGate.confirmPwPlaceholder")}
                    className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-slate-100 focus:outline-none focus:border-emerald-500"
                  />
                </div>
              </div>
            )}

            {error && (
              <div className="rounded-lg px-3 py-2 bg-rose-500/10 border border-rose-500/35 text-rose-200 flex items-start gap-2">
                <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-rose-400" />
                <span>{error}</span>
              </div>
            )}

            <button
              type="submit"
              disabled={busy}
              className="w-full py-2.5 rounded-lg bg-emerald-500 text-slate-950 font-semibold hover:bg-emerald-400 disabled:opacity-50"
            >
              {busy ? t("lockGate.initBusyBtn") : t("lockGate.initBtn")}
            </button>
          </form>
        </>
      ) : (
        <>
          <div className="flex items-center gap-3.5">
            <div className="w-12 h-12 rounded-xl bg-amber-500/15 border border-amber-500/30 flex items-center justify-center text-amber-400">
              <Lock className="w-6 h-6" />
            </div>
            <div>
              <h2 className="text-lg sm:text-xl font-semibold text-slate-100">
                {t("lockGate.lockedTitle")}
              </h2>
              <p className="text-sm text-slate-400">
                {t("lockGate.lockedSubtitle", {
                  count: status.secretCount,
                  unit:
                    status.secretCount === 1
                      ? t("lockGate.secretSingular")
                      : t("lockGate.secretPlural"),
                })}{" "}
                <code className="text-emerald-300">{status.kdfAlgorithm}</code>
              </p>
            </div>
          </div>

          <form onSubmit={handleUnlockSubmit} className="space-y-4 text-sm">
            {status.kdfAlgorithm !== "os-keychain" ? (
              <div>
                <label className="block text-slate-300 font-medium mb-1.5">
                  {t("lockGate.unlockPwLabel")}
                </label>
                <div className="relative">
                  <input
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder={t("lockGate.unlockPwPlaceholder")}
                    autoFocus
                    className="w-full rounded-xl bg-slate-950 border border-slate-800 pl-4 pr-10 py-3 text-base text-slate-100 focus:outline-none focus:border-emerald-500"
                  />
                  <KeyRound className="w-4 h-4 text-slate-500 absolute right-3.5 top-3.5" />
                </div>
              </div>
            ) : (
              <p className="text-slate-300 bg-slate-950 border border-slate-800 rounded-xl px-4 py-3">
                {t("lockGate.keychainUnlockHintPrefix")}
                <code className="text-emerald-300">{status.keychainPlatform}</code>
                {t("lockGate.keychainUnlockHintSuffix")}
              </p>
            )}

            {error && (
              <div className="rounded-xl px-4 py-3 bg-rose-500/10 border border-rose-500/35 text-rose-200 flex items-start gap-2.5">
                <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-rose-400" />
                <span>{error}</span>
              </div>
            )}

            <button
              type="submit"
              disabled={busy || (status.kdfAlgorithm !== "os-keychain" && !password)}
              className="w-full inline-flex items-center justify-center gap-2 py-3 text-base rounded-xl bg-emerald-500 text-slate-950 font-semibold hover:bg-emerald-400 disabled:opacity-50"
            >
              <Unlock className="w-4 h-4" />
              {busy ? t("lockGate.unlockBusyBtn") : t("lockGate.unlockBtn")}
            </button>
          </form>
        </>
      )}
    </div>
  );
};
