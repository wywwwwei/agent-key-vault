import React, { useId, useState } from "react";
import { AlertTriangle, ShieldAlert, Trash2 } from "lucide-react";
import type { RedactedSecretView } from "@agent-key-vault/client-vaultd-api";
import { useI18n } from "../i18n";
import { Dialog } from "./Dialog";

interface DeleteCredentialDialogProps {
  secret: RedactedSecretView | null;
  onClose: () => void;
  onConfirmDelete: (credentialId: string) => Promise<void>;
}

export const DeleteCredentialDialog: React.FC<DeleteCredentialDialogProps> = ({
  secret,
  onClose,
  onConfirmDelete,
}) => {
  const { t } = useI18n();
  const inputId = useId();
  const [confirmName, setConfirmName] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const resetSensitiveState = () => {
    setConfirmName("");
    setError(null);
    setPending(false);
  };

  const nameMatches = Boolean(secret && confirmName.trim() === secret.name.trim());

  const handleConfirm = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!secret || !nameMatches || pending) return;
    setError(null);
    setPending(true);
    try {
      await onConfirmDelete(secret.id);
      resetSensitiveState();
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : t("deleteDialog.errFailed"));
    } finally {
      setPending(false);
    }
  };

  return (
    <Dialog
      open={Boolean(secret)}
      onClose={onClose}
      preventClose={pending}
      onResetSensitiveState={resetSensitiveState}
      title={t("deleteDialog.title")}
      icon={<AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />}
    >
      {secret && (
        <form onSubmit={handleConfirm} className="space-y-4">
          <div className="rounded-lg bg-rose-500/10 border border-rose-500/35 p-3.5 space-y-1.5 text-xs sm:text-sm text-rose-100">
            <div className="font-semibold flex items-center gap-1.5 text-rose-200">
              <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0" />
              {t("deleteDialog.warningTitle")}
            </div>
            <p className="text-rose-200/90 leading-relaxed text-xs">
              {t("deleteDialog.warningBody1")}{" "}
              <code className="font-mono text-rose-300">VAULT_DELETE</code>{" "}
              {t("deleteDialog.warningBody2")}{" "}
              <code className="font-mono text-emerald-300">{secret.placeholder}</code>{" "}
              {t("deleteDialog.warningBody3")}
            </p>
          </div>

          <div className="rounded-lg bg-slate-950 border border-slate-800 p-3 space-y-1.5 text-xs">
            <div className="flex justify-between gap-2">
              <span className="text-slate-400">{t("deleteDialog.nameLabel")}</span>
              <span className="font-semibold text-slate-100">{secret.name}</span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-slate-400">{t("deleteDialog.placeholderLabel")}</span>
              <code className="font-mono text-emerald-300">{secret.placeholder}</code>
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-slate-400">{t("deleteDialog.profileLabel")}</span>
              <span className="font-mono text-sky-300">
                {secret.credentialBinding?.profileId || "local-vault"}
              </span>
            </div>
          </div>

          <div>
            <label htmlFor={inputId} className="block text-xs text-slate-300 mb-1.5">
              {t("deleteDialog.confirmPromptPrefix")}{" "}
              <strong className="text-slate-100 font-mono">{secret.name}</strong>{" "}
              {t("deleteDialog.confirmPromptSuffix")}
            </label>
            <input
              id={inputId}
              type="text"
              autoComplete="off"
              disabled={pending}
              value={confirmName}
              onChange={(e) => setConfirmName(e.target.value)}
              placeholder={secret.name}
              className="w-full min-h-[44px] rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-xs sm:text-sm text-slate-100 focus:outline-none focus:border-rose-500"
            />
          </div>

          {error && (
            <div className="rounded-lg bg-rose-500/15 border border-rose-500/40 px-3 py-2 text-xs text-rose-200">
              {error}
            </div>
          )}

          <div className="flex items-center justify-end gap-2 pt-1">
            <button
              type="button"
              disabled={pending}
              onClick={() => {
                resetSensitiveState();
                onClose();
              }}
              className="min-h-[44px] px-4 py-2 rounded-lg border border-slate-700 text-xs sm:text-sm text-slate-300 hover:bg-slate-800 disabled:opacity-50"
            >
              {t("credentials.cancelBtn")}
            </button>
            <button
              type="submit"
              disabled={!nameMatches || pending}
              className="min-h-[44px] inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-rose-500 text-white text-xs sm:text-sm font-semibold hover:bg-rose-400 disabled:opacity-40"
            >
              <Trash2 className="w-4 h-4" />
              {pending ? t("deleteDialog.submittingBtn") : t("deleteDialog.submitBtn")}
            </button>
          </div>
        </form>
      )}
    </Dialog>
  );
};
