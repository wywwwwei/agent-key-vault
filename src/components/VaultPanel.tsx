import React, { useState } from "react";
import {
  Check,
  Copy,
  Globe,
  KeyRound,
  Lock,
  Plus,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import { RedactedSecretView } from "../core/enclaveVault";
import { CredentialPolicy, ServiceKind } from "../core/types";

interface VaultPanelProps {
  secrets: RedactedSecretView[];
  onAddClick: () => void;
  onUpdatePolicy: (credentialId: string, policy: CredentialPolicy) => Promise<void>;
  onDeleteSecret: (credentialId: string) => Promise<void>;
}

const SERVICE_BADGE: Record<ServiceKind, { label: string; color: string }> = {
  github: {
    label: "GitHub",
    color: "bg-slate-800 text-slate-200 border-slate-700",
  },
  email: {
    label: "Email",
    color: "bg-sky-500/15 text-sky-300 border-sky-500/30",
  },
  llm: {
    label: "LLM",
    color: "bg-violet-500/15 text-violet-300 border-violet-500/30",
  },
  slack: {
    label: "Slack",
    color: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  },
  custom: {
    label: "API",
    color: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  },
};

export const VaultPanel: React.FC<VaultPanelProps> = ({
  secrets,
  onAddClick,
  onUpdatePolicy,
  onDeleteSecret,
}) => {
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const handleCopyPlaceholder = async (id: string, placeholder: string) => {
    try {
      await navigator.clipboard.writeText(placeholder);
      setCopiedId(id);
      setTimeout(() => setCopiedId(null), 1500);
    } catch {
      // Clipboard access may be restricted in some environments
    }
  };

  const toggleFlag = async (
    secret: RedactedSecretView,
    patch: Partial<CredentialPolicy["flags"]>
  ) => {
    setBusyId(secret.id);
    try {
      const nextFlags = { ...secret.policy.flags, ...patch };
      if (patch.readOnly === true) {
        nextFlags.allowRead = true;
        nextFlags.allowWrite = false;
        nextFlags.allowCommentOrLabel = false;
      }
      await onUpdatePolicy(secret.id, {
        ...secret.policy,
        flags: nextFlags,
      });
    } finally {
      setBusyId(null);
    }
  };

  return (
    <section className="space-y-3">
      <div className="flex items-center justify-between gap-2">
        <div>
          <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-1.5">
            <Lock className="w-4 h-4 text-emerald-400" />
            TEE Encrypted Credential Vault
          </h2>
          <p className="text-[11px] text-slate-400 mt-0.5">
            Plaintext secrets are sealed with AES-256-GCM. Agents only reference placeholders under checked permissions.
          </p>
        </div>

        <button
          type="button"
          onClick={onAddClick}
          className="inline-flex items-center gap-1 text-xs font-semibold px-3 py-1.5 rounded-lg bg-emerald-500 text-slate-950 hover:bg-emerald-400 transition-colors shrink-0"
        >
          <Plus className="w-3.5 h-3.5" />
          Add Secret
        </button>
      </div>

      {secrets.length === 0 ? (
        <div className="rounded-xl border border-dashed border-slate-800 bg-slate-900/40 p-6 text-center space-y-2">
          <KeyRound className="w-6 h-6 text-slate-500 mx-auto" />
          <p className="text-xs text-slate-400">
            Your vault is empty. Click &ldquo;Add Secret&rdquo; to seal any API Key, OAuth Token, or service credential.
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {secrets.map((secret) => {
            const badge = SERVICE_BADGE[secret.service];
            const isBusy = busyId === secret.id;
            return (
              <div
                key={secret.id}
                className="rounded-xl bg-slate-900/75 border border-slate-800 p-3.5 space-y-3 transition-colors hover:border-slate-700"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="space-y-1 min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span
                        className={`text-[10px] font-mono px-1.5 py-0.5 rounded border ${badge.color}`}
                      >
                        {badge.label}
                      </span>
                      <span className="text-xs font-semibold text-slate-100 truncate">
                        {secret.name}
                      </span>
                      <span className="text-[10px] font-mono text-slate-500">
                        v{secret.version} · ••••{secret.last4}
                      </span>
                    </div>

                    <div className="flex items-center gap-1.5 flex-wrap">
                      <button
                        type="button"
                        onClick={() =>
                          handleCopyPlaceholder(secret.id, secret.placeholder)
                        }
                        className="inline-flex items-center gap-1 text-[11px] font-mono px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-emerald-400 hover:border-emerald-500/40"
                        title="Copy AI-visible placeholder"
                      >
                        <span>{secret.placeholder}</span>
                        {copiedId === secret.id ? (
                          <Check className="w-3 h-3 text-emerald-400" />
                        ) : (
                          <Copy className="w-3 h-3 text-slate-500" />
                        )}
                      </button>

                      {secret.syncedToT3n && (
                        <span className="text-[10px] px-1.5 py-0.5 rounded bg-emerald-500/10 text-emerald-300 border border-emerald-500/25">
                          T3N Synced
                        </span>
                      )}
                    </div>
                  </div>

                  <button
                    type="button"
                    disabled={isBusy}
                    onClick={() => onDeleteSecret(secret.id)}
                    className="text-slate-500 hover:text-rose-400 p-1 rounded transition-colors"
                    title="Revoke and delete credential"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>

                {/* Permission Checkboxes */}
                <div className="rounded-lg bg-slate-950/80 border border-slate-800/80 p-2.5 space-y-2">
                  <div className="flex items-center justify-between text-[11px]">
                    <span className="text-slate-400 font-medium">Permission Guardrails</span>
                    {secret.policy.flags.readOnly ? (
                      <span className="inline-flex items-center gap-1 text-emerald-400 font-medium">
                        <ShieldCheck className="w-3 h-3" />
                        Read-Only Locked
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-amber-300 font-medium">
                        <ShieldAlert className="w-3 h-3" />
                        Scoped Writes Enabled
                      </span>
                    )}
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 text-[11px]">
                    <label className="flex items-center gap-2 text-slate-200 cursor-pointer">
                      <input
                        type="checkbox"
                        disabled={isBusy}
                        checked={secret.policy.flags.readOnly}
                        onChange={(e) =>
                          toggleFlag(secret, { readOnly: e.target.checked })
                        }
                        className="rounded border-slate-700 bg-slate-900 text-emerald-500"
                      />
                      <span>Read-Only (GET Only)</span>
                    </label>

                    <label className="flex items-center gap-2 text-slate-300 cursor-pointer">
                      <input
                        type="checkbox"
                        disabled={isBusy}
                        checked={secret.policy.flags.blockDelete}
                        onChange={(e) =>
                          toggleFlag(secret, { blockDelete: e.target.checked })
                        }
                        className="rounded border-slate-700 bg-slate-900 text-emerald-500"
                      />
                      <span>Hard-Block DELETE</span>
                    </label>

                    {!secret.policy.flags.readOnly && (
                      <>
                        <label className="flex items-center gap-2 text-slate-300 cursor-pointer">
                          <input
                            type="checkbox"
                            disabled={isBusy}
                            checked={secret.policy.flags.allowCommentOrLabel}
                            onChange={(e) =>
                              toggleFlag(secret, {
                                allowCommentOrLabel: e.target.checked,
                              })
                            }
                            className="rounded border-slate-700 bg-slate-900 text-emerald-500"
                          />
                          <span>Allow Comments / Labels</span>
                        </label>

                        <label className="flex items-center gap-2 text-slate-300 cursor-pointer">
                          <input
                            type="checkbox"
                            disabled={isBusy}
                            checked={secret.policy.flags.allowWrite}
                            onChange={(e) =>
                              toggleFlag(secret, { allowWrite: e.target.checked })
                            }
                            className="rounded border-slate-700 bg-slate-900 text-emerald-500"
                          />
                          <span>Allow POST/PUT Writes</span>
                        </label>
                      </>
                    )}
                  </div>

                  <div className="flex items-center gap-1.5 pt-1 border-t border-slate-800/70 text-[10px] text-slate-400 flex-wrap">
                    <Globe className="w-3 h-3 text-slate-500 shrink-0" />
                    <span>Egress Allowlist:</span>
                    {secret.policy.allowedHosts.map((host) => (
                      <span
                        key={host}
                        className="font-mono px-1.5 py-0.5 rounded bg-slate-900 text-slate-300 border border-slate-800"
                      >
                        {host}
                      </span>
                    ))}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
};
