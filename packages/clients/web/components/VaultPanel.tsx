import React, { useState } from "react";
import {
  Check,
  Copy,
  FlaskConical,
  Globe,
  KeyRound,
  Lock,
  Pencil,
  Plus,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import type {
  CredentialPolicy,
  RedactedSecretView,
  ServiceKind,
} from "@agent-key-vault/client-vaultd-api";
import { DeleteCredentialDialog } from "./DeleteCredentialDialog";

interface VaultPanelProps {
  secrets: RedactedSecretView[];
  onAddClick: () => void;
  onUpdatePolicy: (credentialId: string, policy: CredentialPolicy) => Promise<void>;
  onDeleteSecret: (credentialId: string) => Promise<void>;
  onTestSecret: (secret: RedactedSecretView) => void;
  onOpenProfiles?: (credentialId?: string) => void;
  onNotify?: (msg: string) => void;
}

const SERVICE_BADGE: Record<ServiceKind, { label: string; color: string }> = {
  custom: {
    label: "API",
    color: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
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
  github: {
    label: "GitHub",
    color: "bg-slate-800 text-slate-200 border-slate-700",
  },
};

export const VaultPanel: React.FC<VaultPanelProps> = ({
  secrets,
  onAddClick,
  onUpdatePolicy,
  onDeleteSecret,
  onTestSecret,
  onOpenProfiles,
  onNotify,
}) => {
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [panelError, setPanelError] = useState<string | null>(null);
  const [deletingSecret, setDeletingSecret] = useState<RedactedSecretView | null>(null);
  const [editingHostsId, setEditingHostsId] = useState<string | null>(null);
  const [hostsDraft, setHostsDraft] = useState("");
  const [prefixesDraft, setPrefixesDraft] = useState("");

  const handleCopyPlaceholder = async (id: string, placeholder: string) => {
    try {
      await navigator.clipboard.writeText(placeholder);
      setCopiedId(id);
      onNotify?.(`Copied placeholder ${placeholder}`);
      setTimeout(() => setCopiedId(null), 1500);
    } catch {
      onNotify?.("Clipboard permission blocked by browser.");
    }
  };

  const toggleFlag = async (
    secret: RedactedSecretView,
    patch: Partial<CredentialPolicy["flags"]>
  ) => {
    setBusyId(secret.id);
    setPanelError(null);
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
    } catch (err) {
      setPanelError(err instanceof Error ? err.message : "Failed to update credential policy.");
    } finally {
      setBusyId(null);
    }
  };

  const startEditDomains = (secret: RedactedSecretView) => {
    setEditingHostsId(secret.id);
    setHostsDraft(secret.policy.allowedHosts.join(", "));
    setPrefixesDraft(secret.policy.allowedPathPrefixes.join(", "));
  };

  const saveEditDomains = async (secret: RedactedSecretView) => {
    setBusyId(secret.id);
    setPanelError(null);
    try {
      const allowedHosts = hostsDraft
        .split(",")
        .map((h) => h.trim().toLowerCase())
        .filter(Boolean);
      const allowedPathPrefixes = prefixesDraft
        .split(",")
        .map((p) => p.trim())
        .filter(Boolean);
      await onUpdatePolicy(secret.id, {
        ...secret.policy,
        allowedHosts,
        allowedPathPrefixes,
      });
      setEditingHostsId(null);
    } catch (err) {
      setPanelError(err instanceof Error ? err.message : "Failed to save domain rules.");
    } finally {
      setBusyId(null);
    }
  };

  return (
    <section className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base sm:text-lg font-semibold text-slate-100 flex items-center gap-2">
            <Lock className="w-5 h-5 text-emerald-400" />
            Credentials &amp; Domain Policies
          </h2>
          <p className="text-xs sm:text-sm text-slate-400 mt-1">
            Secrets are sealed with AES-256-GCM. Agents see placeholders only and must satisfy your host &amp; method rules.
          </p>
        </div>

        <button
          type="button"
          onClick={onAddClick}
          className="min-h-[44px] inline-flex items-center gap-1.5 text-sm font-semibold px-4 py-2 rounded-lg bg-emerald-500 text-slate-950 hover:bg-emerald-400 transition-colors shrink-0"
        >
          <Plus className="w-4 h-4" />
          Add Secret
        </button>
      </div>

      {panelError && (
        <div className="rounded-lg bg-rose-500/10 border border-rose-500/35 px-3.5 py-2.5 text-xs sm:text-sm text-rose-200">
          {panelError}
        </div>
      )}

      {secrets.length === 0 ? (
        <div className="rounded-2xl border border-dashed border-slate-800 bg-slate-900/40 p-10 text-center space-y-3">
          <KeyRound className="w-8 h-8 text-slate-500 mx-auto" />
          <p className="text-sm text-slate-400 max-w-md mx-auto">
            Your vault is empty. Click &ldquo;Add Secret&rdquo; to seal any API Key, OAuth Token, or service credential.
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
          {secrets.map((secret) => {
            const badge = SERVICE_BADGE[secret.service];
            const isBusy = busyId === secret.id;
            const isEditing = editingHostsId === secret.id;
            return (
              <div
                key={secret.id}
                className="rounded-xl bg-slate-900/80 border border-slate-800 p-4 space-y-3.5 transition-colors hover:border-slate-700"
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

                      <button
                        type="button"
                        onClick={() => onOpenProfiles?.(secret.id)}
                        className="text-xs font-mono px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-sky-300 hover:border-sky-500/40"
                        title="Manage credential placement profile binding"
                      >
                        {secret.credentialBinding?.profileId || "local-vault"} · rev{" "}
                        {secret.credentialBinding?.bindingRevision ?? 1}
                      </button>

                      {secret.syncedToT3n && (
                        <span className="text-[11px] px-1.5 py-0.5 rounded bg-sky-500/10 text-sky-300 border border-sky-500/25">
                          T3N Synced
                        </span>
                      )}
                    </div>
                  </div>

                  <div className="flex items-center gap-1 shrink-0">
                    <button
                      type="button"
                      disabled={isBusy}
                      onClick={() => onTestSecret(secret)}
                      className="min-h-[38px] inline-flex items-center gap-1.5 text-xs px-2.5 py-1.5 rounded-md bg-slate-950 border border-slate-700 text-slate-300 hover:border-emerald-500/40 hover:text-emerald-300 transition-colors"
                      title="Validate policy rules (Dry-Run)"
                    >
                      <FlaskConical className="w-3.5 h-3.5" />
                      Test Rule
                    </button>
                    <button
                      type="button"
                      disabled={isBusy}
                      aria-label={`Delete credential ${secret.name}`}
                      onClick={() => setDeletingSecret(secret)}
                      className="min-h-[38px] min-w-[38px] flex items-center justify-center text-slate-400 hover:text-rose-400 p-1.5 rounded-md hover:bg-rose-500/10 transition-colors"
                      title="Revoke and delete credential"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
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

                  {/* Domain & Path Scope */}
                  <div className="pt-1.5 border-t border-slate-800/70 space-y-1.5">
                    {isEditing ? (
                      <div className="space-y-1.5 text-[11px]">
                        <div>
                          <label className="block text-[10px] text-slate-400 mb-0.5">
                            Allowed Hosts (comma-separated)
                          </label>
                          <input
                            type="text"
                            value={hostsDraft}
                            onChange={(e) => setHostsDraft(e.target.value)}
                            className="w-full rounded bg-slate-900 border border-slate-700 px-2 py-1 font-mono text-[11px] text-slate-200 focus:outline-none focus:border-emerald-500"
                          />
                        </div>
                        <div>
                          <label className="block text-[10px] text-slate-400 mb-0.5">
                            Allowed Path Prefixes (comma-separated)
                          </label>
                          <input
                            type="text"
                            value={prefixesDraft}
                            onChange={(e) => setPrefixesDraft(e.target.value)}
                            className="w-full rounded bg-slate-900 border border-slate-700 px-2 py-1 font-mono text-[11px] text-slate-200 focus:outline-none focus:border-emerald-500"
                          />
                        </div>
                        <div className="flex justify-end gap-1.5">
                          <button
                            type="button"
                            onClick={() => setEditingHostsId(null)}
                            className="px-2 py-0.5 rounded bg-slate-800 text-slate-300"
                          >
                            Cancel
                          </button>
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => saveEditDomains(secret)}
                            className="px-2 py-0.5 rounded bg-emerald-500 text-slate-950 font-semibold"
                          >
                            Save Domains
                          </button>
                        </div>
                      </div>
                    ) : (
                      <div className="flex items-center justify-between gap-2 text-[10px] text-slate-400">
                        <div className="flex items-center gap-1.5 flex-wrap">
                          <Globe className="w-3 h-3 text-slate-500 shrink-0" />
                          <span>Hosts:</span>
                          {secret.policy.allowedHosts.map((host) => (
                            <span
                              key={host}
                              className="font-mono px-1.5 py-0.5 rounded bg-slate-900 text-slate-300 border border-slate-800"
                            >
                              {host}
                            </span>
                          ))}
                          {secret.policy.allowedPathPrefixes.length > 0 && (
                            <span className="font-mono text-slate-500">
                              ({secret.policy.allowedPathPrefixes.join(", ")})
                            </span>
                          )}
                        </div>
                        <button
                          type="button"
                          onClick={() => startEditDomains(secret)}
                          className="text-slate-400 hover:text-emerald-300 inline-flex items-center gap-0.5 shrink-0"
                          title="Edit allowed domains & path prefixes"
                        >
                          <Pencil className="w-3 h-3" />
                          Edit
                        </button>
                      </div>
                    )}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}

      <DeleteCredentialDialog
        secret={deletingSecret}
        onClose={() => setDeletingSecret(null)}
        onConfirmDelete={onDeleteSecret}
      />
    </section>
  );
};
