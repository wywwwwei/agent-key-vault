import React, { useCallback, useEffect, useId, useState } from "react";
import { Eye, EyeOff, Lock, Shield } from "lucide-react";
import {
  defaultPolicyForService,
  slugifyPlaceholder,
  type AddSecretInput,
  type CredentialPolicy,
  type ProfileStateView,
  type ServiceKind,
} from "@agent-key-vault/client-vaultd-api";
import { useI18n } from "../i18n";
import { Dialog } from "./Dialog";

interface AddCredentialModalProps {
  open: boolean;
  onClose: () => void;
  profiles?: ProfileStateView[];
  defaultProfileId?: string;
  onSubmit: (input: AddSecretInput) => Promise<void>;
}

const SERVICE_PRESETS: Array<{
  kind: ServiceKind;
  label: string;
  defaultName: string;
  headerName: string;
  headerPrefix: string;
  tokenHint: string;
}> = [
  {
    kind: "custom",
    label: "Custom API",
    defaultName: "Service API Key",
    headerName: "Authorization",
    headerPrefix: "Bearer ",
    tokenHint: "Any API Key / Bearer Token",
  },
  {
    kind: "email",
    label: "Email / OAuth",
    defaultName: "Inbox ReadOnly Token",
    headerName: "Authorization",
    headerPrefix: "Bearer ",
    tokenHint: "OAuth / Mail API Token",
  },
  {
    kind: "llm",
    label: "LLM API Key",
    defaultName: "OpenAI / DeepSeek Key",
    headerName: "Authorization",
    headerPrefix: "Bearer ",
    tokenHint: "sk-...",
  },
  {
    kind: "slack",
    label: "Slack Bot",
    defaultName: "Slack ReadOnly Bot",
    headerName: "Authorization",
    headerPrefix: "Bearer ",
    tokenHint: "xoxb-...",
  },
  {
    kind: "github",
    label: "GitHub PAT",
    defaultName: "GitHub Issues PAT",
    headerName: "Authorization",
    headerPrefix: "Bearer ",
    tokenHint: "ghp_... or github_pat_...",
  },
];

export const AddCredentialModal: React.FC<AddCredentialModalProps> = ({
  open,
  onClose,
  profiles = [],
  defaultProfileId = "local-vault",
  onSubmit,
}) => {
  const { t } = useI18n();
  const formId = useId();
  const [service, setService] = useState<ServiceKind>("custom");
  const [name, setName] = useState("Service API Key");
  const [secretValue, setSecretValue] = useState("");
  const [showSecret, setShowSecret] = useState(false);
  const [headerName, setHeaderName] = useState("Authorization");
  const [headerPrefix, setHeaderPrefix] = useState("Bearer ");
  const [selectedProfileId, setSelectedProfileId] = useState(defaultProfileId);
  const [policy, setPolicy] = useState<CredentialPolicy>(() =>
    defaultPolicyForService("custom")
  );
  const [hostsText, setHostsText] = useState("api.example.com");
  const [prefixesText, setPrefixesText] = useState("/v1/");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setSelectedProfileId(defaultProfileId || "local-vault");
    }
  }, [open, defaultProfileId]);

  const resetSensitiveState = useCallback(() => {
    setSecretValue("");
    setShowSecret(false);
    setError(null);
    setSaving(false);
  }, []);

  const handleSelectService = (kind: ServiceKind) => {
    const preset = SERVICE_PRESETS.find((p) => p.kind === kind)!;
    const nextPolicy = defaultPolicyForService(kind);
    setService(kind);
    setName(preset.defaultName);
    setHeaderName(preset.headerName);
    setHeaderPrefix(preset.headerPrefix);
    setPolicy(nextPolicy);
    setHostsText(nextPolicy.allowedHosts.join(", "));
    setPrefixesText(nextPolicy.allowedPathPrefixes.join(", "));
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!name.trim() || !secretValue.trim()) {
      setError("Please provide both a credential name and secret token/key.");
      return;
    }

    const allowedHosts = hostsText
      .split(",")
      .map((h) => h.trim().toLowerCase())
      .filter(Boolean);

    const allowedPathPrefixes = prefixesText
      .split(",")
      .map((p) => p.trim())
      .filter(Boolean);

    const selectedProfile = profiles.find((p) => p.manifest.profileId === selectedProfileId);
    if (selectedProfile && !selectedProfile.health.ready) {
      setError(
        t("profiles.default.notReady", {
          reason: selectedProfile.health.reason || selectedProfile.health.lifecycleState,
        })
      );
      return;
    }

    setSaving(true);
    try {
      await onSubmit({
        name: name.trim(),
        service,
        secretValue,
        headerName,
        headerPrefix,
        profileId: selectedProfileId,
        policy: {
          ...policy,
          allowedHosts,
          allowedPathPrefixes,
        },
      });
      resetSensitiveState();
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to seal credential");
    } finally {
      setSaving(false);
    }
  };

  const activePreset = SERVICE_PRESETS.find((p) => p.kind === service)!;
  const previewPlaceholder = slugifyPlaceholder(name, service);

  return (
    <Dialog
      open={open}
      onClose={onClose}
      preventClose={saving}
      onResetSensitiveState={resetSensitiveState}
      title={t("credentials.addTitle")}
      icon={<Lock className="w-4 h-4 text-emerald-400 shrink-0" />}
    >
      <form onSubmit={handleSave} className="space-y-4">
        <div>
          <span className="block text-xs text-slate-400 mb-1.5">Service Template</span>
          <div className="flex flex-wrap gap-1.5">
            {SERVICE_PRESETS.map((preset) => (
              <button
                key={preset.kind}
                type="button"
                onClick={() => handleSelectService(preset.kind)}
                className={`min-h-[36px] text-xs px-3 py-1 rounded-md border transition-colors ${
                  service === preset.kind
                    ? "bg-emerald-500/20 border-emerald-500/50 text-emerald-300"
                    : "bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200"
                }`}
              >
                {preset.label}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div>
            <label htmlFor={`${formId}-name`} className="block text-xs text-slate-400 mb-1">
              Credential Name
            </label>
            <input
              id={`${formId}-name`}
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="w-full min-h-[40px] rounded-lg bg-slate-950 border border-slate-800 px-3 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-emerald-500"
            />
          </div>
          <div>
            <span className="block text-xs text-slate-400 mb-1">
              AI-Visible Placeholder (Placeholder Only)
            </span>
            <div className="min-h-[40px] flex items-center rounded-lg bg-slate-950/70 border border-slate-800 px-3 py-1.5 text-xs font-mono text-emerald-400 truncate">
              {previewPlaceholder}
            </div>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div>
            <label htmlFor={`${formId}-hdr`} className="block text-xs text-slate-400 mb-1">
              HTTP Header Name
            </label>
            <input
              id={`${formId}-hdr`}
              type="text"
              value={headerName}
              onChange={(e) => setHeaderName(e.target.value)}
              placeholder="Authorization or X-API-Key"
              className="w-full min-h-[40px] rounded-lg bg-slate-950 border border-slate-800 px-3 py-1.5 text-xs font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
            />
          </div>
          <div>
            <label htmlFor={`${formId}-pfx`} className="block text-xs text-slate-400 mb-1">
              Header Prefix
            </label>
            <input
              id={`${formId}-pfx`}
              type="text"
              value={headerPrefix}
              onChange={(e) => setHeaderPrefix(e.target.value)}
              placeholder="Bearer  (or leave empty)"
              className="w-full min-h-[40px] rounded-lg bg-slate-950 border border-slate-800 px-3 py-1.5 text-xs font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
            />
          </div>
        </div>

        <div>
          <label htmlFor={`${formId}-secret`} className="block text-xs text-slate-400 mb-1">
            Secret Token / API Key (Sealed with AES-256-GCM; cleared on close)
          </label>
          <div className="relative">
            <input
              id={`${formId}-secret`}
              type={showSecret ? "text" : "password"}
              autoComplete="off"
              value={secretValue}
              onChange={(e) => setSecretValue(e.target.value)}
              placeholder={activePreset.tokenHint}
              className="w-full min-h-[44px] rounded-lg bg-slate-950 border border-slate-800 pl-3 pr-11 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
            />
            <button
              type="button"
              onClick={() => setShowSecret((v) => !v)}
              aria-label={showSecret ? "Hide secret input" : "Reveal secret input"}
              className="min-h-[44px] min-w-[44px] absolute right-0 top-0 flex items-center justify-center text-slate-400 hover:text-slate-200"
            >
              {showSecret ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
            </button>
          </div>
        </div>

        <div className="rounded-lg bg-slate-950/80 border border-slate-800 p-3 space-y-2.5">
          <div className="flex items-center gap-1.5 text-xs font-medium text-slate-200">
            <Shield className="w-3.5 h-3.5 text-emerald-400" />
            Least-Privilege Agent Guardrails (Policy Firewall)
          </div>

          <label className="flex items-center gap-2 text-xs text-slate-200 cursor-pointer">
            <input
              type="checkbox"
              checked={policy.flags.readOnly}
              onChange={(e) =>
                setPolicy((p) => ({
                  ...p,
                  flags: {
                    ...p.flags,
                    readOnly: e.target.checked,
                    allowRead: true,
                    allowWrite: e.target.checked ? false : p.flags.allowWrite,
                  },
                }))
              }
              className="rounded border-slate-700 bg-slate-900 text-emerald-500"
            />
            <span className="font-medium text-emerald-300">
              Read-Only / No-Delete (Recommended: GET/HEAD only, blocks all writes & deletes)
            </span>
          </label>

          {!policy.flags.readOnly && (
            <div className="pl-5 space-y-1.5 border-l border-slate-800">
              <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={policy.flags.allowCommentOrLabel}
                  onChange={(e) =>
                    setPolicy((p) => ({
                      ...p,
                      flags: { ...p.flags, allowCommentOrLabel: e.target.checked },
                    }))
                  }
                  className="rounded border-slate-700 bg-slate-900 text-emerald-500"
                />
                Allow Comments &amp; Labels
              </label>
              <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={policy.flags.allowWrite}
                  onChange={(e) =>
                    setPolicy((p) => ({
                      ...p,
                      flags: { ...p.flags, allowWrite: e.target.checked },
                    }))
                  }
                  className="rounded border-slate-700 bg-slate-900 text-emerald-500"
                />
                Allow General POST/PUT/PATCH Requests
              </label>
            </div>
          )}

          <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={policy.flags.blockDelete}
              onChange={(e) =>
                setPolicy((p) => ({
                  ...p,
                  flags: { ...p.flags, blockDelete: e.target.checked },
                }))
              }
              className="rounded border-slate-700 bg-slate-900 text-emerald-500"
            />
            Hard-Block DELETE &amp; High-Risk Paths (/delete, /settings)
          </label>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            <div>
              <label htmlFor={`${formId}-hosts`} className="block text-xs text-slate-400 mb-1">
                Egress Host Allowlist
              </label>
              <input
                id={`${formId}-hosts`}
                type="text"
                value={hostsText}
                onChange={(e) => setHostsText(e.target.value)}
                className="w-full min-h-[38px] rounded-md bg-slate-900 border border-slate-800 px-2.5 py-1 text-xs font-mono text-slate-200 focus:outline-none focus:border-emerald-500"
              />
            </div>
            <div>
              <label htmlFor={`${formId}-prefixes`} className="block text-xs text-slate-400 mb-1">
                Allowed Path Prefixes
              </label>
              <input
                id={`${formId}-prefixes`}
                type="text"
                value={prefixesText}
                onChange={(e) => setPrefixesText(e.target.value)}
                placeholder="/v1/, /repos/"
                className="w-full min-h-[38px] rounded-md bg-slate-900 border border-slate-800 px-2.5 py-1 text-xs font-mono text-slate-200 focus:outline-none focus:border-emerald-500"
              />
            </div>
          </div>
        </div>

        {profiles.length > 0 && (
          <div>
            <label htmlFor={`${formId}-profile`} className="block text-xs text-slate-400 mb-1">
              {t("credentials.placementLabel")}
            </label>
            <select
              id={`${formId}-profile`}
              value={selectedProfileId}
              onChange={(e) => setSelectedProfileId(e.target.value)}
              className="w-full min-h-[40px] rounded-lg bg-slate-950 border border-slate-700 px-3 py-1.5 text-xs font-mono text-slate-100 focus:outline-none focus:border-emerald-500"
            >
              {profiles.map((p) => (
                <option
                  key={p.manifest.profileId}
                  value={p.manifest.profileId}
                  disabled={!p.health.ready}
                >
                  {p.manifest.displayName} ({p.manifest.profileId})
                  {!p.health.ready
                    ? ` — ${p.health.reason || p.health.lifecycleState}`
                    : p.manifest.profileId === defaultProfileId
                    ? " ★"
                    : ""}
                </option>
              ))}
            </select>
          </div>
        )}

        {error && (
          <div className="text-xs text-rose-300 bg-rose-500/10 border border-rose-500/30 rounded-lg px-3 py-2">
            {error}
          </div>
        )}

        <div className="flex items-center justify-end gap-2 pt-1">
          <button
            type="button"
            disabled={saving}
            onClick={() => {
              resetSensitiveState();
              onClose();
            }}
            className="min-h-[44px] text-xs px-4 py-2 rounded-lg border border-slate-700 text-slate-300 hover:bg-slate-800 disabled:opacity-50"
          >
            {t("credentials.cancelBtn")}
          </button>
          <button
            type="submit"
            disabled={saving}
            className="min-h-[44px] text-xs px-4 py-2 rounded-lg bg-emerald-500 text-slate-950 font-semibold hover:bg-emerald-400 disabled:opacity-50"
          >
            {saving ? t("credentials.savingBtn") : t("credentials.saveBtn")}
          </button>
        </div>
      </form>
    </Dialog>
  );
};
