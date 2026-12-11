import React, { useCallback, useEffect, useId, useState } from "react";
import {
  ArrowRightLeft,
  CheckCircle2,
  Cloud,
  HardDrive,
  KeyRound,
  LogOut,
  Plus,
  Server,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import type {
  AuthorityStatusView,
  ProfileStateView,
  RedactedSecretView,
  RedactedTokenSessionView,
  T3nEnvironment,
} from "@agent-key-vault/client-vaultd-api";
import { useI18n } from "../i18n";
import { Dialog } from "./Dialog";

interface ProfileBindingModalProps {
  open: boolean;
  onClose: () => void;
  initialSection?: ModalSection;
  initialCredentialId?: string | null;
  status: AuthorityStatusView;
  connected: boolean;
  hasLoopbackToken: boolean;
  profiles: ProfileStateView[];
  defaultProfileId: string;
  secrets: RedactedSecretView[];
  tokens: RedactedTokenSessionView[];
  onSetDefaultProfile: (profileId: string) => Promise<void>;
  onMigrateCredential: (credentialId: string, targetProfileId: string) => Promise<void>;
  onIssueToken: (params: {
    scope: "admin" | "agent";
    label?: string;
    ttlMs?: number;
  }) => Promise<{ token: string; session: RedactedTokenSessionView }>;
  onRevokeToken: (sessionId: string) => Promise<void>;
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
  onReconnectLocal: () => Promise<void>;
  onConnectDaemon: (params: { baseUrl: string; token: string; label?: string }) => Promise<void>;
  onDisconnectDaemon: () => void;
}

export type ModalSection = "profiles" | "migration" | "t3" | "tokens" | "authority";

export const ProfileBindingModal: React.FC<ProfileBindingModalProps> = ({
  open,
  onClose,
  initialSection,
  initialCredentialId,
  status,
  connected,
  hasLoopbackToken,
  profiles,
  defaultProfileId,
  secrets,
  tokens,
  onSetDefaultProfile,
  onMigrateCredential,
  onIssueToken,
  onRevokeToken,
  onProbeT3n,
  onConnectEth,
  onConnectApiKey,
  onReconnectLocal,
  onConnectDaemon,
  onDisconnectDaemon,
}) => {
  const { t } = useI18n();
  const formId = useId();
  const [section, setSection] = useState<ModalSection>(initialSection ?? "profiles");
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<{ ok: boolean; msg: string } | null>(null);

  // Per-credential migration state
  const [migCredId, setMigCredId] = useState(initialCredentialId ?? "");
  const [migTargetProfile, setMigTargetProfile] = useState("remote-storage");

  useEffect(() => {
    if (!open) return;
    if (initialSection) setSection(initialSection);
    if (initialCredentialId !== undefined) {
      setMigCredId(initialCredentialId ?? "");
    }
  }, [open, initialSection, initialCredentialId]);

  // T3 sensitive state (always cleared on close/Esc/submit)
  const [env, setEnv] = useState<T3nEnvironment>(status.t3nState.environment || "testnet");
  const [customUrl, setCustomUrl] = useState("");
  const [ethKey, setEthKey] = useState("");
  const [orgDid, setOrgDid] = useState("");
  const [apiKey, setApiKey] = useState("");

  // Scoped agent token issuance state (secret cleared on close)
  const [tokenLabel, setTokenLabel] = useState("claude-desktop");
  const [issuedSecretToken, setIssuedSecretToken] = useState<string | null>(null);

  // Authority switch state
  const [daemonUrl, setDaemonUrl] = useState("");
  const [daemonToken, setDaemonToken] = useState("");
  const [daemonLabel, setDaemonLabel] = useState(() => t("profiles.authority.defaultRemoteLabel"));

  const resetSensitiveState = useCallback(() => {
    setEthKey("");
    setApiKey("");
    setDaemonToken("");
    setIssuedSecretToken(null);
    setFeedback(null);
    setBusy(false);
  }, []);

  const runAction = async (fn: () => Promise<void>, successMessage: string) => {
    setBusy(true);
    setFeedback(null);
    try {
      await fn();
      setFeedback({ ok: true, msg: successMessage });
    } catch (err) {
      setFeedback({
        ok: false,
        msg: err instanceof Error ? err.message : t("profiles.errGeneric"),
      });
    } finally {
      setBusy(false);
    }
  };

  const renderT3Badge = (attested: boolean, t3Connected: boolean) => {
    if (t3Connected && attested) {
      return (
        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-sky-500/15 border border-sky-500/40 text-sky-300 text-xs font-medium">
          <ShieldCheck className="w-3.5 h-3.5" />
          {t("profiles.t3.verified")}
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-amber-500/15 border border-amber-500/40 text-amber-200 text-xs font-medium">
        <ShieldAlert className="w-3.5 h-3.5" />
        {t("profiles.t3.unverified")}
      </span>
    );
  };

  // CP06: When opened from a specific credential card, lock to that credentialId;
  // do NOT silently fall back to secrets[0] if the targeted credential was deleted.
  const explicitTargetProvided = Boolean(initialCredentialId);
  const effectiveMigCredId = explicitTargetProvided
    ? initialCredentialId || ""
    : migCredId || secrets[0]?.id || "";
  const selectedMigSecret = secrets.find((s) => s.id === effectiveMigCredId) ?? null;
  const selectedMigTargetProfileObj =
    profiles.find((p) => p.manifest.profileId === migTargetProfile) ?? null;

  return (
    <Dialog
      open={open}
      onClose={onClose}
      preventClose={busy}
      onResetSensitiveState={resetSensitiveState}
      maxWidthClass="max-w-2xl"
      title={t("profiles.modalTitle")}
      icon={<Server className="w-4 h-4 text-emerald-400 shrink-0" />}
    >
      <div className="space-y-4">
        <div
          role="tablist"
          aria-label={t("profiles.tabsAria")}
          className="flex flex-wrap gap-1.5 border-b border-slate-800 pb-3"
        >
          {(
            [
              { id: "profiles", label: t("profiles.tabs.profiles") },
              { id: "migration", label: t("profiles.tabs.migration") },
              { id: "t3", label: t("profiles.tabs.t3") },
              { id: "tokens", label: t("profiles.tabs.tokens") },
              { id: "authority", label: t("profiles.tabs.authority") },
            ] as Array<{ id: ModalSection; label: string }>
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={section === tab.id}
              onClick={() => {
                setFeedback(null);
                setSection(tab.id);
              }}
              className={`min-h-[38px] px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors ${
                section === tab.id
                  ? "bg-emerald-500/15 border-emerald-500/40 text-emerald-300"
                  : "bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200"
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        {section === "profiles" && (
          <div className="space-y-3">
            <div className="rounded-lg bg-slate-950/90 border border-slate-800 p-3 text-xs text-slate-300 leading-relaxed">
              {t("profiles.default.rule")}
            </div>

            <div className="space-y-2.5">
              {profiles.map((p) => {
                const isT3 = p.manifest.profileId === "t3-cloud" || p.manifest.kind === "t3";
                const isDefault = p.manifest.profileId === defaultProfileId || p.isDefault;
                return (
                  <div
                    key={p.manifest.profileId}
                    className="rounded-xl bg-slate-950 border border-slate-800 p-3.5 space-y-2"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        {isT3 ? (
                          <Cloud className="w-4 h-4 text-amber-400" />
                        ) : (
                          <HardDrive className="w-4 h-4 text-emerald-400" />
                        )}
                        <span className="font-semibold text-sm text-slate-100">
                          {p.manifest.displayName}
                        </span>
                        <code className="text-xs font-mono px-1.5 py-0.5 rounded bg-slate-900 text-slate-300 border border-slate-800">
                          {p.manifest.profileId}
                        </code>
                      </div>

                      <div className="flex items-center gap-2">
                        <span
                          className={`text-xs font-mono px-2 py-0.5 rounded border ${
                            p.health.ready
                              ? "bg-emerald-500/15 border-emerald-500/35 text-emerald-300"
                              : "bg-slate-900 border-slate-700 text-slate-400"
                          }`}
                        >
                          {p.health.lifecycleState}
                        </span>

                        {isDefault ? (
                          <span className="text-xs px-2 py-0.5 rounded bg-emerald-500/20 border border-emerald-500/40 text-emerald-300 font-medium">
                            {t("profiles.default.badge")}
                          </span>
                        ) : (
                          <button
                            type="button"
                            disabled={busy || !p.health.ready}
                            title={
                              !p.health.ready
                                ? t("profiles.default.notReady", {
                                    reason: p.health.reason || p.health.lifecycleState,
                                  })
                                : undefined
                            }
                            onClick={() =>
                              void runAction(
                                () => onSetDefaultProfile(p.manifest.profileId),
                                t("profiles.default.updated", { profileId: p.manifest.profileId })
                              )
                            }
                            className="min-h-[34px] text-xs px-2.5 py-1 rounded-md bg-slate-900 border border-slate-700 text-slate-200 hover:border-emerald-500/40 disabled:opacity-45 disabled:cursor-not-allowed"
                          >
                            {t("profiles.default.setBtn")}
                          </button>
                        )}
                      </div>
                    </div>

                    {isT3 && <div>{renderT3Badge(p.health.attested, p.health.ready)}</div>}
                    {p.health.reason && (
                      <div className="text-xs text-slate-400">{p.health.reason}</div>
                    )}
                  </div>
                );
              })}
              {profiles.length === 0 && (
                <div className="text-xs text-slate-400 py-4 text-center">
                  {t("profiles.empty")}
                </div>
              )}
            </div>
          </div>
        )}

        {section === "migration" && (
          <div className="space-y-3">
            <p className="text-xs text-slate-400">
              {t("migration.subtitle")}
            </p>
            {secrets.length === 0 ? (
              <div className="rounded-lg bg-slate-950 border border-slate-800 p-4 text-xs text-slate-400">
                {t("migration.noCreds")}
              </div>
            ) : (
              <div className="rounded-xl bg-slate-950 border border-slate-800 p-3.5 space-y-3">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label htmlFor={`${formId}-mig-cred`} className="block text-xs text-slate-400 mb-1">
                      {t("migration.credentialLabel")}
                    </label>
                    <select
                      id={`${formId}-mig-cred`}
                      value={effectiveMigCredId}
                      disabled={explicitTargetProvided}
                      onChange={(e) => setMigCredId(e.target.value)}
                      className="w-full min-h-[40px] rounded-lg bg-slate-900 border border-slate-800 px-2.5 text-xs text-slate-100 disabled:opacity-75"
                    >
                      {secrets.map((s) => (
                        <option key={s.id} value={s.id}>
                          {s.name} ({s.credentialBinding?.profileId || "local-vault"})
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label htmlFor={`${formId}-mig-prof`} className="block text-xs text-slate-400 mb-1">
                      {t("migration.targetProfileLabel")}
                    </label>
                    <select
                      id={`${formId}-mig-prof`}
                      value={migTargetProfile}
                      onChange={(e) => setMigTargetProfile(e.target.value)}
                      className="w-full min-h-[40px] rounded-lg bg-slate-900 border border-slate-800 px-2.5 text-xs text-slate-100"
                    >
                      {profiles.map((p) => (
                        <option
                          key={p.manifest.profileId}
                          value={p.manifest.profileId}
                          disabled={!p.health.ready}
                        >
                          {p.manifest.profileId} ({p.health.lifecycleState})
                        </option>
                      ))}
                    </select>
                  </div>
                </div>
                {selectedMigTargetProfileObj && !selectedMigTargetProfileObj.health.ready && (
                  <div className="text-xs text-amber-300 bg-amber-500/10 border border-amber-500/30 rounded-lg px-3 py-2">
                    {t("migration.targetUnavailable", { profileId: migTargetProfile })}
                  </div>
                )}
                <button
                  type="button"
                  disabled={
                    busy ||
                    !selectedMigSecret ||
                    !selectedMigTargetProfileObj?.health.ready
                  }
                  onClick={() =>
                    void runAction(
                      () => onMigrateCredential(selectedMigSecret!.id, migTargetProfile),
                      t("migration.success", { profileId: migTargetProfile })
                    )
                  }
                  className="min-h-[42px] inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-emerald-500 text-slate-950 font-semibold text-xs hover:bg-emerald-400 disabled:opacity-50"
                >
                  <ArrowRightLeft className="w-3.5 h-3.5" />
                  {t("migration.submitBtn")}
                </button>
              </div>
            )}
          </div>
        )}

        {section === "t3" && (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs text-slate-300 font-medium">
                {t("profiles.t3.stateTitle")}
              </span>
              {renderT3Badge(status.hardwareTeeAttested, status.t3nState.connected)}
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
              <div>
                <label htmlFor={`${formId}-t3-env`} className="block text-xs text-slate-400 mb-1">
                  {t("profiles.t3.envLabel")}
                </label>
                <select
                  id={`${formId}-t3-env`}
                  value={env}
                  onChange={(e) => setEnv(e.target.value as T3nEnvironment)}
                  className="w-full min-h-[40px] rounded-lg bg-slate-950 border border-slate-800 px-2.5 text-xs text-slate-100"
                >
                  <option value="testnet">testnet</option>
                  <option value="sandbox">sandbox</option>
                  <option value="production">production</option>
                </select>
              </div>
              <div>
                <label htmlFor={`${formId}-t3-url`} className="block text-xs text-slate-400 mb-1">
                  {t("profiles.t3.urlLabel")}
                </label>
                <input
                  id={`${formId}-t3-url`}
                  type="text"
                  value={customUrl}
                  onChange={(e) => setCustomUrl(e.target.value)}
                  placeholder={t("profiles.t3.urlPlaceholder")}
                  className="w-full min-h-[40px] rounded-lg bg-slate-950 border border-slate-800 px-2.5 text-xs font-mono text-slate-100"
                />
              </div>
            </div>

            <div className="flex gap-2">
              <button
                type="button"
                disabled={busy}
                onClick={() =>
                  void runAction(
                    () => onProbeT3n(env, customUrl.trim() || undefined),
                    t("profiles.t3.probeSuccess", { env })
                  )
                }
                className="min-h-[40px] px-3 py-1.5 rounded-lg bg-slate-800 text-xs text-slate-200 hover:bg-slate-700"
              >
                {t("profiles.t3.probeBtn")}
              </button>
            </div>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                void runAction(async () => {
                  await onConnectApiKey({
                    env,
                    apiKey,
                    customUrl: customUrl.trim() || undefined,
                  });
                  setApiKey("");
                }, t("profiles.t3.apiKeySuccess"));
              }}
              className="rounded-lg bg-slate-950 border border-slate-800 p-3 space-y-2"
            >
              <label htmlFor={`${formId}-t3-apikey`} className="block text-xs text-slate-300 font-medium">
                {t("profiles.t3.apiKeyLabel")}
              </label>
              <div className="flex gap-2">
                <input
                  id={`${formId}-t3-apikey`}
                  type="password"
                  autoComplete="off"
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                  placeholder={t("profiles.t3.apiKeyPlaceholder")}
                  className="flex-1 min-h-[40px] rounded-lg bg-slate-900 border border-slate-800 px-3 text-xs font-mono text-slate-100"
                />
                <button
                  type="submit"
                  disabled={busy || !apiKey.trim()}
                  className="min-h-[40px] px-3 rounded-lg bg-sky-500/20 border border-sky-500/40 text-xs text-sky-200 disabled:opacity-50"
                >
                  {t("profiles.t3.connectKeyBtn")}
                </button>
              </div>
            </form>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                void runAction(async () => {
                  await onConnectEth({
                    env,
                    ethPrivateKey: ethKey,
                    customUrl: customUrl.trim() || undefined,
                    orgDid: orgDid.trim() || undefined,
                  });
                  setEthKey("");
                }, t("profiles.t3.ethSuccess"));
              }}
              className="rounded-lg bg-slate-950 border border-slate-800 p-3 space-y-2"
            >
              <span className="block text-xs text-slate-300 font-medium">
                {t("profiles.t3.ethLabel")}
              </span>
              <input
                type="password"
                autoComplete="off"
                aria-label={t("profiles.t3.ethKeyAria")}
                value={ethKey}
                onChange={(e) => setEthKey(e.target.value)}
                placeholder={t("profiles.t3.ethKeyPlaceholder")}
                className="w-full min-h-[40px] rounded-lg bg-slate-900 border border-slate-800 px-3 text-xs font-mono text-slate-100"
              />
              <div className="flex gap-2">
                <input
                  type="text"
                  aria-label={t("profiles.t3.orgDidAria")}
                  value={orgDid}
                  onChange={(e) => setOrgDid(e.target.value)}
                  placeholder={t("profiles.t3.orgDidPlaceholder")}
                  className="flex-1 min-h-[40px] rounded-lg bg-slate-900 border border-slate-800 px-3 text-xs font-mono text-slate-100"
                />
                <button
                  type="submit"
                  disabled={busy || !ethKey.trim()}
                  className="min-h-[40px] px-3 rounded-lg bg-sky-500/20 border border-sky-500/40 text-xs text-sky-200 disabled:opacity-50"
                >
                  {t("profiles.t3.connectDidBtn")}
                </button>
              </div>
            </form>
          </div>
        )}

        {section === "tokens" && (
          <div className="space-y-3">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void runAction(async () => {
                  const res = await onIssueToken({
                    scope: "agent",
                    label: tokenLabel.trim() || "agent-client",
                    ttlMs: 24 * 60 * 60_000,
                  });
                  setIssuedSecretToken(res.token);
                }, t("profiles.tokens.issueSuccess"));
              }}
              className="flex flex-wrap sm:flex-nowrap gap-2"
            >
              <input
                type="text"
                aria-label={t("profiles.tokens.labelAria")}
                value={tokenLabel}
                onChange={(e) => setTokenLabel(e.target.value)}
                placeholder={t("profiles.tokens.labelPlaceholder")}
                className="flex-1 min-h-[40px] rounded-lg bg-slate-950 border border-slate-800 px-3 text-xs text-slate-100"
              />
              <button
                type="submit"
                disabled={busy}
                className="min-h-[40px] inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-emerald-500 text-slate-950 font-semibold text-xs"
              >
                <Plus className="w-3.5 h-3.5" />
                {t("profiles.tokens.issueBtn")}
              </button>
            </form>

            {issuedSecretToken && (
              <div className="rounded-lg bg-emerald-500/10 border border-emerald-500/40 p-3 text-xs space-y-1">
                <div className="font-semibold text-emerald-300">
                  {t("profiles.tokens.issuedBanner")}
                </div>
                <code className="block font-mono text-slate-100 break-all select-all">
                  {issuedSecretToken}
                </code>
              </div>
            )}

            <div className="space-y-1.5 max-h-52 overflow-y-auto">
              {tokens.map((tok) => (
                <div
                  key={tok.sessionId}
                  className="flex items-center justify-between gap-2 rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-xs"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <KeyRound className="w-3.5 h-3.5 text-slate-400" />
                      <span className="font-medium text-slate-200">{tok.label}</span>
                      <span className="font-mono text-[11px] px-1.5 py-0.5 rounded bg-slate-900 text-sky-300 border border-slate-800">
                        {tok.scope}
                      </span>
                      {tok.revokedAtMs && (
                        <span className="text-[11px] text-rose-400">
                          {t("profiles.tokens.revoked")}
                        </span>
                      )}
                    </div>
                    <div className="font-mono text-[11px] text-slate-500 truncate">
                      {tok.sessionId}
                    </div>
                  </div>
                  {!tok.revokedAtMs && (
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() =>
                        void runAction(
                          () => onRevokeToken(tok.sessionId),
                          t("profiles.tokens.revokeSuccess", { label: tok.label })
                        )
                      }
                      aria-label={t("profiles.tokens.revokeAria", { label: tok.label })}
                      className="min-h-[36px] px-2.5 py-1 rounded bg-slate-900 border border-slate-700 text-rose-300 hover:border-rose-500/40 inline-flex items-center gap-1"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      {t("profiles.tokens.revokeBtn")}
                    </button>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}

        {section === "authority" && (
          <div className="space-y-3">
            <div className="rounded-lg bg-slate-950 border border-slate-800 p-3 text-xs space-y-1.5">
              <div className="font-medium text-slate-200">
                {t("profiles.authority.currentTitle")}
              </div>
              <div className="text-slate-400">{status.subtitle}</div>
              <div className="flex flex-wrap gap-2 pt-1">
                {hasLoopbackToken && (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() =>
                      void runAction(onReconnectLocal, t("profiles.authority.reconnectSuccess"))
                    }
                    className="min-h-[38px] px-3 py-1.5 rounded-lg bg-emerald-500/20 border border-emerald-500/40 text-emerald-300 text-xs"
                  >
                    {t("profiles.authority.reconnectBtn")}
                  </button>
                )}
                {connected && (
                  <button
                    type="button"
                    onClick={() => {
                      resetSensitiveState();
                      onDisconnectDaemon();
                      onClose();
                    }}
                    className="min-h-[38px] inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 text-rose-300 text-xs"
                  >
                    <LogOut className="w-3.5 h-3.5" />
                    {t("profiles.authority.disconnectBtn")}
                  </button>
                )}
              </div>
            </div>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                void runAction(async () => {
                  await onConnectDaemon({
                    baseUrl: daemonUrl.trim(),
                    token: daemonToken.trim(),
                    label: daemonLabel.trim() || undefined,
                  });
                  setDaemonToken("");
                }, t("profiles.authority.switchSuccess"));
              }}
              className="rounded-lg bg-slate-950 border border-slate-800 p-3 space-y-2.5"
            >
              <div className="text-xs font-medium text-slate-200">
                {t("profiles.authority.switchTitle")}
              </div>
              <input
                type="text"
                aria-label={t("profiles.authority.urlAria")}
                value={daemonUrl}
                onChange={(e) => setDaemonUrl(e.target.value)}
                placeholder={t("profiles.authority.urlPlaceholder")}
                className="w-full min-h-[40px] rounded-lg bg-slate-900 border border-slate-800 px-3 text-xs font-mono text-slate-100"
              />
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                <input
                  type="password"
                  autoComplete="off"
                  aria-label={t("profiles.authority.tokenAria")}
                  value={daemonToken}
                  onChange={(e) => setDaemonToken(e.target.value)}
                  placeholder={t("profiles.authority.tokenPlaceholder")}
                  className="min-h-[40px] rounded-lg bg-slate-900 border border-slate-800 px-3 text-xs font-mono text-slate-100"
                />
                <input
                  type="text"
                  aria-label={t("profiles.authority.labelAria")}
                  value={daemonLabel}
                  onChange={(e) => setDaemonLabel(e.target.value)}
                  placeholder={t("profiles.authority.labelPlaceholder")}
                  className="min-h-[40px] rounded-lg bg-slate-900 border border-slate-800 px-3 text-xs text-slate-100"
                />
              </div>
              <button
                type="submit"
                disabled={busy || !daemonUrl.trim() || !daemonToken.trim()}
                className="min-h-[40px] px-4 py-1.5 rounded-lg bg-violet-500/20 border border-violet-500/40 text-xs text-violet-200 disabled:opacity-50"
              >
                {t("profiles.authority.connectBtn")}
              </button>
            </form>
          </div>
        )}

        {feedback && (
          <div
            className={`rounded-lg px-3 py-2 border flex items-start gap-2 text-xs ${
              feedback.ok
                ? "bg-emerald-500/10 border-emerald-500/35 text-emerald-200"
                : "bg-rose-500/10 border-rose-500/40 text-rose-200"
            }`}
          >
            {feedback.ok ? (
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
            ) : (
              <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
            )}
            <span>{feedback.msg}</span>
          </div>
        )}
      </div>
    </Dialog>
  );
};
