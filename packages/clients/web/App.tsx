import React, { useCallback, useEffect, useState } from "react";
import { Loader2 } from "lucide-react";
import type { RedactedSecretView } from "@agent-key-vault/client-vaultd-api";
import { AddCredentialModal } from "./components/AddCredentialModal";
import { AuditLogPanel } from "./components/AuditLogPanel";
import { DaemonConnectGate } from "./components/DaemonConnectGate";
import { McpSetupModal } from "./components/McpSetupModal";
import { PolicyTestModal } from "./components/PolicyTestModal";
import { ProfileBindingModal, type ModalSection } from "./components/ProfileBindingModal";
import { ToastRegion, type ToastItem } from "./components/ToastRegion";
import { ActiveTab, TopBar } from "./components/TopBar";
import { VaultLockGate } from "./components/VaultLockGate";
import { VaultPanel } from "./components/VaultPanel";
import { VaultSecurityModal } from "./components/VaultSecurityModal";
import { useVaultController } from "./hooks/useVaultController";
import { useI18n } from "./i18n";

export const App: React.FC = () => {
  const { t } = useI18n();
  const [activeTab, setActiveTab] = useState<ActiveTab>("vault");
  const [addModalOpen, setAddModalOpen] = useState(false);
  const [profilesModalOpen, setProfilesModalOpen] = useState(false);
  const [profilesModalSection, setProfilesModalSection] = useState<ModalSection>("profiles");
  const [migrationCredId, setMigrationCredId] = useState<string | null>(null);
  const [mcpModalOpen, setMcpModalOpen] = useState(false);
  const [securityModalOpen, setSecurityModalOpen] = useState(false);
  const [testingSecret, setTestingSecret] = useState<RedactedSecretView | null>(null);
  const [locking, setLocking] = useState(false);
  const [lockError, setLockError] = useState<string | null>(null);
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  const pushToast = useCallback((tone: ToastItem["tone"], message: string) => {
    const id = `${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
    setToasts((prev) => [...prev.slice(-3), { id, tone, message }]);
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 3200);
  }, []);

  const {
    daemonConnected,
    hasLoopbackToken,
    bootstrapping,
    securityEpoch,
    secrets,
    auditEntries,
    auditTotalCount,
    auditHasMore,
    auditError,
    profiles,
    defaultProfileId,
    tokens,
    backendStatus,
    lockStatus,
    vaultError,
    deniedCount,
    connectDaemon,
    reconnectLocalDaemon,
    disconnectDaemon,
    setDefaultProfile,
    migrateCredential,
    issueToken,
    revokeToken,
    probeDaemonT3n,
    connectDaemonT3nEth,
    connectDaemonT3nApiKey,
    refreshState,
    loadMoreAudit,
    initializeVault,
    unlockVault,
    lockVault,
    addSecret,
    updatePolicy,
    deleteSecret,
    executeRuleTest,
    verifyAuditChain,
    simulateTamperCheck,
    setIdleTimeoutMs,
    changeMasterPassword,
    rotateDek,
    getMcpSetup,
  } = useVaultController();

  // CP01 / CP08: Close and reset all sensitive dialogs on external lock, session revocation, or authority switch
  useEffect(() => {
    if (securityEpoch === 0) return;
    setAddModalOpen(false);
    setSecurityModalOpen(false);
    setProfilesModalOpen(false);
    setMigrationCredId(null);
    setTestingSecret(null);
  }, [securityEpoch]);

  const handleLock = async () => {
    if (locking) return;
    setLocking(true);
    setLockError(null);
    try {
      await lockVault();
      setSecurityModalOpen(false);
      setAddModalOpen(false);
      setProfilesModalOpen(false);
      setMigrationCredId(null);
      setTestingSecret(null);
      pushToast("info", t("app.toast.locked"));
    } catch (err) {
      const msg = err instanceof Error ? err.message : t("app.toast.lockFailed");
      setLockError(msg);
      pushToast("error", msg);
    } finally {
      setLocking(false);
    }
  };

  const isUnlocked = daemonConnected && lockStatus.initialized && !lockStatus.locked;

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      <TopBar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        backendStatus={backendStatus}
        lockStatus={lockStatus}
        daemonConnected={daemonConnected}
        locking={locking}
        defaultProfileId={defaultProfileId}
        secretCount={secrets.length}
        auditCount={auditTotalCount || auditEntries.length}
        deniedCount={deniedCount}
        onOpenProfilesModal={() => {
          setProfilesModalSection("profiles");
          setMigrationCredId(null);
          setProfilesModalOpen(true);
        }}
        onOpenMcpModal={() => setMcpModalOpen(true)}
        onOpenSecurityModal={() => setSecurityModalOpen(true)}
        onLockVault={() => void handleLock()}
      />

      <main
        className={`flex-1 max-w-[1600px] w-full mx-auto px-4 sm:px-8 py-6 ${
          !isUnlocked ? "flex flex-col justify-center" : ""
        }`}
      >
        {(vaultError || lockError) && (
          <div className="mb-5 rounded-xl bg-rose-500/10 border border-rose-500/40 px-4 py-3 text-sm text-rose-200">
            <strong>{t("app.vaultErrorLabel")}</strong> {lockError ?? vaultError}
          </div>
        )}

        {bootstrapping ? (
          <div className="flex items-center justify-center gap-2.5 text-sm text-slate-400 py-16">
            <Loader2 className="w-4 h-4 animate-spin text-emerald-400" />
            <span>{t("app.connecting")}</span>
          </div>
        ) : !daemonConnected ? (
          <DaemonConnectGate
            hasLoopbackToken={hasLoopbackToken}
            onReconnectLocal={reconnectLocalDaemon}
            onConnect={connectDaemon}
          />
        ) : !isUnlocked ? (
          <VaultLockGate
            status={lockStatus}
            onInitialize={initializeVault}
            onUnlock={unlockVault}
          />
        ) : activeTab === "vault" ? (
          <VaultPanel
            secrets={secrets}
            onAddClick={() => setAddModalOpen(true)}
            onUpdatePolicy={updatePolicy}
            onDeleteSecret={deleteSecret}
            onTestSecret={(s) => setTestingSecret(s)}
            onOpenProfiles={(credId) => {
              setProfilesModalSection(credId ? "migration" : "profiles");
              setMigrationCredId(credId ?? null);
              setProfilesModalOpen(true);
            }}
            onNotify={(msg) => pushToast("success", msg)}
          />
        ) : (
          <AuditLogPanel
            entries={auditEntries}
            totalCount={auditTotalCount}
            hasMore={auditHasMore}
            auditError={auditError}
            onRefresh={refreshState}
            onLoadMore={loadMoreAudit}
            onVerifyChain={verifyAuditChain}
            onSimulateTamper={simulateTamperCheck}
          />
        )}
      </main>

      <AddCredentialModal
        open={addModalOpen}
        onClose={() => setAddModalOpen(false)}
        profiles={profiles}
        defaultProfileId={defaultProfileId}
        onSubmit={async (input) => {
          await addSecret(input);
          pushToast("success", t("app.toast.created", { name: input.name }));
        }}
      />

      <PolicyTestModal
        secret={testingSecret}
        onClose={() => setTestingSecret(null)}
        onExecuteTest={executeRuleTest}
      />

      <McpSetupModal
        open={mcpModalOpen}
        onClose={() => setMcpModalOpen(false)}
        onLoadSetup={getMcpSetup}
      />

      <VaultSecurityModal
        open={securityModalOpen}
        onClose={() => setSecurityModalOpen(false)}
        status={lockStatus}
        onSetIdleTimeout={setIdleTimeoutMs}
        onChangePassword={changeMasterPassword}
        onRotateDek={rotateDek}
      />

      <ProfileBindingModal
        open={profilesModalOpen}
        onClose={() => setProfilesModalOpen(false)}
        initialSection={profilesModalSection}
        initialCredentialId={migrationCredId}
        status={backendStatus}
        connected={daemonConnected}
        hasLoopbackToken={hasLoopbackToken}
        profiles={profiles}
        defaultProfileId={defaultProfileId}
        secrets={secrets}
        tokens={tokens}
        onSetDefaultProfile={setDefaultProfile}
        onMigrateCredential={migrateCredential}
        onIssueToken={issueToken}
        onRevokeToken={revokeToken}
        onProbeT3n={probeDaemonT3n}
        onConnectEth={connectDaemonT3nEth}
        onConnectApiKey={connectDaemonT3nApiKey}
        onReconnectLocal={reconnectLocalDaemon}
        onConnectDaemon={connectDaemon}
        onDisconnectDaemon={disconnectDaemon}
      />

      <ToastRegion
        toasts={toasts}
        onDismiss={(id) => setToasts((prev) => prev.filter((t) => t.id !== id))}
      />
    </div>
  );
};

export default App;
