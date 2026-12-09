import React, { useState } from "react";
import { Loader2 } from "lucide-react";
import { AddCredentialModal } from "./components/AddCredentialModal";
import { AuditLogPanel } from "./components/AuditLogPanel";
import { DaemonConnectGate } from "./components/DaemonConnectGate";
import { McpSetupModal } from "./components/McpSetupModal";
import { PolicyTestModal } from "./components/PolicyTestModal";
import { ActiveTab, TopBar } from "./components/TopBar";
import { VaultBackendModal } from "./components/VaultBackendModal";
import { VaultLockGate } from "./components/VaultLockGate";
import { VaultPanel } from "./components/VaultPanel";
import { VaultSecurityModal } from "./components/VaultSecurityModal";
import type { RedactedSecretView } from "../../vaultd/src/application/enclaveVault";
import { useVaultController } from "./hooks/useVaultController";

export const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<ActiveTab>("vault");
  const [addModalOpen, setAddModalOpen] = useState(false);
  const [backendModalOpen, setBackendModalOpen] = useState(false);
  const [mcpModalOpen, setMcpModalOpen] = useState(false);
  const [securityModalOpen, setSecurityModalOpen] = useState(false);
  const [testingSecret, setTestingSecret] = useState<RedactedSecretView | null>(null);
  const [locking, setLocking] = useState(false);
  const [lockError, setLockError] = useState<string | null>(null);

  const {
    daemonConnected,
    hasLoopbackToken,
    bootstrapping,
    secrets,
    auditEntries,
    backendStatus,
    lockStatus,
    vaultError,
    deniedCount,
    connectDaemon,
    reconnectLocalDaemon,
    disconnectDaemon,
    switchDaemonToLocal,
    probeDaemonT3n,
    connectDaemonT3nEth,
    connectDaemonT3nApiKey,
    refreshState,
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

  const handleLock = async () => {
    if (locking) return;
    setLocking(true);
    setLockError(null);
    try {
      await lockVault();
      setSecurityModalOpen(false);
      setAddModalOpen(false);
      setTestingSecret(null);
    } catch (err) {
      setLockError(err instanceof Error ? err.message : "Authority refused or failed lock request.");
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
        secretCount={secrets.length}
        auditCount={auditEntries.length}
        deniedCount={deniedCount}
        onOpenBackendModal={() => setBackendModalOpen(true)}
        onOpenMcpModal={() => setMcpModalOpen(true)}
        onOpenSecurityModal={() => setSecurityModalOpen(true)}
        onLockVault={handleLock}
      />

      <main
        className={`flex-1 max-w-[1600px] w-full mx-auto px-4 sm:px-8 py-6 ${
          !isUnlocked ? "flex flex-col justify-center" : ""
        }`}
      >
        {(vaultError || lockError) && (
          <div className="mb-5 rounded-xl bg-rose-500/10 border border-rose-500/40 px-4 py-3 text-sm text-rose-200">
            <strong>Vault Error:</strong> {lockError ?? vaultError}
          </div>
        )}

        {bootstrapping ? (
          <div className="flex items-center justify-center gap-2.5 text-sm text-slate-400 py-16">
            <Loader2 className="w-4 h-4 animate-spin text-emerald-400" />
            <span>Connecting to vaultd Control Plane...</span>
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
          />
        ) : (
          <AuditLogPanel
            entries={auditEntries}
            onRefresh={refreshState}
            onVerifyChain={verifyAuditChain}
            onSimulateTamper={simulateTamperCheck}
          />
        )}
      </main>

      <AddCredentialModal
        open={addModalOpen}
        onClose={() => setAddModalOpen(false)}
        onSubmit={addSecret}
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

      <VaultBackendModal
        open={backendModalOpen}
        onClose={() => setBackendModalOpen(false)}
        status={backendStatus}
        connected={daemonConnected}
        hasLoopbackToken={hasLoopbackToken}
        onReconnectLocal={reconnectLocalDaemon}
        onSwitchDaemonToLocal={switchDaemonToLocal}
        onConnectDaemon={connectDaemon}
        onDisconnectDaemon={disconnectDaemon}
        onProbeT3n={probeDaemonT3n}
        onConnectEth={connectDaemonT3nEth}
        onConnectApiKey={connectDaemonT3nApiKey}
      />
    </div>
  );
};

export default App;
