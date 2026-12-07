import React, { useState } from "react";
import { AddCredentialModal } from "./components/AddCredentialModal";
import { AuditLogPanel } from "./components/AuditLogPanel";
import { McpSetupModal } from "./components/McpSetupModal";
import { PolicyTestModal } from "./components/PolicyTestModal";
import { ActiveTab, TopBar } from "./components/TopBar";
import { VaultBackendModal } from "./components/VaultBackendModal";
import { VaultLockGate } from "./components/VaultLockGate";
import { VaultPanel } from "./components/VaultPanel";
import { VaultSecurityModal } from "./components/VaultSecurityModal";
import { RedactedSecretView } from "./core/enclaveVault";
import { useVaultController } from "./hooks/useVaultController";

interface AppProps {
  compact?: boolean;
  activeHost?: string;
}

export const App: React.FC<AppProps> = ({ compact = false, activeHost }) => {
  const [activeTab, setActiveTab] = useState<ActiveTab>("vault");
  const [addModalOpen, setAddModalOpen] = useState(false);
  const [backendModalOpen, setBackendModalOpen] = useState(false);
  const [mcpModalOpen, setMcpModalOpen] = useState(false);
  const [securityModalOpen, setSecurityModalOpen] = useState(false);
  const [testingSecret, setTestingSecret] = useState<RedactedSecretView | null>(null);

  const {
    registry,
    secrets,
    auditEntries,
    backendStatus,
    lockStatus,
    vaultError,
    deniedCount,
    refreshState,
    initializeVault,
    unlockVault,
    lockVault,
    addSecret,
    updatePolicy,
    deleteSecret,
    executeRuleTest,
  } = useVaultController();

  const handleLock = () => {
    lockVault();
    setSecurityModalOpen(false);
    setAddModalOpen(false);
    setTestingSecret(null);
  };

  const isUnlocked = lockStatus.initialized && !lockStatus.locked;

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      <TopBar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        backendStatus={backendStatus}
        lockStatus={lockStatus}
        secretCount={secrets.length}
        auditCount={auditEntries.length}
        deniedCount={deniedCount}
        compact={compact}
        activeHost={activeHost}
        onOpenBackendModal={() => setBackendModalOpen(true)}
        onOpenMcpModal={() => setMcpModalOpen(true)}
        onOpenSecurityModal={() => setSecurityModalOpen(true)}
        onLockVault={handleLock}
      />

      <main
        className={`flex-1 max-w-[1600px] w-full mx-auto px-5 sm:px-10 py-6 ${
          !isUnlocked ? "flex flex-col justify-center" : ""
        }`}
      >
        {vaultError && (
          <div className="mb-5 rounded-xl bg-rose-500/10 border border-rose-500/40 px-4 py-3 text-sm text-rose-200">
            <strong>Vault Error:</strong> {vaultError}
          </div>
        )}

        {isUnlocked && backendStatus.kind === "local-vault" && (
          <div className="mb-4 rounded-xl bg-amber-500/10 border border-amber-500/30 px-4 py-2.5 text-xs sm:text-sm text-amber-200 flex items-center justify-between gap-3">
            <span>
              <strong>Browser Direct Mode (Reduced SSRF/DNS Isolation):</strong> Browser{" "}
              <code className="text-amber-100">fetch()</code> cannot pin OS DNS sockets. For full DNS Pinning, execute requests via{" "}
              <strong>Local MCP</strong>, <strong>Isolated Proxy (vaultd)</strong>, or <strong>Terminal 3</strong>.
            </span>
          </div>
        )}

        {!isUnlocked ? (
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
            onVerifyChain={() => registry.getBackend().verifyAuditChain()}
            onSimulateTamper={() => registry.getBackend().simulateTamperCheck()}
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
      />

      <VaultSecurityModal
        open={securityModalOpen}
        onClose={() => setSecurityModalOpen(false)}
        status={lockStatus}
        onSetIdleTimeout={(ms) => {
          registry.getBackend().setIdleTimeoutMs(ms);
          void refreshState();
        }}
        onChangePassword={async (oldPw, newPw) => {
          await registry.getBackend().changeMasterPassword(oldPw, newPw);
          await refreshState();
        }}
        onRotateDek={async (pw) => {
          await registry.getBackend().rotateDek(pw);
          await refreshState();
        }}
      />

      <VaultBackendModal
        open={backendModalOpen}
        onClose={() => setBackendModalOpen(false)}
        status={backendStatus}
        onSwitchLocal={() => {
          registry.switchToLocal();
          void refreshState();
        }}
        onConnectRemoteProxy={async (params) => {
          await registry.connectRemoteProxy(params);
          await refreshState();
        }}
        onProbeT3n={async (env, customUrl) => {
          await registry.probeT3n(env, customUrl);
          await refreshState();
        }}
        onConnectEth={async (params) => {
          await registry.connectT3nWithPrivateKey(params);
          await refreshState();
        }}
        onConnectApiKey={async (params) => {
          await registry.connectT3nWithApiKey(params);
          await refreshState();
        }}
      />
    </div>
  );
};

export default App;
