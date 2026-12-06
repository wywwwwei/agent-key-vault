import React, { useCallback, useEffect, useMemo, useState } from "react";
import { AddCredentialModal } from "./components/AddCredentialModal";
import { AuditLogPanel } from "./components/AuditLogPanel";
import { McpSetupModal } from "./components/McpSetupModal";
import { PolicyTestModal } from "./components/PolicyTestModal";
import { ActiveTab, TopBar } from "./components/TopBar";
import { VaultBackendModal } from "./components/VaultBackendModal";
import { VaultLockGate } from "./components/VaultLockGate";
import { VaultPanel } from "./components/VaultPanel";
import { VaultSecurityModal } from "./components/VaultSecurityModal";
import {
  AddSecretInput,
  DEFAULT_IDLE_TIMEOUT_MS,
  RedactedSecretView,
  VaultInitOptions,
} from "./core/enclaveVault";
import { AuditEntry, CredentialPolicy, HttpMethod, VaultLockStatus } from "./core/types";
import { VaultBackendRegistry, VaultBackendStatus } from "./core/vaultBackend";

interface AppProps {
  compact?: boolean;
  activeHost?: string;
}

const backendRegistry = new VaultBackendRegistry();

export const App: React.FC<AppProps> = ({ compact = false, activeHost }) => {
  const [activeTab, setActiveTab] = useState<ActiveTab>("vault");
  const [secrets, setSecrets] = useState<RedactedSecretView[]>([]);
  const [auditEntries, setAuditEntries] = useState<AuditEntry[]>([]);
  const [backendStatus, setBackendStatus] = useState<VaultBackendStatus>(() =>
    backendRegistry.getBackend().getStatus()
  );
  const [lockStatus, setLockStatus] = useState<VaultLockStatus>({
    initialized: false,
    locked: true,
    secretCount: 0,
    idleTimeoutMs: DEFAULT_IDLE_TIMEOUT_MS,
    autoLockAtMs: null,
    keychainAvailable: false,
    keychainPlatform: "none",
  });
  const [vaultError, setVaultError] = useState<string | null>(null);
  const [addModalOpen, setAddModalOpen] = useState(false);
  const [backendModalOpen, setBackendModalOpen] = useState(false);
  const [mcpModalOpen, setMcpModalOpen] = useState(false);
  const [securityModalOpen, setSecurityModalOpen] = useState(false);
  const [testingSecret, setTestingSecret] = useState<RedactedSecretView | null>(null);

  const refreshState = useCallback(async () => {
    const backend = backendRegistry.getBackend();
    try {
      const [nextLock, nextSecrets, nextLogs] = await Promise.all([
        backend.getLockStatus(),
        backend.listSecrets(),
        backend.getAuditEntries(),
      ]);
      setLockStatus(nextLock);
      setSecrets(nextSecrets);
      setAuditEntries(nextLogs);
      setBackendStatus(backend.getStatus());
      setVaultError(null);
    } catch (err) {
      setVaultError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  useEffect(() => {
    refreshState();
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") {
        refreshState();
      }
    }, 2500);
    return () => window.clearInterval(timer);
  }, [refreshState]);

  const deniedCount = useMemo(
    () => auditEntries.filter((e) => e.verdict === "DENIED").length,
    [auditEntries]
  );

  const handleInitialize = async (options: VaultInitOptions) => {
    await backendRegistry.getBackend().initializeVault(options);
    await refreshState();
  };

  const handleUnlock = async (password?: string) => {
    await backendRegistry.getBackend().unlockVault(password);
    await refreshState();
  };

  const handleLock = () => {
    backendRegistry.getBackend().lockVault();
    setSecurityModalOpen(false);
    setAddModalOpen(false);
    setTestingSecret(null);
    refreshState();
  };

  const handleAddSecret = async (input: AddSecretInput) => {
    await backendRegistry.getBackend().addSecret(input);
    await refreshState();
  };

  const handleUpdatePolicy = async (
    credentialId: string,
    policy: CredentialPolicy
  ) => {
    await backendRegistry.getBackend().updatePolicy(credentialId, policy);
    await refreshState();
  };

  const handleDeleteSecret = async (credentialId: string) => {
    await backendRegistry.getBackend().deleteSecret(credentialId);
    await refreshState();
  };

  const handleExecuteRuleTest = async (params: {
    credentialId: string;
    method: HttpMethod;
    url: string;
    dryRun: boolean;
  }) => {
    const res = await backendRegistry.getBackend().executeProxy({
      credentialId: params.credentialId,
      actor: "ui:policy-tester",
      stepTitle: `Rule Test: ${params.method} ${params.url}`,
      method: params.method,
      url: params.url,
      dryRun: params.dryRun,
      sandboxResponder: async (req) => ({
        status: 200,
        body: JSON.stringify({
          ok: true,
          proxiedMethod: req.method,
          proxiedUrl: req.url,
          note: "Simulated upstream 200 OK (real token stayed inside Vault boundary).",
        }),
      }),
    });
    await refreshState();
    return res;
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

      <main className="flex-1 max-w-7xl w-full mx-auto px-3 sm:px-5 py-4">
        {vaultError && (
          <div className="mb-4 rounded-xl bg-rose-500/10 border border-rose-500/40 px-4 py-3 text-xs text-rose-200">
            <strong>Vault Error:</strong> {vaultError}
          </div>
        )}

        {!isUnlocked ? (
          <VaultLockGate
            status={lockStatus}
            onInitialize={handleInitialize}
            onUnlock={handleUnlock}
          />
        ) : !compact ? (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
            <div className="lg:col-span-5">
              <VaultPanel
                secrets={secrets}
                onAddClick={() => setAddModalOpen(true)}
                onUpdatePolicy={handleUpdatePolicy}
                onDeleteSecret={handleDeleteSecret}
                onTestSecret={(s) => setTestingSecret(s)}
              />
            </div>
            <div className="lg:col-span-7">
              <AuditLogPanel
                entries={auditEntries}
                onRefresh={refreshState}
                onVerifyChain={() => backendRegistry.getBackend().verifyAuditChain()}
                onSimulateTamper={() => backendRegistry.getBackend().simulateTamperCheck()}
              />
            </div>
          </div>
        ) : activeTab === "vault" ? (
          <VaultPanel
            secrets={secrets}
            onAddClick={() => setAddModalOpen(true)}
            onUpdatePolicy={handleUpdatePolicy}
            onDeleteSecret={handleDeleteSecret}
            onTestSecret={(s) => setTestingSecret(s)}
          />
        ) : (
          <AuditLogPanel
            entries={auditEntries}
            onRefresh={refreshState}
            onVerifyChain={() => backendRegistry.getBackend().verifyAuditChain()}
            onSimulateTamper={() => backendRegistry.getBackend().simulateTamperCheck()}
          />
        )}
      </main>

      <AddCredentialModal
        open={addModalOpen}
        onClose={() => setAddModalOpen(false)}
        onSubmit={handleAddSecret}
      />

      <PolicyTestModal
        secret={testingSecret}
        onClose={() => setTestingSecret(null)}
        onExecuteTest={handleExecuteRuleTest}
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
          backendRegistry.getBackend().setIdleTimeoutMs(ms);
          refreshState();
        }}
        onChangePassword={async (oldPw, newPw) => {
          await backendRegistry.getBackend().changeMasterPassword(oldPw, newPw);
          await refreshState();
        }}
        onRotateDek={async (pw) => {
          await backendRegistry.getBackend().rotateDek(pw);
          await refreshState();
        }}
      />

      <VaultBackendModal
        open={backendModalOpen}
        onClose={() => setBackendModalOpen(false)}
        status={backendStatus}
        onSwitchLocal={() => {
          backendRegistry.switchToLocal();
          refreshState();
        }}
        onProbeT3n={async (env, customUrl) => {
          await backendRegistry.probeT3n(env, customUrl);
          await refreshState();
        }}
        onConnectEth={async (params) => {
          await backendRegistry.connectT3nWithPrivateKey(params);
          await refreshState();
        }}
        onConnectApiKey={async (params) => {
          await backendRegistry.connectT3nWithApiKey(params);
          await refreshState();
        }}
      />
    </div>
  );
};

export default App;
