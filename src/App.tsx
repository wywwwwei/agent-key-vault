import React, { useCallback, useEffect, useMemo, useState } from "react";
import { AddCredentialModal } from "./components/AddCredentialModal";
import { AgentWorkbench } from "./components/AgentWorkbench";
import { AuditLogPanel } from "./components/AuditLogPanel";
import { T3nConnectModal } from "./components/T3nConnectModal";
import { ActiveTab, TopBar } from "./components/TopBar";
import { VaultPanel } from "./components/VaultPanel";
import { runPrivacyAgentTask } from "./core/agentRunner";
import {
  AddSecretInput,
  EnclaveVault,
  RedactedSecretView,
} from "./core/enclaveVault";
import { getT3nNodeUrl } from "./core/t3nAdapter";
import {
  AgentMessage,
  AuditEntry,
  CredentialPolicy,
  EnclaveMode,
  T3nConnectionState,
} from "./core/types";

interface AppProps {
  compact?: boolean;
  activeTabRepo?: string;
}

const vault = new EnclaveVault();

export const App: React.FC<AppProps> = ({
  compact = false,
  activeTabRepo,
}) => {
  const [activeTab, setActiveTab] = useState<ActiveTab>("workbench");
  const [secrets, setSecrets] = useState<RedactedSecretView[]>([]);
  const [auditEntries, setAuditEntries] = useState<AuditEntry[]>([]);
  const [enclaveMode, setEnclaveMode] = useState<EnclaveMode>("local-tee");
  const [t3nState, setT3nState] = useState<T3nConnectionState>({
    connected: false,
    environment: "testnet",
    nodeUrl: getT3nNodeUrl("testnet"),
    attestationVerified: false,
  });
  const [addModalOpen, setAddModalOpen] = useState(false);
  const [t3nModalOpen, setT3nModalOpen] = useState(false);
  const [running, setRunning] = useState(false);
  const [messages, setMessages] = useState<AgentMessage[]>([
    {
      id: "welcome",
      role: "assistant",
      timestampMs: Date.now(),
      modeLabel: "TEE Ready",
      content: [
        "### Welcome to T3 VaultGuard",
        "",
        "Your API keys and service tokens are **sealed inside the TEE Enclave with AES-256-GCM**. The AI Agent only ever sees `{{vault.*}}` placeholders.",
        "",
        "- Run any custom HTTPS call (`GET https://...`) against your vaulted credentials, or try the built-in examples (Email Summary, Issue Triage, Prompt Injection Drill).",
        "- Toggle **Read-Only (GET Only)** on any credential card to see the Enclave Policy Firewall and Immutable Audit Log respond in real time.",
      ].join("\n"),
    },
  ]);

  const refreshState = useCallback(async () => {
    const [nextSecrets, nextLogs] = await Promise.all([
      vault.listSecrets(),
      vault.ledger.getEntries(),
    ]);
    setSecrets(nextSecrets);
    setAuditEntries(nextLogs);
  }, []);

  useEffect(() => {
    (async () => {
      await vault.ensureDemoVaultSeeded();
      await refreshState();
    })();
  }, [refreshState]);

  const deniedCount = useMemo(
    () => auditEntries.filter((e) => e.verdict === "DENIED").length,
    [auditEntries]
  );

  const handleAddSecret = async (input: AddSecretInput) => {
    await vault.addSecret(input, enclaveMode);
    await refreshState();
  };

  const handleUpdatePolicy = async (
    credentialId: string,
    policy: CredentialPolicy
  ) => {
    await vault.updatePolicy(credentialId, policy, enclaveMode);
    await refreshState();
  };

  const handleDeleteSecret = async (credentialId: string) => {
    await vault.deleteSecret(credentialId, enclaveMode);
    await refreshState();
  };

  const handleRunPrompt = async (prompt: string) => {
    const userMsg: AgentMessage = {
      id: `u_${Date.now()}`,
      role: "user",
      content: prompt,
      timestampMs: Date.now(),
    };
    setMessages((prev) => [...prev, userMsg]);
    setRunning(true);
    try {
      const res = await runPrivacyAgentTask({
        vault,
        prompt,
        enclaveMode,
        activeTabRepo,
      });
      const assistantMsg: AgentMessage = {
        id: `a_${Date.now()}`,
        role: "assistant",
        content: res.replyMarkdown,
        traces: res.traces,
        modeLabel: res.modeLabel,
        timestampMs: Date.now(),
      };
      setMessages((prev) => [...prev, assistantMsg]);
      await refreshState();
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col">
      <TopBar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        enclaveMode={enclaveMode}
        t3nState={t3nState}
        secretCount={secrets.length}
        auditCount={auditEntries.length}
        deniedCount={deniedCount}
        compact={compact}
        activeTabRepo={activeTabRepo}
        onOpenT3nModal={() => setT3nModalOpen(true)}
      />

      <main className="flex-1 max-w-7xl w-full mx-auto px-3 sm:px-5 py-4">
        {activeTab === "workbench" && !compact && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
            <div className="lg:col-span-5 space-y-4">
              <VaultPanel
                secrets={secrets}
                onAddClick={() => setAddModalOpen(true)}
                onUpdatePolicy={handleUpdatePolicy}
                onDeleteSecret={handleDeleteSecret}
              />
            </div>
            <div className="lg:col-span-7">
              <AgentWorkbench
                messages={messages}
                running={running}
                activeTabRepo={activeTabRepo}
                onRunPrompt={handleRunPrompt}
              />
            </div>
          </div>
        )}

        {activeTab === "workbench" && compact && (
          <AgentWorkbench
            messages={messages}
            running={running}
            activeTabRepo={activeTabRepo}
            onRunPrompt={handleRunPrompt}
          />
        )}

        {activeTab === "vault" && (
          <div className="max-w-3xl mx-auto">
            <VaultPanel
              secrets={secrets}
              onAddClick={() => setAddModalOpen(true)}
              onUpdatePolicy={handleUpdatePolicy}
              onDeleteSecret={handleDeleteSecret}
            />
          </div>
        )}

        {activeTab === "audit" && (
          <div className="max-w-5xl mx-auto">
            <AuditLogPanel
              entries={auditEntries}
              onVerifyChain={() => vault.ledger.verifyChain()}
              onSimulateTamper={() => vault.ledger.simulateTamperDetection()}
            />
          </div>
        )}
      </main>

      <AddCredentialModal
        open={addModalOpen}
        onClose={() => setAddModalOpen(false)}
        onSubmit={handleAddSecret}
      />

      <T3nConnectModal
        open={t3nModalOpen}
        onClose={() => setT3nModalOpen(false)}
        enclaveMode={enclaveMode}
        t3nState={t3nState}
        onUpdateState={(mode, state) => {
          setEnclaveMode(mode);
          setT3nState(state);
        }}
      />
    </div>
  );
};

export default App;
