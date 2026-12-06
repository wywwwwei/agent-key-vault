import { useCallback, useEffect, useMemo, useState } from "react";
import {
  AddSecretInput,
  DEFAULT_IDLE_TIMEOUT_MS,
  RedactedSecretView,
  VaultInitOptions,
} from "../core/enclaveVault";
import { AuditEntry, CredentialPolicy, HttpMethod, VaultLockStatus } from "../core/types";
import { VaultBackendRegistry, VaultBackendStatus } from "../core/vaultBackend";

export const sharedBackendRegistry = new VaultBackendRegistry();

export function useVaultController(registry: VaultBackendRegistry = sharedBackendRegistry) {
  const [secrets, setSecrets] = useState<RedactedSecretView[]>([]);
  const [auditEntries, setAuditEntries] = useState<AuditEntry[]>([]);
  const [backendStatus, setBackendStatus] = useState<VaultBackendStatus>(() =>
    registry.getBackend().getStatus()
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

  const refreshState = useCallback(async () => {
    const backend = registry.getBackend();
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
  }, [registry]);

  useEffect(() => {
    void refreshState();
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") {
        void refreshState();
      }
    }, 2500);
    return () => window.clearInterval(timer);
  }, [refreshState]);

  const deniedCount = useMemo(
    () => auditEntries.filter((e) => e.verdict === "DENIED").length,
    [auditEntries]
  );

  const initializeVault = useCallback(
    async (options: VaultInitOptions) => {
      await registry.getBackend().initializeVault(options);
      await refreshState();
    },
    [registry, refreshState]
  );

  const unlockVault = useCallback(
    async (password?: string) => {
      await registry.getBackend().unlockVault(password);
      await refreshState();
    },
    [registry, refreshState]
  );

  const lockVault = useCallback(() => {
    registry.getBackend().lockVault();
    void refreshState();
  }, [registry, refreshState]);

  const addSecret = useCallback(
    async (input: AddSecretInput) => {
      await registry.getBackend().addSecret(input);
      await refreshState();
    },
    [registry, refreshState]
  );

  const updatePolicy = useCallback(
    async (credentialId: string, policy: CredentialPolicy) => {
      await registry.getBackend().updatePolicy(credentialId, policy);
      await refreshState();
    },
    [registry, refreshState]
  );

  const deleteSecret = useCallback(
    async (credentialId: string) => {
      await registry.getBackend().deleteSecret(credentialId);
      await refreshState();
    },
    [registry, refreshState]
  );

  const executeRuleTest = useCallback(
    async (params: {
      credentialId: string;
      method: HttpMethod;
      url: string;
      dryRun: boolean;
    }) => {
      const res = await registry.getBackend().executeProxy({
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
    },
    [registry, refreshState]
  );

  return {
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
  };
}
