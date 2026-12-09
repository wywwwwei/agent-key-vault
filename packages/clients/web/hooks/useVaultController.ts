import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type {
  AddSecretInput,
  RedactedSecretView,
  VaultInitOptions,
} from "../../../vaultd/src/application/enclaveVault";
import {
  probeRemoteIsolatedProxy,
  RemoteIsolatedProxyBackend,
} from "../../shared/remoteProxyBackend";
import type {
  AuditEntry,
  CredentialPolicy,
  HttpMethod,
  LedgerVerificationResult,
  T3nEnvironment,
  VaultLockStatus,
} from "../../../vaultd/src/domain/types";
import type { VaultBackendStatus } from "../../../vaultd/src/profiles/vaultBackend";

const SESSION_CONN_KEY = "agent_vault_daemon_conn";

interface StoredDaemonConn {
  baseUrl: string;
  token: string;
  label?: string;
}

function readLoopbackMetaToken(): string | null {
  if (typeof document === "undefined") return null;
  const meta = document.querySelector('meta[name="x-vaultd-admin-token"]');
  const token = meta?.getAttribute("content")?.trim();
  return token || null;
}

function loadSessionConnection(): StoredDaemonConn | null {
  if (typeof sessionStorage === "undefined") return null;
  try {
    const raw = sessionStorage.getItem(SESSION_CONN_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<StoredDaemonConn>;
    if (typeof parsed.baseUrl === "string" && typeof parsed.token === "string" && parsed.token.trim()) {
      return {
        baseUrl: parsed.baseUrl,
        token: parsed.token,
        label: typeof parsed.label === "string" ? parsed.label : undefined,
      };
    }
  } catch {
    // ignore malformed session entry
  }
  return null;
}

const DISCONNECTED_BACKEND_STATUS: VaultBackendStatus = {
  kind: "remote-proxy",
  executionMode: "remote-isolated-proxy",
  label: "Disconnected",
  subtitle: "Connect to a running vaultd daemon",
  connected: false,
  hardwareTeeAttested: false,
  t3nState: {
    connected: false,
    environment: "testnet",
    nodeUrl: "",
    attestationVerified: false,
  },
};

const EMPTY_LOCK_STATUS: VaultLockStatus = {
  initialized: false,
  locked: true,
  secretCount: 0,
  idleTimeoutMs: 15 * 60 * 1000,
  autoLockAtMs: null,
  keychainAvailable: false,
  keychainPlatform: "none",
};

export function useVaultController() {
  const [backend, setBackend] = useState<RemoteIsolatedProxyBackend | null>(null);
  const backendRef = useRef<RemoteIsolatedProxyBackend | null>(null);
  const [secrets, setSecrets] = useState<RedactedSecretView[]>([]);
  const [auditEntries, setAuditEntries] = useState<AuditEntry[]>([]);
  const [backendStatus, setBackendStatus] = useState<VaultBackendStatus>(DISCONNECTED_BACKEND_STATUS);
  const [lockStatus, setLockStatus] = useState<VaultLockStatus>(EMPTY_LOCK_STATUS);
  const [vaultError, setVaultError] = useState<string | null>(null);
  const [bootstrapping, setBootstrapping] = useState(true);

  const refreshState = useCallback(async (targetBackend: RemoteIsolatedProxyBackend | null = backendRef.current) => {
    if (!targetBackend) {
      setBackendStatus(DISCONNECTED_BACKEND_STATUS);
      setLockStatus(EMPTY_LOCK_STATUS);
      setSecrets([]);
      setAuditEntries([]);
      return;
    }

    try {
      const [nextLock, nextSecrets, nextLogs, daemonBackend] = await Promise.all([
        targetBackend.getLockStatus(),
        targetBackend.listSecrets(),
        targetBackend.getAuditEntries(),
        targetBackend.getDaemonBackendStatus().catch(() => null),
      ]);
      setLockStatus(nextLock);
      setSecrets(nextSecrets);
      setAuditEntries(nextLogs);
      const connStatus = targetBackend.getStatus();
      if (daemonBackend?.status) {
        setBackendStatus({
          ...daemonBackend.status,
          remoteState: connStatus.remoteState,
        });
      } else {
        setBackendStatus(connStatus);
      }
      setVaultError(null);
    } catch (err) {
      setVaultError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  const connectDaemon = useCallback(
    async (params: { baseUrl: string; token: string; label?: string; persistSession?: boolean }) => {
      const probe = await probeRemoteIsolatedProxy({
        baseUrl: params.baseUrl,
        token: params.token,
        label: params.label,
      });
      if (!probe.connected) {
        throw new Error(probe.error || "Unable to connect to vaultd daemon.");
      }
      if (probe.role && probe.role !== "admin") {
        throw new Error(
          `Connected with "${probe.role}" token, but the Control Plane requires an Admin token.`
        );
      }

      const instance = new RemoteIsolatedProxyBackend(
        { baseUrl: probe.baseUrl, token: params.token, label: params.label },
        probe
      );

      if (params.persistSession !== false && typeof sessionStorage !== "undefined") {
        sessionStorage.setItem(
          SESSION_CONN_KEY,
          JSON.stringify({
            baseUrl: probe.baseUrl,
            token: params.token.trim(),
            label: params.label,
          })
        );
      }

      backendRef.current = instance;
      setBackend(instance);
      setBackendStatus(instance.getStatus());
      await refreshState(instance);
    },
    [refreshState]
  );

  const disconnectDaemon = useCallback(() => {
    if (typeof sessionStorage !== "undefined") {
      sessionStorage.removeItem(SESSION_CONN_KEY);
    }
    backendRef.current = null;
    setBackend(null);
    setBackendStatus(DISCONNECTED_BACKEND_STATUS);
    setLockStatus(EMPTY_LOCK_STATUS);
    setSecrets([]);
    setAuditEntries([]);
    setVaultError(null);
  }, []);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const metaToken = readLoopbackMetaToken();
        if (metaToken && typeof window !== "undefined") {
          await connectDaemon({
            baseUrl: window.location.origin,
            token: metaToken,
            label: "Local vaultd",
            persistSession: false,
          });
          return;
        }

        const stored = loadSessionConnection();
        if (stored) {
          await connectDaemon({
            ...stored,
            persistSession: false,
          });
        }
      } catch (err) {
        if (!cancelled) {
          setVaultError(err instanceof Error ? err.message : String(err));
        }
      } finally {
        if (!cancelled) {
          setBootstrapping(false);
        }
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [connectDaemon]);

  useEffect(() => {
    if (!backend) return;
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") {
        void refreshState(backend);
      }
    }, 2500);
    return () => window.clearInterval(timer);
  }, [backend, refreshState]);

  const requireBackend = useCallback((): RemoteIsolatedProxyBackend => {
    if (!backend) {
      throw new Error("Not connected to a vaultd daemon.");
    }
    return backend;
  }, [backend]);

  const deniedCount = useMemo(
    () => auditEntries.filter((e) => e.verdict === "DENIED").length,
    [auditEntries]
  );

  const initializeVault = useCallback(
    async (options: VaultInitOptions) => {
      await requireBackend().initializeVault(options);
      await refreshState();
    },
    [requireBackend, refreshState]
  );

  const unlockVault = useCallback(
    async (password?: string) => {
      await requireBackend().unlockVault(password);
      await refreshState();
    },
    [requireBackend, refreshState]
  );

  const lockVault = useCallback(async () => {
    await requireBackend().lockVaultConfirmed();
    await refreshState();
  }, [requireBackend, refreshState]);

  const addSecret = useCallback(
    async (input: AddSecretInput) => {
      await requireBackend().addSecret(input);
      await refreshState();
    },
    [requireBackend, refreshState]
  );

  const updatePolicy = useCallback(
    async (credentialId: string, policy: CredentialPolicy) => {
      await requireBackend().updatePolicy(credentialId, policy);
      await refreshState();
    },
    [requireBackend, refreshState]
  );

  const deleteSecret = useCallback(
    async (credentialId: string) => {
      await requireBackend().deleteSecret(credentialId);
      await refreshState();
    },
    [requireBackend, refreshState]
  );

  const executeRuleTest = useCallback(
    async (params: {
      credentialId: string;
      method: HttpMethod;
      url: string;
      dryRun: boolean;
    }) => {
      const res = await requireBackend().executeProxy({
        credentialId: params.credentialId,
        actor: "ui:policy-tester",
        stepTitle: `Rule Test: ${params.method} ${params.url}`,
        method: params.method,
        url: params.url,
        dryRun: params.dryRun,
      });
      await refreshState();
      return res;
    },
    [requireBackend, refreshState]
  );

  const verifyAuditChain = useCallback(async (): Promise<LedgerVerificationResult> => {
    return requireBackend().verifyAuditChain();
  }, [requireBackend]);

  const simulateTamperCheck = useCallback(async () => {
    return requireBackend().simulateTamperCheck();
  }, [requireBackend]);

  const setIdleTimeoutMs = useCallback(
    async (ms: number) => {
      await requireBackend().setIdleTimeoutMsConfirmed(ms);
      await refreshState();
    },
    [requireBackend, refreshState]
  );

  const changeMasterPassword = useCallback(
    async (oldPassword: string, newPassword: string) => {
      await requireBackend().changeMasterPassword(oldPassword, newPassword);
      await refreshState();
    },
    [requireBackend, refreshState]
  );

  const rotateDek = useCallback(
    async (password?: string) => {
      await requireBackend().rotateDek(password);
      await refreshState();
    },
    [requireBackend, refreshState]
  );

  const hasLoopbackToken = useMemo(() => Boolean(readLoopbackMetaToken()), []);

  const reconnectLocalDaemon = useCallback(async () => {
    const metaToken = readLoopbackMetaToken();
    if (!metaToken || typeof window === "undefined") {
      throw new Error("Local loopback auto-token is not present on this page.");
    }
    await connectDaemon({
      baseUrl: window.location.origin,
      token: metaToken,
      label: "Local vaultd",
      persistSession: false,
    });
  }, [connectDaemon]);

  const switchDaemonToLocal = useCallback(async () => {
    await requireBackend().switchDaemonToLocal();
    await refreshState();
  }, [requireBackend, refreshState]);

  const probeDaemonT3n = useCallback(
    async (env: T3nEnvironment, customUrl?: string) => {
      await requireBackend().probeDaemonT3n(env, customUrl);
      await refreshState();
    },
    [requireBackend, refreshState]
  );

  const connectDaemonT3nEth = useCallback(
    async (params: {
      env: T3nEnvironment;
      ethPrivateKey: string;
      customUrl?: string;
      orgDid?: string;
    }) => {
      await requireBackend().connectDaemonT3nEth(params);
      await refreshState();
    },
    [requireBackend, refreshState]
  );

  const connectDaemonT3nApiKey = useCallback(
    async (params: { env: T3nEnvironment; apiKey: string; customUrl?: string }) => {
      await requireBackend().connectDaemonT3nApiKey(params);
      await refreshState();
    },
    [requireBackend, refreshState]
  );

  return {
    daemonConnected: Boolean(backend),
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
    refreshState: () => refreshState(),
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
    getMcpSetup: () => requireBackend().getMcpSetup(),
  };
}
