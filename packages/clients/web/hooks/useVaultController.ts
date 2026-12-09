import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type {
  AddSecretInput,
  AuditEntry,
  AuthorityStatusView,
  CredentialPolicy,
  HttpMethod,
  LedgerVerificationResult,
  ProfileStateView,
  RedactedSecretView,
  RedactedTokenSessionView,
  T3nEnvironment,
  VaultInitOptions,
  VaultLockStatus,
} from "@agent-key-vault/client-vaultd-api";
import { RemoteIsolatedProxyBackend, probeRemoteIsolatedProxy } from "../../shared/remoteProxyBackend";

function readLoopbackMetaToken(): string | null {
  if (typeof document === "undefined") return null;
  const meta = document.querySelector('meta[name="x-vaultd-admin-token"]');
  const token = meta?.getAttribute("content")?.trim();
  return token || null;
}

const DISCONNECTED_AUTHORITY_STATUS: AuthorityStatusView = {
  kind: "remote-proxy",
  executionMode: "remote-isolated-proxy",
  label: "Disconnected",
  subtitle: "Connect to a running vaultd authority",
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
  const refreshEpochRef = useRef(0);
  const abortRef = useRef<AbortController | null>(null);

  const [secrets, setSecrets] = useState<RedactedSecretView[]>([]);
  const [auditEntries, setAuditEntries] = useState<AuditEntry[]>([]);
  const [auditTotalCount, setAuditTotalCount] = useState(0);
  const [auditNextCursor, setAuditNextCursor] = useState<string | null>(null);
  const [auditHasMore, setAuditHasMore] = useState(false);
  const [auditError, setAuditError] = useState<string | null>(null);

  const [profiles, setProfiles] = useState<ProfileStateView[]>([]);
  const [defaultProfileId, setDefaultProfileId] = useState("local-vault");
  const [tokens, setTokens] = useState<RedactedTokenSessionView[]>([]);

  const [backendStatus, setBackendStatus] = useState<AuthorityStatusView>(
    DISCONNECTED_AUTHORITY_STATUS
  );
  const [lockStatus, setLockStatus] = useState<VaultLockStatus>(EMPTY_LOCK_STATUS);
  const [vaultError, setVaultError] = useState<string | null>(null);
  const [bootstrapping, setBootstrapping] = useState(true);

  const refreshState = useCallback(
    async (targetBackend: RemoteIsolatedProxyBackend | null = backendRef.current) => {
      if (!targetBackend) {
        setBackendStatus(DISCONNECTED_AUTHORITY_STATUS);
        setLockStatus(EMPTY_LOCK_STATUS);
        setSecrets([]);
        setAuditEntries([]);
        setAuditTotalCount(0);
        setAuditNextCursor(null);
        setAuditHasMore(false);
        setProfiles([]);
        setTokens([]);
        return;
      }

      const epoch = ++refreshEpochRef.current;
      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;

      const [lockRes, secretsRes, auditRes, profilesRes, tokensRes, daemonRes] =
        await Promise.allSettled([
          targetBackend.getLockStatus(controller.signal),
          targetBackend.listSecrets(controller.signal),
          targetBackend.getAuditPage({ limit: 50 }, controller.signal),
          targetBackend.listProfiles(controller.signal),
          targetBackend.listTokens(controller.signal),
          targetBackend.getDaemonBackendStatus(controller.signal),
        ]);

      // Discard stale out-of-order responses cleanly (UI-P1-01)
      if (epoch !== refreshEpochRef.current || controller.signal.aborted) {
        return;
      }

      if (lockRes.status === "fulfilled") {
        setLockStatus(lockRes.value);
        setVaultError(null);
      } else {
        const msg = lockRes.reason instanceof Error ? lockRes.reason.message : String(lockRes.reason);
        setVaultError(msg);
      }

      if (secretsRes.status === "fulfilled") {
        setSecrets(secretsRes.value);
      }

      if (auditRes.status === "fulfilled") {
        setAuditEntries(auditRes.value.entries);
        setAuditTotalCount(auditRes.value.totalCount);
        setAuditNextCursor(auditRes.value.nextCursor);
        setAuditHasMore(auditRes.value.hasMore);
        setAuditError(null);
      } else {
        setAuditError(
          auditRes.reason instanceof Error ? auditRes.reason.message : "Failed to load audit page."
        );
      }

      if (profilesRes.status === "fulfilled") {
        setProfiles(profilesRes.value.profiles);
        setDefaultProfileId(profilesRes.value.defaultProfileId);
      }

      if (tokensRes.status === "fulfilled") {
        setTokens(tokensRes.value);
      }

      const connStatus = targetBackend.getStatus();
      if (daemonRes.status === "fulfilled" && daemonRes.value?.status) {
        setBackendStatus({
          ...daemonRes.value.status,
          remoteState: connStatus.remoteState,
        });
      } else {
        setBackendStatus(connStatus);
      }
    },
    []
  );

  const loadMoreAudit = useCallback(async () => {
    const active = backendRef.current;
    if (!active || !auditHasMore || !auditNextCursor) return;
    const page = await active.getAuditPage({ limit: 50, cursor: auditNextCursor });
    setAuditEntries((prev) => {
      const seen = new Set(prev.map((e) => e.seq));
      const older = page.entries.filter((e) => !seen.has(e.seq));
      return [...older, ...prev];
    });
    setAuditNextCursor(page.nextCursor);
    setAuditHasMore(page.hasMore);
    setAuditTotalCount(page.totalCount);
  }, [auditHasMore, auditNextCursor]);

  const connectDaemon = useCallback(
    async (params: { baseUrl: string; token: string; label?: string; exchangeShortLived?: boolean }) => {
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

      let activeToken = params.token.trim();
      const rawInstance = new RemoteIsolatedProxyBackend(
        { baseUrl: probe.baseUrl, token: activeToken, label: params.label },
        probe
      );

      // UI-P1-07: Mint short-lived in-memory UI session token rather than holding long-lived token in browser storage
      if (params.exchangeShortLived !== false) {
        try {
          const uiSession = await rawInstance.exchangeUiSession("web-control-plane");
          if (uiSession?.token) {
            activeToken = uiSession.token;
          }
        } catch {
          // Keep verified token in JS memory only if session endpoint unavailable
        }
      }

      const instance = new RemoteIsolatedProxyBackend(
        { baseUrl: probe.baseUrl, token: activeToken, label: params.label },
        probe
      );

      backendRef.current = instance;
      setBackend(instance);
      setBackendStatus(instance.getStatus());
      await refreshState(instance);
    },
    [refreshState]
  );

  const disconnectDaemon = useCallback(() => {
    refreshEpochRef.current += 1;
    abortRef.current?.abort();
    backendRef.current = null;
    setBackend(null);
    setBackendStatus(DISCONNECTED_AUTHORITY_STATUS);
    setLockStatus(EMPTY_LOCK_STATUS);
    setSecrets([]);
    setAuditEntries([]);
    setAuditTotalCount(0);
    setAuditNextCursor(null);
    setAuditHasMore(false);
    setAuditError(null);
    setProfiles([]);
    setTokens([]);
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
      abortRef.current?.abort();
    };
  }, [connectDaemon]);

  useEffect(() => {
    if (!backend) return;
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") {
        void refreshState(backend);
      }
    }, 3000);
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
    const statusAfterLock = await requireBackend().lockVaultConfirmed();
    setLockStatus(statusAfterLock);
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

  const setDefaultProfile = useCallback(
    async (profileId: string) => {
      await requireBackend().setDefaultProfile(profileId);
      await refreshState();
    },
    [requireBackend, refreshState]
  );

  const migrateCredential = useCallback(
    async (credentialId: string, targetProfileId: string) => {
      await requireBackend().migrateCredentialProfile(credentialId, targetProfileId);
      await refreshState();
    },
    [requireBackend, refreshState]
  );

  const issueToken = useCallback(
    async (params: { scope: "admin" | "agent"; label?: string; ttlMs?: number }) => {
      const res = await requireBackend().issueToken(params);
      await refreshState();
      return res;
    },
    [requireBackend, refreshState]
  );

  const revokeToken = useCallback(
    async (sessionId: string) => {
      await requireBackend().revokeToken(sessionId);
      await refreshState();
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
    });
  }, [connectDaemon]);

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
    refreshState: () => refreshState(),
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
    getMcpSetup: () => requireBackend().getMcpSetup(),
  };
}
