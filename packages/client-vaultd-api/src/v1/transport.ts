import type {
  AddSecretInput,
  AuditEntry,
  AuditPageResponse,
  AuthorityStatusView,
  CredentialPolicy,
  EnclaveHttpRequest,
  EnclaveHttpResponse,
  LedgerVerificationResult,
  McpSetupView,
  PlannerCapability,
  ProfilesSnapshotResponse,
  RedactedSecretView,
  RedactedTokenSessionView,
  T3nConnectionState,
  T3nEnvironment,
  VaultInitOptions,
  VaultLockStatus,
} from "./types";
import type { TokenScope } from "./scopes";

export type TransportKind = "http" | "https" | "uds";

export interface ClientTransportConfig {
  kind: TransportKind;
  baseUrl: string;
  token: string;
  socketPath?: string;
  timeoutMs?: number;
}

/** Narrow port consumed by MCP stdio handler (strictly placeholder-only + caller-scoped audit) */
export interface McpVaultPort {
  getStatus(): AuthorityStatusView;
  getCapabilities(): Promise<PlannerCapability[]>;
  executeProxy(req: Omit<EnclaveHttpRequest, "executionMode">): Promise<EnclaveHttpResponse>;
  getAuditEntries(): Promise<AuditEntry[]>;
  getSelfAuditEntries?(options?: { limit?: number; cursor?: string }): Promise<
    AuditPageResponse & {
      callerActorId: string;
      scope: TokenScope;
    }
  >;
  verifyAuditChain(): Promise<LedgerVerificationResult>;
}

/** Authoritative HTTP/UDS client contract between all thin Clients and vaultd */
export interface VaultdClientPort extends McpVaultPort {
  readonly baseUrl: string;
  exchangeUiSession(label?: string): Promise<{
    token: string;
    session: RedactedTokenSessionView;
  }>;
  getLockStatus(signal?: AbortSignal): Promise<VaultLockStatus>;
  initializeVault(options?: VaultInitOptions): Promise<VaultLockStatus>;
  unlockVault(password?: string): Promise<VaultLockStatus>;
  lockVaultConfirmed(): Promise<VaultLockStatus>;
  setIdleTimeoutMsConfirmed(ms: number): Promise<VaultLockStatus>;
  changeMasterPassword(oldPassword: string, newPassword: string): Promise<void>;
  rotateDek(password?: string): Promise<void>;
  listSecrets(signal?: AbortSignal): Promise<RedactedSecretView[]>;
  addSecret(input: AddSecretInput): Promise<RedactedSecretView>;
  updatePolicy(credentialId: string, policy: CredentialPolicy): Promise<RedactedSecretView>;
  deleteSecret(credentialId: string): Promise<void>;
  getAuditPage(
    options?: { limit?: number; cursor?: string },
    signal?: AbortSignal
  ): Promise<AuditPageResponse>;
  simulateTamperCheck(): Promise<{
    tamperedSeq: number;
    verification: LedgerVerificationResult;
  }>;
  getMcpSetup(): Promise<McpSetupView>;
  listProfiles(signal?: AbortSignal): Promise<ProfilesSnapshotResponse>;
  setDefaultProfile(profileId: string): Promise<{ defaultProfileId: string }>;
  migrateCredentialProfile(
    credentialId: string,
    targetProfileId: string
  ): Promise<{
    credentialId: string;
    previousProfileId: string;
    targetProfileId: string;
    migratedAtMs: number;
  }>;
  listTokens(signal?: AbortSignal): Promise<RedactedTokenSessionView[]>;
  issueToken(params: {
    scope: TokenScope;
    label?: string;
    ttlMs?: number;
  }): Promise<{ token: string; session: RedactedTokenSessionView }>;
  revokeToken(sessionId: string): Promise<{ session: RedactedTokenSessionView }>;
  getDaemonBackendStatus(signal?: AbortSignal): Promise<{
    status: AuthorityStatusView;
    lastT3nProbeState: T3nConnectionState | null;
  }>;
  probeDaemonT3n(
    env: T3nEnvironment,
    customUrl?: string
  ): Promise<{ t3nState: T3nConnectionState; status: AuthorityStatusView }>;
  connectDaemonT3nEth(params: {
    env: T3nEnvironment;
    ethPrivateKey: string;
    customUrl?: string;
    orgDid?: string;
  }): Promise<{ t3nState: T3nConnectionState; status: AuthorityStatusView }>;
  connectDaemonT3nApiKey(params: {
    env: T3nEnvironment;
    apiKey: string;
    customUrl?: string;
  }): Promise<{ t3nState: T3nConnectionState; status: AuthorityStatusView }>;
}
