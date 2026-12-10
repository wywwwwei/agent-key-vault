export type ExecutionOutcome =
  | "succeeded"
  | "denied"
  | "failed-before-send"
  | "failed-after-send"
  | "unknown"
  | "validated-not-sent";

export type RetryDisposition =
  | "do-not-retry"
  | "safe-to-retry"
  | "requires-manual-check";

export type ServiceKind = "github" | "email" | "llm" | "slack" | "custom";
export type HttpMethod = "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD";
export type T3nEnvironment = "sandbox" | "testnet" | "production";
export type KdfAlgorithm = "os-keychain" | "argon2id" | "scrypt";

export type ExecutionMode =
  | "local-vault"
  | "remote-isolated-proxy"
  | "t3-remote-unattested"
  | "t3-hardware-tee";

export type AuditPhase =
  | "REQUEST_INTENT"
  | "REQUEST_STARTED"
  | "COMPLETED"
  | "DENIED"
  | "FAILED"
  | "UNKNOWN"
  | "VAULT_MUTATION";

export type AuditVerdict = "ALLOWED" | "DENIED" | "VAULT_MUTATION";

export interface PermissionFlags {
  readOnly: boolean;
  allowRead: boolean;
  allowCommentOrLabel: boolean;
  allowWrite: boolean;
  blockDelete: boolean;
  enforceEgressAllowlist: boolean;
}

export interface CredentialPolicy {
  flags: PermissionFlags;
  allowedHosts: string[];
  allowedPathPrefixes: string[];
  blockedPathPatterns: string[];
  rateLimitPerMinute: number;
  expiresAtMs?: number;
}

export interface CredentialStorageRef {
  providerId: string;
  storeId: string;
  objectId: string;
  version: number;
  etag: string;
}

export interface CredentialMaterialRef {
  providerId: string;
  handle: string;
  version: number;
}

export interface CredentialExecutionRef {
  providerId: string;
}

export type CredentialPlacement = "local" | "remote-storage" | "t3-assisted" | "t3-strict";

export interface CredentialBindingView {
  profileId: string;
  boundAtMs: number;
  bindingRevision?: number;
  storageRef?: CredentialStorageRef;
  materialRef?: CredentialMaterialRef;
  executionRef?: CredentialExecutionRef;
  placement?: CredentialPlacement;
  createdAt?: string;
  updatedAt?: string;
}

export interface RedactedSecretView {
  id: string;
  name: string;
  service: ServiceKind;
  placeholder: string;
  last4: string;
  headerName: string;
  headerPrefix: string;
  version: number;
  policy: CredentialPolicy;
  createdAtMs: number;
  updatedAtMs: number;
  credentialBinding?: CredentialBindingView;
  syncedToT3n?: boolean;
}

export interface AddSecretInput {
  name: string;
  service: ServiceKind;
  secretValue: string;
  placeholder?: string;
  headerName?: string;
  headerPrefix?: string;
  policy?: CredentialPolicy;
  profileId?: string;
}

export interface VaultInitOptions {
  mode?: "keychain" | "password";
  masterPassword?: string;
  kdfAlgorithm?: "argon2id" | "scrypt";
}

export interface VaultLockStatus {
  initialized: boolean;
  locked: boolean;
  kdfAlgorithm?: KdfAlgorithm;
  secretCount: number;
  idleTimeoutMs: number;
  autoLockAtMs: number | null;
  keychainAvailable: boolean;
  keychainPlatform: string;
  corrupted?: boolean;
  recoveryMode?: boolean;
  errorCode?: string;
  errorMessage?: string;
}

export interface PolicyEvaluationResult {
  allowed: boolean;
  reason?: string;
  ruleMatched: string;
  method: HttpMethod;
  host: string;
  path: string;
}

export interface AuditEntry {
  seq: number;
  timestamp: string;
  timestampMs: number;
  executionMode: ExecutionMode;
  actor: string;
  sessionId?: string;
  tokenId?: string;
  actorScope?: "admin" | "agent";
  credentialId: string;
  credentialName: string;
  placeholder: string;
  method: string;
  targetUrl: string;
  egressHost: string;
  verdict: AuditVerdict;
  phase?: AuditPhase;
  intentSeq?: number;
  requestedProvider?: ExecutionMode;
  effectiveProvider?: ExecutionMode;
  storageProviderId?: string;
  materialProviderId?: string;
  executionProviderId?: string;
  attestationIdentity?: string;
  callerMetadata?: string;
  statusCode?: number;
  outcome?: ExecutionOutcome;
  sent?: boolean;
  denyReason?: string;
  policySummary: string;
  requestDigest: string;
  prevHash: string;
  entryHash: string;
  signature: string;
  signerPublicKeyJwk: JsonWebKey;
}

export interface AuditPageResponse {
  entries: AuditEntry[];
  totalCount: number;
  nextCursor: string | null;
  hasMore: boolean;
}

export interface LedgerVerificationResult {
  valid: boolean;
  checkedCount: number;
  brokenAtSeq?: number;
  error?: string;
}

export interface EnclaveExecutionTrace {
  id: string;
  timestampMs: number;
  stepTitle: string;
  plannerPayload: {
    method: HttpMethod;
    url: string;
    headers: Record<string, string>;
    bodyPreview?: string;
  };
  enclaveVerdict: PolicyEvaluationResult;
  sanitizedOutputPreview: string;
  statusCode?: number;
  outcome?: ExecutionOutcome;
  sent?: boolean;
  retryDisposition?: RetryDisposition;
  latencyMs: number;
  auditHash: string;
  auditSeq: number;
  simulatedUpstream?: boolean;
}

export interface EnclaveHttpRequest {
  credentialId: string;
  actor: string;
  stepTitle: string;
  method: HttpMethod;
  url: string;
  headers?: Record<string, string>;
  body?: string;
  executionMode?: ExecutionMode;
  timeoutMs?: number;
  maxRedirects?: number;
  followRedirects?: boolean;
  dryRun?: boolean;
}

export interface EnclaveHttpResponse {
  allowed: boolean;
  statusCode: number;
  sanitizedBody: string;
  denyReason?: string;
  outcome: ExecutionOutcome;
  sent: boolean;
  retryDisposition: RetryDisposition;
  trace: EnclaveExecutionTrace;
  evidence?: {
    effectiveProfileId: string;
    executionMode: ExecutionMode;
    attested: boolean;
    attestationIdentity?: string;
    storageProviderId?: string;
    materialProviderId?: string;
    executionProviderId?: string;
  };
}

export interface T3nConnectionState {
  connected: boolean;
  environment: T3nEnvironment;
  nodeUrl: string;
  did?: string;
  attestationVerified: boolean;
  attestationSummary?: string;
  peerCount?: number;
  lastCheckedMs?: number;
  error?: string;
}

export interface RemoteProxyConnectionState {
  connected: boolean;
  baseUrl: string;
  role?: "admin" | "agent";
  label?: string;
  lastCheckedMs?: number;
  error?: string;
}

export interface PlannerCapability {
  id: string;
  name: string;
  service: ServiceKind;
  placeholder: string;
  allowedHosts: string[];
  policySummary: string;
}

export interface ProfileStateView {
  manifest: {
    profileId: string;
    kind: string;
    spiVersion: string;
    displayName: string;
    requiresAttestation: boolean;
    supportsSubprocessIsolation: boolean;
  };
  health: {
    profileId: string;
    lifecycleState: string;
    ready: boolean;
    attested: boolean;
    reason?: string;
    checkedAtMs: number;
  };
  isDefault: boolean;
}

export interface ProfilesSnapshotResponse {
  defaultProfileId: string;
  profiles: ProfileStateView[];
}

export interface RedactedTokenSessionView {
  sessionId: string;
  label: string;
  scope: "admin" | "agent";
  createdAtMs: number;
  expiresAtMs?: number;
  revokedAtMs?: number;
  lastUsedAtMs?: number;
}

export interface AuthorityStatusView {
  kind: "local-vault" | "remote-proxy" | "t3-cloud";
  connected: boolean;
  executionMode: ExecutionMode;
  label: string;
  subtitle: string;
  hardwareTeeAttested: boolean;
  remoteState?: RemoteProxyConnectionState;
  t3nState: T3nConnectionState;
}

export interface McpSetupView {
  mcpEntryPath: string;
  vaultFilePath: string;
  configJson: string;
}
