import type { ExecutionOutcome, RetryDisposition } from "@agent-key-vault/profile-spi";

export type ServiceKind = "github" | "email" | "llm" | "slack" | "custom";

export type HttpMethod = "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD";

export type T3nEnvironment = "sandbox" | "testnet" | "production";

export type ExecutionMode =
  | "local-vault"
  | "remote-isolated-proxy"
  | "t3-remote-unattested"
  | "t3-hardware-tee";

export type ProviderLifecycleState =
  | "discovered"
  | "connected"
  | "authenticated"
  | "attested"
  | "active";

export interface ActorContext {
  actorId: string;
  sessionId: string;
  tokenId?: string;
  scope: "admin" | "agent";
  issuedAtMs: number;
  expiresAtMs?: number;
  callerMetadata?: string;
}

export type AuditPhase =
  | "REQUEST_INTENT"
  | "REQUEST_STARTED"
  | "COMPLETED"
  | "DENIED"
  | "FAILED"
  | "UNKNOWN"
  | "VAULT_MUTATION";

export type KdfAlgorithm = "os-keychain" | "argon2id" | "scrypt";

export interface WrappedKeyBlob {
  ciphertextB64: string;
  nonceB64: string;
}

export interface KdfConfig {
  algorithm: KdfAlgorithm;
  saltB64: string;
  params: {
    // os-keychain
    platform?: string;
    account?: string;
    // argon2id
    t?: number;
    m?: number;
    p?: number;
    dkLen?: number;
    // scrypt
    N?: number;
    r?: number;
  };
}

export interface PermissionFlags {
  /** Read-Only / No-Delete: permits GET/HEAD only and blocks all write/delete requests */
  readOnly: boolean;
  /** Permits reading resource lists and details (GET) */
  allowRead: boolean;
  /** Permits creating comments or labels (POST/PATCH on comment/label paths), never DELETE */
  allowCommentOrLabel: boolean;
  /** Permits general write operations (POST/PUT/PATCH); enable with caution */
  allowWrite: boolean;
  /** Hard-blocks DELETE HTTP method and dangerous management endpoints */
  blockDelete: boolean;
  /** Strictly blocks injecting credentials into hosts outside the egress allowlist */
  enforceEgressAllowlist: boolean;
}

export interface CredentialPolicy {
  flags: PermissionFlags;
  /** Permitted outbound hostnames, e.g. ["api.github.com"] */
  allowedHosts: string[];
  /** Permitted API path prefixes, e.g. ["/repos/", "/user"] */
  allowedPathPrefixes: string[];
  /** Explicitly blocked path patterns, e.g. ["/delete", "/admin", "/settings"] */
  blockedPathPatterns: string[];
  /** Maximum invocations per minute */
  rateLimitPerMinute: number;
  /** Optional expiration timestamp (ms) */
  expiresAtMs?: number;
}

export interface SealedSecretRecord {
  id: string;
  name: string;
  service: ServiceKind;
  /** Safe placeholder exposed to the AI Planner, e.g. {{vault.github_pat}} */
  placeholder: string;
  /** Last 4 characters displayed for identification; plaintext is never echoed */
  last4: string;
  /** HTTP injection header name, e.g. "Authorization" or "X-API-Key" */
  headerName: string;
  headerPrefix: string;
  /** AES-256-GCM ciphertext and 12-byte nonce (unsealed only with active DEK) */
  ciphertextB64: string;
  nonceB64: string;
  version: number;
  policy: CredentialPolicy;
  createdAtMs: number;
  updatedAtMs: number;
  /** Persistent execution profile binding for per-credential routing (AR-P0-08) */
  credentialBinding?: {
    profileId: string;
    boundAtMs: number;
    bindingRevision?: number;
  };
  /** Whether this secret has been synced to Terminal 3 OrgData */
  syncedToT3n?: boolean;
  t3nSecretVersion?: number;
}

export interface VaultEnvelopeV2 {
  version: 2;
  revision?: number;
  kdf: KdfConfig;
  wrappedDek: WrappedKeyBlob;
  secrets: SealedSecretRecord[];
  audit?: {
    signerPublicKeyJwk?: JsonWebKey;
    wrappedSigningPrivateKey?: WrappedKeyBlob;
    entries: AuditEntry[];
  };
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

export class VaultError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "VaultError";
    this.code = code;
  }
}

export class VaultLockedError extends VaultError {
  constructor(message = "Vault is locked. Unlock it first.") {
    super("VAULT_LOCKED", message);
    this.name = "VaultLockedError";
  }
}

export class VaultNotInitializedError extends VaultError {
  constructor(message = "Vault is not initialized. Initialize with Keychain or Master Password first.") {
    super("VAULT_NOT_INITIALIZED", message);
    this.name = "VaultNotInitializedError";
  }
}

export class VaultAlreadyInitializedError extends VaultError {
  constructor(message = "Vault is already initialized. Unlock it instead of re-initializing.") {
    super("VAULT_ALREADY_INITIALIZED", message);
    this.name = "VaultAlreadyInitializedError";
  }
}

export class InvalidMasterPasswordError extends VaultError {
  constructor(message = "Invalid master password or KEK; failed to unwrap DEK.") {
    super("INVALID_MASTER_PASSWORD", message);
    this.name = "InvalidMasterPasswordError";
  }
}

export class VaultCorruptedError extends VaultError {
  constructor(message = "Vault file is corrupted or malformed.") {
    super("VAULT_CORRUPTED", message);
    this.name = "VaultCorruptedError";
  }
}

export class VaultFileNotFoundError extends VaultError {
  constructor(message = "Vault file does not exist.") {
    super("VAULT_FILE_NOT_FOUND", message);
    this.name = "VaultFileNotFoundError";
  }
}

export class VaultFilePermissionError extends VaultError {
  constructor(message = "Insufficient permissions to access vault file.") {
    super("VAULT_PERMISSION_ERROR", message);
    this.name = "VaultFilePermissionError";
  }
}

export class VaultFileReadError extends VaultError {
  constructor(message = "Failed to read vault file.") {
    super("VAULT_READ_ERROR", message);
    this.name = "VaultFileReadError";
  }
}

export class VaultVersionConflictError extends VaultError {
  constructor(message = "Concurrent modification detected (vault revision conflict). Reload and retry.") {
    super("VAULT_VERSION_CONFLICT", message);
    this.name = "VaultVersionConflictError";
  }
}

export interface PolicyEvaluationResult {
  allowed: boolean;
  reason?: string;
  ruleMatched: string;
  method: HttpMethod;
  host: string;
  path: string;
}

export type AuditVerdict = "ALLOWED" | "DENIED" | "VAULT_MUTATION";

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
  /** Untrusted AI planner sees ONLY placeholders */
  plannerPayload: {
    method: HttpMethod;
    url: string;
    headers: Record<string, string>;
    bodyPreview?: string;
  };
  /** Evaluation performed by the policy engine before secret unsealing */
  enclaveVerdict: PolicyEvaluationResult;
  /** Scrubbed response snippet returned to the AI planner */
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
