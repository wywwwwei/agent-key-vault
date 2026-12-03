export type ServiceKind = "github" | "email" | "llm" | "slack" | "custom";

export type HttpMethod = "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD";

export type T3nEnvironment = "sandbox" | "testnet" | "production";

export type ExecutionMode =
  | "local-vault"
  | "t3-remote-unattested"
  | "t3-hardware-tee";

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
  /** AES-256-GCM ciphertext and IV (unsealed only inside the proxy execution function) */
  ciphertextB64: string;
  ivB64: string;
  version: number;
  policy: CredentialPolicy;
  createdAtMs: number;
  updatedAtMs: number;
  /** Whether this secret has been synced to the T3N TEE OrgData / KV store */
  syncedToT3n?: boolean;
  t3nSecretVersion?: number;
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
  credentialId: string;
  credentialName: string;
  placeholder: string;
  method: string;
  targetUrl: string;
  egressHost: string;
  verdict: AuditVerdict;
  statusCode?: number;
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
  latencyMs: number;
  auditHash: string;
  auditSeq: number;
  simulatedUpstream?: boolean;
}

export interface AgentMessage {
  id: string;
  role: "user" | "assistant" | "system";
  content: string;
  timestampMs: number;
  traces?: EnclaveExecutionTrace[];
  modeLabel?: string;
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
