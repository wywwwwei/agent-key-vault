export type ModuleOwner =
  | "identity"
  | "lifecycle"
  | "credentials"
  | "policy"
  | "execution"
  | "audit"
  | "profiles"
  | "migration"
  | "kernel";

export interface ModuleMutation {
  owner: ModuleOwner;
  namespace: string;
  op: "put" | "delete" | "merge";
  key: string;
  afterImage?: unknown;
}

export interface AuditOutboxEvent {
  eventId: string;
  transactionId: string;
  seqHint?: number;
  payload: Record<string, unknown>;
  createdAtMs: number;
  dispatchedAtMs?: number;
  attempts?: number;
  lastError?: string;
}

export interface IdempotencyEntry {
  commandId: string;
  actorId: string;
  requestDigest?: string;
  status: "pending" | "committed" | "failed";
  result?: unknown;
  errorCode?: string;
  expiresAtMs: number;
  updatedAtMs: number;
}

export interface AuthoritySnapshot {
  formatVersion: 1;
  snapshotRevision: number;
  lastWalSequence: number;
  walBaseSequence?: number;
  walBaseHash?: string;
  revisions: Record<string, number>;
  namespaces: Record<string, Record<string, unknown>>;
  outbox: AuditOutboxEvent[];
  idempotency: Record<string, IdempotencyEntry>;
  updatedAtMs: number;
}

export type WalFramePhase = "PREPARE" | "COMMIT" | "ABORT" | "CHECKPOINT";

export interface AuthorityWalFrame {
  formatVersion: 1;
  sequence: number;
  transactionId: string;
  phase: WalFramePhase;
  commandId: string;
  expectedRevisions: Record<string, number>;
  mutations: ModuleMutation[];
  auditOutbox: AuditOutboxEvent[];
  timestampMs: number;
  previousFrameHash: string;
  frameHash: string;
}

export interface AuthorityCommandContext {
  commandId: string;
  actorId: string;
  startedAtMs?: number;
}

export interface CommitResult {
  transactionId: string;
  snapshotRevision: number;
  walSequence: number;
  revisions: Record<string, number>;
  committedOutbox: AuditOutboxEvent[];
}

export interface RecoveryReport {
  recoveredAtMs: number;
  status: "clean" | "recovered" | "recovery_mode";
  truncatedTrailingBytes: number;
  rolledForwardTransactions: string[];
  pendingOutboxCount: number;
  beforeSnapshotRevision: number;
  afterSnapshotRevision: number;
  lastWalSequence: number;
  errorCode?: string;
  errorMessage?: string;
}

export interface CheckpointResult {
  snapshotRevision: number;
  compactedWalSequence: number;
  compactedAtMs: number;
}

export interface AuthorityTransaction {
  readonly transactionId: string;
  expectRevision(owner: ModuleOwner, revision: number): void;
  mutate(owner: ModuleOwner, mutation: Omit<ModuleMutation, "owner">): void;
  enqueueAudit(event: Omit<AuditOutboxEvent, "transactionId" | "createdAtMs">): void;
  recordIdempotency(entry: Omit<IdempotencyEntry, "updatedAtMs">): void;
  validate(): Promise<void>;
  commit(): Promise<CommitResult>;
  abort(reason: string): Promise<void>;
}

/**
 * Backend-agnostic Durable Authority Store contract (`AO-P0-01`).
 * Kernel and UnitOfWork depend solely on this port, never on concrete file or SQLite drivers.
 */
export interface DurableAuthorityStore {
  readonly driver: "file" | "memory" | "sqlite";
  readSnapshot(): Promise<AuthoritySnapshot>;
  begin(command: AuthorityCommandContext): Promise<AuthorityTransaction>;
  markOutboxDispatched(eventIds: string[]): Promise<void>;
  recover(): Promise<RecoveryReport>;
  checkpoint(): Promise<CheckpointResult>;
  close?(): Promise<void>;
}
