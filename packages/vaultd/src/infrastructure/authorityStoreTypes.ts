export type {
  AuditOutboxEvent,
  AuthorityCommandContext,
  AuthoritySnapshot,
  AuthorityTransaction,
  AuthorityWalFrame,
  CheckpointResult,
  CommitResult,
  DurableAuthorityStore,
  IdempotencyEntry,
  ModuleMutation,
  ModuleOwner,
  RecoveryReport,
  WalFramePhase,
} from "../kernel/durableAuthorityStore";

export interface FileAuthorityFaultHooks {
  beforeSnapshotWrite?: (txId: string) => void;
  afterSnapshotBeforeCommit?: (txId: string) => void;
  afterCommitBeforeResponse?: (txId: string) => void;
}
