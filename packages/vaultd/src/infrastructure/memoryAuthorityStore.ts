import { randomUUID } from "node:crypto";
import type {
  AuditOutboxEvent,
  AuthorityCommandContext,
  AuthoritySnapshot,
  AuthorityTransaction,
  CheckpointResult,
  CommitResult,
  DurableAuthorityStore,
  IdempotencyEntry,
  ModuleMutation,
  ModuleOwner,
  RecoveryReport,
} from "./authorityStoreTypes";
import { VaultVersionConflictError } from "./errors";
import { applyMutationsToSnapshot } from "./fileAuthorityStore";
import { createEmptyAuthoritySnapshot } from "./fileSnapshotStore";

/**
 * In-memory DurableAuthorityStore for fast, isolated unit tests (`AO-P0-01`).
 */
export class MemoryAuthorityStore implements DurableAuthorityStore {
  readonly driver = "memory" as const;
  private snapshot: AuthoritySnapshot = createEmptyAuthoritySnapshot();
  private walSeq = 0;
  private txQueue: Promise<void> = Promise.resolve();

  private withMutex<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.txQueue.then(fn, fn);
    this.txQueue = run.then(
      () => undefined,
      () => undefined
    );
    return run;
  }

  async readSnapshot(): Promise<AuthoritySnapshot> {
    return structuredClone(this.snapshot);
  }

  async recover(): Promise<RecoveryReport> {
    return {
      recoveredAtMs: Date.now(),
      status: "clean",
      truncatedTrailingBytes: 0,
      rolledForwardTransactions: [],
      pendingOutboxCount: this.snapshot.outbox.filter((o) => !o.dispatchedAtMs).length,
      beforeSnapshotRevision: this.snapshot.snapshotRevision,
      afterSnapshotRevision: this.snapshot.snapshotRevision,
      lastWalSequence: this.walSeq,
    };
  }

  async begin(command: AuthorityCommandContext): Promise<AuthorityTransaction> {
    const transactionId = `memtx_${randomUUID()}`;
    const expectedRevisions: Record<string, number> = {};
    const mutations: ModuleMutation[] = [];
    const auditOutbox: AuditOutboxEvent[] = [];
    let pendingIdempotency: IdempotencyEntry | undefined;
    let finalized = false;

    return {
      transactionId,
      expectRevision: (owner: ModuleOwner, revision: number) => {
        expectedRevisions[owner] = revision;
      },
      mutate: (owner: ModuleOwner, mutation) => {
        mutations.push({ owner, ...mutation });
      },
      enqueueAudit: (event) => {
        auditOutbox.push({
          ...event,
          transactionId,
          createdAtMs: Date.now(),
        });
      },
      recordIdempotency: (entry) => {
        pendingIdempotency = {
          ...entry,
          updatedAtMs: Date.now(),
        };
      },
      validate: async () => {
        for (const [owner, expected] of Object.entries(expectedRevisions)) {
          const actual = this.snapshot.revisions[owner] ?? 0;
          if (actual !== expected) {
            throw new VaultVersionConflictError(
              `Module "${owner}" revision conflict: expected ${expected}, actual ${actual}`
            );
          }
        }
      },
      commit: async (): Promise<CommitResult> => {
        return this.withMutex(async () => {
          if (finalized) {
            throw new Error(`Transaction ${transactionId} already finalized.`);
          }
          finalized = true;
          for (const [owner, expected] of Object.entries(expectedRevisions)) {
            const actual = this.snapshot.revisions[owner] ?? 0;
            if (actual !== expected) {
              throw new VaultVersionConflictError(
                `Module "${owner}" revision conflict: expected ${expected}, actual ${actual}`
              );
            }
          }
          this.walSeq += 2;
          this.snapshot = applyMutationsToSnapshot(
            this.snapshot,
            mutations,
            auditOutbox,
            pendingIdempotency ?? {
              commandId: command.commandId,
              actorId: command.actorId,
              status: "committed",
              expiresAtMs: Date.now() + 5 * 60_000,
              updatedAtMs: Date.now(),
            },
            this.walSeq
          );
          return {
            transactionId,
            snapshotRevision: this.snapshot.snapshotRevision,
            walSequence: this.walSeq,
            revisions: { ...this.snapshot.revisions },
            committedOutbox: auditOutbox,
          };
        });
      },
      abort: async () => {
        finalized = true;
      },
    };
  }

  async markOutboxDispatched(eventIds: string[]): Promise<void> {
    const target = new Set(eventIds);
    const now = Date.now();
    this.snapshot = {
      ...this.snapshot,
      outbox: this.snapshot.outbox.map((e) =>
        target.has(e.eventId) && !e.dispatchedAtMs ? { ...e, dispatchedAtMs: now } : e
      ),
    };
  }

  async checkpoint(): Promise<CheckpointResult> {
    return {
      snapshotRevision: this.snapshot.snapshotRevision,
      compactedWalSequence: this.walSeq,
      compactedAtMs: Date.now(),
    };
  }
}
