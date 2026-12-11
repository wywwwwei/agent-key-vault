import { randomUUID } from "node:crypto";
import { join } from "node:path";
import type {
  AuditOutboxEvent,
  AuthorityCommandContext,
  AuthoritySnapshot,
  AuthorityTransaction,
  AuthorityWalFrame,
  CheckpointResult,
  CommitResult,
  DurableAuthorityStore,
  FileAuthorityFaultHooks,
  IdempotencyEntry,
  ModuleMutation,
  ModuleOwner,
  RecoveryReport,
} from "./authorityStoreTypes";
import { VaultError, VaultVersionConflictError } from "./errors";
import { acquireExclusiveFileLock, ensurePrivateDir, type ExclusiveFileLock } from "./fileLock";
import { createEmptyAuthoritySnapshot, FileSnapshotStore } from "./fileSnapshotStore";
import {
  computeWalFrameHash,
  FileWriteAheadLog,
  WAL_GENESIS_HASH,
} from "./fileWriteAheadLog";

export function applyMutationsToSnapshot(
  base: AuthoritySnapshot,
  mutations: ModuleMutation[],
  auditOutbox: AuditOutboxEvent[],
  idempotencyEntry: IdempotencyEntry | undefined,
  walSequence: number
): AuthoritySnapshot {
  const nextRevisions: Record<string, number> = { ...base.revisions };
  const nextNamespaces: Record<string, Record<string, unknown>> = {};
  for (const [ns, tbl] of Object.entries(base.namespaces)) {
    nextNamespaces[ns] = { ...tbl };
  }

  const touchedOwners = new Set<string>();
  for (const mut of mutations) {
    touchedOwners.add(mut.owner);
    if (!nextNamespaces[mut.namespace]) {
      nextNamespaces[mut.namespace] = {};
    }
    if (mut.op === "delete") {
      delete nextNamespaces[mut.namespace][mut.key];
    } else if (mut.op === "merge") {
      const prev = nextNamespaces[mut.namespace][mut.key];
      const prevObj =
        prev && typeof prev === "object" && !Array.isArray(prev)
          ? (prev as Record<string, unknown>)
          : {};
      const nextObj =
        mut.afterImage && typeof mut.afterImage === "object" && !Array.isArray(mut.afterImage)
          ? (mut.afterImage as Record<string, unknown>)
          : {};
      nextNamespaces[mut.namespace][mut.key] = { ...prevObj, ...nextObj };
    } else {
      nextNamespaces[mut.namespace][mut.key] = mut.afterImage;
    }
  }

  for (const owner of touchedOwners) {
    nextRevisions[owner] = (nextRevisions[owner] ?? 0) + 1;
  }

  const existingIds = new Set(base.outbox.map((o) => o.eventId));
  const mergedOutbox = [...base.outbox];
  for (const evt of auditOutbox) {
    if (!existingIds.has(evt.eventId)) {
      mergedOutbox.push(evt);
      existingIds.add(evt.eventId);
    }
  }
  const pendingOutboxCount = mergedOutbox.filter((o) => !o.dispatchedAtMs).length;
  if (pendingOutboxCount > DEFAULT_MAX_PENDING_OUTBOX_EVENTS) {
    throw new VaultError(
      "OUTBOX_BACKPRESSURE",
      `Audit outbox pending capacity exceeded (${pendingOutboxCount} > ${DEFAULT_MAX_PENDING_OUTBOX_EVENTS}).`
    );
  }

  const nextIdempotency = { ...base.idempotency };
  if (idempotencyEntry) {
    nextIdempotency[idempotencyEntry.commandId] = idempotencyEntry;
  }

  return {
    formatVersion: 1,
    snapshotRevision: base.snapshotRevision + 1,
    lastWalSequence: walSequence,
    walBaseSequence: base.walBaseSequence ?? 0,
    walBaseHash: base.walBaseHash ?? WAL_GENESIS_HASH,
    revisions: nextRevisions,
    namespaces: nextNamespaces,
    outbox: mergedOutbox,
    idempotency: nextIdempotency,
    updatedAtMs: Date.now(),
  };
}

export const DEFAULT_MAX_PENDING_OUTBOX_EVENTS = 10_000;
export const DEFAULT_RETAINED_DISPATCHED_OUTBOX_EVENTS = 500;

export interface FileAuthorityStoreOptions {
  faultHooks?: FileAuthorityFaultHooks;
  staleLockMs?: number;
  maxWalFrameBytes?: number;
  maxWalTotalBytes?: number;
}

/**
 * Zero-native-dependency Durable Authority Store (`AO-P0-02`):
 * Implements Snapshot + length-prefixed SHA-256 WAL + atomic fsync/rename + `0700`/`0600`
 * + exclusive cross-process writer lock + deterministic crash roll-forward recovery.
 */
export class FileAuthorityStore implements DurableAuthorityStore {
  readonly driver = "file" as const;
  readonly baseDir: string;
  readonly snapshotStore: FileSnapshotStore;
  readonly wal: FileWriteAheadLog;
  readonly lockPath: string;

  private readonly faultHooks?: FileAuthorityFaultHooks;
  private readonly staleLockMs?: number;
  private fileLock: ExclusiveFileLock | null = null;
  private txQueue: Promise<void> = Promise.resolve();
  private lastWalSequence = 0;
  private lastWalHash = WAL_GENESIS_HASH;
  private recoveryMode = false;

  constructor(baseDir: string, options: FileAuthorityStoreOptions = {}) {
    this.baseDir = baseDir;
    ensurePrivateDir(baseDir);
    this.snapshotStore = new FileSnapshotStore(join(baseDir, "authority.snapshot.json"));
    this.wal = new FileWriteAheadLog(join(baseDir, "authority.wal"), {
      maxFrameBytes: options.maxWalFrameBytes,
      maxTotalBytes: options.maxWalTotalBytes,
    });
    this.lockPath = join(baseDir, "authority.lock");
    this.faultHooks = options.faultHooks;
    this.staleLockMs = options.staleLockMs;
  }

  private ensureWriterLock(): void {
    if (!this.fileLock) {
      this.fileLock = acquireExclusiveFileLock(this.lockPath, {
        staleLockMs: this.staleLockMs,
      });
    }
  }

  private withMutex<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.txQueue.then(fn, fn);
    this.txQueue = run.then(
      () => undefined,
      () => undefined
    );
    return run;
  }

  async readSnapshot(): Promise<AuthoritySnapshot> {
    const snap = this.snapshotStore.readSnapshotOptional();
    return snap ?? createEmptyAuthoritySnapshot();
  }

  async recover(): Promise<RecoveryReport> {
    return this.withMutex(async () => {
      this.ensureWriterLock();
      let snapshot: AuthoritySnapshot;
      let beforeSnapshotRevision = 0;
      try {
        snapshot = this.snapshotStore.readSnapshotOptional() ?? createEmptyAuthoritySnapshot();
        beforeSnapshotRevision = snapshot.snapshotRevision;
      } catch (err) {
        this.recoveryMode = true;
        const report: RecoveryReport = {
          recoveredAtMs: Date.now(),
          status: "recovery_mode",
          truncatedTrailingBytes: 0,
          rolledForwardTransactions: [],
          pendingOutboxCount: 0,
          beforeSnapshotRevision: 0,
          afterSnapshotRevision: 0,
          lastWalSequence: 0,
          errorCode: err instanceof VaultError ? err.code : "SNAPSHOT_CORRUPTED",
          errorMessage: err instanceof Error ? err.message : String(err),
        };
        this.snapshotStore.writeRecoveryReport(report);
        throw err;
      }

      let walResult;
      const baseSeq = snapshot.walBaseSequence ?? 0;
      const baseHash = snapshot.walBaseHash ?? WAL_GENESIS_HASH;
      try {
        walResult = this.wal.readAndRecover({
          truncateIncompleteTail: true,
          expectedStartSequence: baseSeq + 1,
          expectedStartPrevHash: baseHash,
        });
      } catch (err) {
        this.recoveryMode = true;
        const report: RecoveryReport = {
          recoveredAtMs: Date.now(),
          status: "recovery_mode",
          truncatedTrailingBytes: 0,
          rolledForwardTransactions: [],
          pendingOutboxCount: snapshot.outbox.filter((o) => !o.dispatchedAtMs).length,
          beforeSnapshotRevision,
          afterSnapshotRevision: beforeSnapshotRevision,
          lastWalSequence: snapshot.lastWalSequence,
          errorCode: err instanceof VaultError ? err.code : "WAL_CORRUPTED",
          errorMessage: err instanceof Error ? err.message : String(err),
        };
        this.snapshotStore.writeRecoveryReport(report);
        throw err;
      }

      this.lastWalSequence = walResult.lastSequence;
      this.lastWalHash = walResult.lastFrameHash;

      const committedTxIds = new Set<string>();
      const abortedTxIds = new Set<string>();
      const preparedFrames: AuthorityWalFrame[] = [];

      for (const frame of walResult.frames) {
        if (frame.phase === "COMMIT") committedTxIds.add(frame.transactionId);
        else if (frame.phase === "ABORT") abortedTxIds.add(frame.transactionId);
        else if (frame.phase === "PREPARE") preparedFrames.push(frame);
      }

      const rolledForwardTransactions: string[] = [];
      for (const prep of preparedFrames) {
        if (abortedTxIds.has(prep.transactionId)) continue;
        if (!committedTxIds.has(prep.transactionId)) {
          // Deterministic roll-forward from persisted PREPARE after-image
          if (snapshot.lastWalSequence < prep.sequence) {
            snapshot = applyMutationsToSnapshot(
              snapshot,
              prep.mutations,
              prep.auditOutbox,
              undefined,
              prep.sequence
            );
            this.snapshotStore.writeSnapshot(snapshot);
          }
          const commitSeq = this.lastWalSequence + 1;
          const commitBody: Omit<AuthorityWalFrame, "frameHash"> = {
            formatVersion: 1,
            sequence: commitSeq,
            transactionId: prep.transactionId,
            phase: "COMMIT",
            commandId: prep.commandId,
            expectedRevisions: prep.expectedRevisions,
            mutations: [],
            auditOutbox: [],
            timestampMs: Date.now(),
            previousFrameHash: this.lastWalHash,
          };
          const commitFrame: AuthorityWalFrame = {
            ...commitBody,
            frameHash: computeWalFrameHash(commitBody),
          };
          this.wal.appendFrame(commitFrame);
          this.lastWalSequence = commitSeq;
          this.lastWalHash = commitFrame.frameHash;
          rolledForwardTransactions.push(prep.transactionId);
        }
      }

      const report: RecoveryReport = {
        recoveredAtMs: Date.now(),
        status:
          walResult.truncatedTrailingBytes > 0 || rolledForwardTransactions.length > 0
            ? "recovered"
            : "clean",
        truncatedTrailingBytes: walResult.truncatedTrailingBytes,
        rolledForwardTransactions,
        pendingOutboxCount: snapshot.outbox.filter((o) => !o.dispatchedAtMs).length,
        beforeSnapshotRevision,
        afterSnapshotRevision: snapshot.snapshotRevision,
        lastWalSequence: this.lastWalSequence,
      };
      this.snapshotStore.writeRecoveryReport(report);
      this.recoveryMode = false;
      return report;
    });
  }

  async begin(command: AuthorityCommandContext): Promise<AuthorityTransaction> {
    if (this.recoveryMode) {
      throw new VaultError(
        "VAULT_CORRUPTED",
        "Authority store is in Recovery Mode; mutations are blocked (fail-closed)."
      );
    }
    this.ensureWriterLock();

    const transactionId = `tx_${randomUUID()}`;
    const expectedRevisions: Record<string, number> = {};
    const mutations: ModuleMutation[] = [];
    const auditOutbox: AuditOutboxEvent[] = [];
    let pendingIdempotency: IdempotencyEntry | undefined;
    let finalized = false;

    const tx: AuthorityTransaction = {
      transactionId,
      expectRevision(owner: ModuleOwner, revision: number) {
        expectedRevisions[owner] = revision;
      },
      mutate(owner: ModuleOwner, mutation) {
        mutations.push({ owner, ...mutation });
      },
      enqueueAudit(event) {
        auditOutbox.push({
          ...event,
          transactionId,
          createdAtMs: Date.now(),
        });
      },
      recordIdempotency(entry) {
        pendingIdempotency = {
          ...entry,
          updatedAtMs: Date.now(),
        };
      },
      validate: async () => {
        const snap = await this.readSnapshot();
        for (const [owner, expected] of Object.entries(expectedRevisions)) {
          const actual = snap.revisions[owner] ?? 0;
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
          this.ensureWriterLock();

          const currentSnap =
            this.snapshotStore.readSnapshotOptional() ?? createEmptyAuthoritySnapshot();
          for (const [owner, expected] of Object.entries(expectedRevisions)) {
            const actual = currentSnap.revisions[owner] ?? 0;
            if (actual !== expected) {
              throw new VaultVersionConflictError(
                `Module "${owner}" revision conflict: expected ${expected}, actual ${actual}`
              );
            }
          }

          // 1. Append PREPARE + fsync BEFORE touching Snapshot
          const prepareSeq = this.lastWalSequence + 1;
          const prepareBody: Omit<AuthorityWalFrame, "frameHash"> = {
            formatVersion: 1,
            sequence: prepareSeq,
            transactionId,
            phase: "PREPARE",
            commandId: command.commandId,
            expectedRevisions,
            mutations,
            auditOutbox,
            timestampMs: Date.now(),
            previousFrameHash: this.lastWalHash,
          };
          const prepareFrame: AuthorityWalFrame = {
            ...prepareBody,
            frameHash: computeWalFrameHash(prepareBody),
          };
          this.wal.appendFrame(prepareFrame);
          this.lastWalSequence = prepareSeq;
          this.lastWalHash = prepareFrame.frameHash;

          this.faultHooks?.beforeSnapshotWrite?.(transactionId);

          // 2. Atomic Snapshot write (temp write + fsync + rename + dir fsync)
          const nextSnap = applyMutationsToSnapshot(
            currentSnap,
            mutations,
            auditOutbox,
            pendingIdempotency,
            prepareSeq
          );
          this.snapshotStore.writeSnapshot(nextSnap);

          this.faultHooks?.afterSnapshotBeforeCommit?.(transactionId);

          // 3. Append COMMIT + fsync BEFORE returning success
          const commitSeq = this.lastWalSequence + 1;
          const commitBody: Omit<AuthorityWalFrame, "frameHash"> = {
            formatVersion: 1,
            sequence: commitSeq,
            transactionId,
            phase: "COMMIT",
            commandId: command.commandId,
            expectedRevisions,
            mutations: [],
            auditOutbox: [],
            timestampMs: Date.now(),
            previousFrameHash: this.lastWalHash,
          };
          const commitFrame: AuthorityWalFrame = {
            ...commitBody,
            frameHash: computeWalFrameHash(commitBody),
          };
          this.wal.appendFrame(commitFrame);
          this.lastWalSequence = commitSeq;
          this.lastWalHash = commitFrame.frameHash;

          this.faultHooks?.afterCommitBeforeResponse?.(transactionId);

          return {
            transactionId,
            snapshotRevision: nextSnap.snapshotRevision,
            walSequence: commitSeq,
            revisions: nextSnap.revisions,
            committedOutbox: auditOutbox,
          };
        });
      },
      abort: async () => {
        if (finalized) return;
        finalized = true;
      },
    };

    return tx;
  }

  async markOutboxDispatched(eventIds: string[]): Promise<void> {
    if (eventIds.length === 0) return;
    await this.withMutex(async () => {
      const snap = this.snapshotStore.readSnapshotOptional() ?? createEmptyAuthoritySnapshot();
      const targetSet = new Set(eventIds);
      const nowMs = Date.now();
      const updatedOutbox = snap.outbox.map((evt) =>
        targetSet.has(evt.eventId) && !evt.dispatchedAtMs
          ? { ...evt, dispatchedAtMs: nowMs }
          : evt
      );
      const pending = updatedOutbox.filter((evt) => !evt.dispatchedAtMs);
      const dispatched = updatedOutbox
        .filter((evt) => Boolean(evt.dispatchedAtMs))
        .slice(-DEFAULT_RETAINED_DISPATCHED_OUTBOX_EVENTS);
      this.snapshotStore.writeSnapshot({
        ...snap,
        outbox: [...pending, ...dispatched],
        updatedAtMs: nowMs,
      });
    });
  }

  async checkpoint(): Promise<CheckpointResult> {
    return this.withMutex(async () => {
      this.ensureWriterLock();
      const snap = this.snapshotStore.readSnapshotOptional() ?? createEmptyAuthoritySnapshot();
      const compactedSeq = Math.max(this.lastWalSequence, snap.lastWalSequence);
      const nowMs = Date.now();
      const nextSnap: AuthoritySnapshot = {
        ...snap,
        lastWalSequence: compactedSeq,
        walBaseSequence: compactedSeq,
        walBaseHash: this.lastWalHash,
        updatedAtMs: nowMs,
      };
      // Snapshot must persist BEFORE WAL compaction; sequence remains strictly monotonic across checkpoints.
      this.snapshotStore.writeSnapshot(nextSnap);
      this.wal.resetEmpty();
      this.lastWalSequence = compactedSeq;
      return {
        snapshotRevision: nextSnap.snapshotRevision,
        compactedWalSequence: compactedSeq,
        compactedAtMs: nowMs,
      };
    });
  }

  async close(): Promise<void> {
    this.fileLock?.release();
    this.fileLock = null;
  }
}
