import {
  closeSync,
  existsSync,
  fsyncSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { dirname, join } from "node:path";
import type { AuthoritySnapshot, RecoveryReport } from "./authorityStoreTypes";
import { VaultCorruptedError } from "./errors";
import { ensurePrivateDir, ensurePrivateFileMode } from "./fileLock";

export function fsyncDirectory(dirPath: string): void {
  try {
    const dirFd = openSync(dirPath, "r");
    try {
      fsyncSync(dirFd);
    } finally {
      closeSync(dirFd);
    }
  } catch {
    // Some platforms/filesystems do not support fsync on directories
  }
}

export function atomicWritePrivateJson(targetPath: string, data: unknown): void {
  const dir = dirname(targetPath);
  ensurePrivateDir(dir);
  const tmpPath = `${targetPath}.tmp.${process.pid}.${Date.now()}.${Math.random().toString(36).slice(2, 6)}`;
  const payload = JSON.stringify(data, null, 2);

  const fd = openSync(tmpPath, "w", 0o600);
  try {
    writeSync(fd, payload, null, "utf8");
    fsyncSync(fd);
  } catch (err) {
    closeSync(fd);
    try {
      unlinkSync(tmpPath);
    } catch {
      // ignore
    }
    throw err;
  }
  closeSync(fd);

  renameSync(tmpPath, targetPath);
  ensurePrivateFileMode(targetPath);
  fsyncDirectory(dir);
}

export function createEmptyAuthoritySnapshot(): AuthoritySnapshot {
  return {
    formatVersion: 1,
    snapshotRevision: 0,
    lastWalSequence: 0,
    revisions: {},
    namespaces: {},
    outbox: [],
    idempotency: {},
    updatedAtMs: Date.now(),
  };
}

export class FileSnapshotStore {
  readonly recoveryReportPath: string;

  constructor(readonly snapshotPath: string) {
    this.recoveryReportPath = join(dirname(snapshotPath), "recovery", "last-recovery-report.json");
  }

  readSnapshotOptional(): AuthoritySnapshot | null {
    if (!existsSync(this.snapshotPath)) return null;
    const raw = readFileSync(this.snapshotPath, "utf8");
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      throw new VaultCorruptedError(
        `Authority snapshot JSON corrupted: ${err instanceof Error ? err.message : String(err)}`
      );
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new VaultCorruptedError("Authority snapshot root must be a JSON object.");
    }
    const snap = parsed as Partial<AuthoritySnapshot>;
    if (snap.formatVersion !== 1 || typeof snap.snapshotRevision !== "number") {
      throw new VaultCorruptedError(
        `Unsupported or corrupted authority snapshot formatVersion=${String(snap.formatVersion)}`
      );
    }
    return {
      formatVersion: 1,
      snapshotRevision: snap.snapshotRevision,
      lastWalSequence: typeof snap.lastWalSequence === "number" ? snap.lastWalSequence : 0,
      walBaseSequence: typeof snap.walBaseSequence === "number" ? snap.walBaseSequence : 0,
      walBaseHash: typeof snap.walBaseHash === "string" ? snap.walBaseHash : undefined,
      revisions: snap.revisions ?? {},
      namespaces: snap.namespaces ?? {},
      outbox: Array.isArray(snap.outbox) ? snap.outbox : [],
      idempotency: snap.idempotency ?? {},
      updatedAtMs: typeof snap.updatedAtMs === "number" ? snap.updatedAtMs : Date.now(),
    };
  }

  writeSnapshot(snapshot: AuthoritySnapshot): void {
    atomicWritePrivateJson(this.snapshotPath, snapshot);
  }

  writeRecoveryReport(report: RecoveryReport): void {
    const sanitized: RecoveryReport = {
      recoveredAtMs: report.recoveredAtMs,
      status: report.status,
      truncatedTrailingBytes: report.truncatedTrailingBytes,
      rolledForwardTransactions: report.rolledForwardTransactions,
      pendingOutboxCount: report.pendingOutboxCount,
      beforeSnapshotRevision: report.beforeSnapshotRevision,
      afterSnapshotRevision: report.afterSnapshotRevision,
      lastWalSequence: report.lastWalSequence,
      ...(report.errorCode ? { errorCode: report.errorCode } : {}),
      ...(report.errorMessage ? { errorMessage: report.errorMessage.slice(0, 300) } : {}),
    };
    atomicWritePrivateJson(this.recoveryReportPath, sanitized);
  }
}
