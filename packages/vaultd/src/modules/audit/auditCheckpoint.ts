import { existsSync, readFileSync } from "node:fs";
import type { AuditEntry } from "@agent-key-vault/client-vaultd-api";
import { atomicWritePrivateJson } from "../../infrastructure/fileSnapshotStore";

export interface ExternalAuditCheckpoint {
  formatVersion: 1;
  seq: number;
  headHash: string;
  exportedAtMs: number;
}

export interface CheckpointCompareResult {
  consistent: boolean;
  rollbackDetected: boolean;
  reason?: string;
}

/**
 * Independent external Audit Checkpoint (`audit.checkpoint.json`) (`AO-P0-07` / `AUDIT-10`):
 * Whole-journal rollback is detected only when comparing current journal state against an
 * externally saved checkpoint proof.
 */
export class AuditCheckpointStore {
  constructor(private readonly checkpointPath: string) {}

  exportCheckpoint(entries: AuditEntry[]): ExternalAuditCheckpoint {
    const last = entries.length > 0 ? entries[entries.length - 1] : null;
    const checkpoint: ExternalAuditCheckpoint = {
      formatVersion: 1,
      seq: last?.seq ?? 0,
      headHash: last?.entryHash ?? "0".repeat(64),
      exportedAtMs: Date.now(),
    };
    atomicWritePrivateJson(this.checkpointPath, checkpoint);
    return checkpoint;
  }

  readCheckpoint(): ExternalAuditCheckpoint | null {
    if (!existsSync(this.checkpointPath)) return null;
    return JSON.parse(readFileSync(this.checkpointPath, "utf8")) as ExternalAuditCheckpoint;
  }

  compareAgainstExternal(
    entries: AuditEntry[],
    external: ExternalAuditCheckpoint
  ): CheckpointCompareResult {
    if (external.seq === 0) {
      return { consistent: true, rollbackDetected: false };
    }
    if (entries.length < external.seq) {
      return {
        consistent: false,
        rollbackDetected: true,
        reason: `Audit journal rollback detected: external checkpoint seq=${external.seq}, current journal length=${entries.length}`,
      };
    }
    const atSeq = entries[external.seq - 1];
    if (!atSeq || atSeq.entryHash !== external.headHash) {
      return {
        consistent: false,
        rollbackDetected: true,
        reason: `Audit journal divergence at seq=${external.seq}: headHash mismatch against external checkpoint`,
      };
    }
    return { consistent: true, rollbackDetected: false };
  }
}
