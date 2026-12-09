import type { ExecutionOutcome, RetryDisposition } from "@agent-key-vault/profile-spi";

export interface ExecutionRecord {
  idempotencyKey: string;
  requestId: string;
  credentialId: string;
  outcome: ExecutionOutcome;
  statusCode: number;
  sent: boolean;
  retryDisposition: RetryDisposition;
  updatedAtMs: number;
}

/**
 * Execution state owner: tracks execution outcomes by idempotencyKey
 * without storing plaintext credentials.
 */
export class ExecutionRepository {
  private readonly records = new Map<string, ExecutionRecord>();

  getByIdempotencyKey(key: string): ExecutionRecord | undefined {
    return this.records.get(key);
  }

  save(record: ExecutionRecord): void {
    this.records.set(record.idempotencyKey, record);
  }

  listRecent(limit = 50): ExecutionRecord[] {
    return Array.from(this.records.values()).slice(-limit);
  }
}
