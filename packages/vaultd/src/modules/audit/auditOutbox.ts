import type { AuditEntry } from "@agent-key-vault/client-vaultd-api";
import type { AuditOutboxEvent, DurableAuthorityStore } from "../../infrastructure/authorityStoreTypes";
import type { AppendAuditParams, AuditLedger } from "./auditLedger";

/**
 * Idempotent Audit Outbox consumer (`AO-P0-03` / `AO-P0-07`):
 * Ensures committed business state is never rolled back if the Audit Journal is temporarily
 * unwritable, and deduplicates retried outbox events by `eventId`.
 */
export class AuditOutboxConsumer {
  private readonly processedEventIds = new Set<string>();
  private readonly retryState = new Map<string, { attempts: number; nextRetryAtMs: number; lastError: string }>();
  private draining = false;

  constructor(
    private readonly ledger: AuditLedger,
    private readonly durableStore: DurableAuthorityStore
  ) {}

  async flushPending(options: { ignoreBackoff?: boolean } = {}): Promise<{
    deliveredCount: number;
    failedCount: number;
    skippedBackoffCount: number;
  }> {
    if (this.draining) {
      return { deliveredCount: 0, failedCount: 0, skippedBackoffCount: 0 };
    }
    this.draining = true;
    try {
      const snap = await this.durableStore.readSnapshot();
      const pending = snap.outbox.filter((evt) => !evt.dispatchedAtMs);
      if (pending.length === 0) {
        return { deliveredCount: 0, failedCount: 0, skippedBackoffCount: 0 };
      }

      const existingEntries = await this.ledger.getEntries();
      for (const entry of existingEntries) {
        if (entry.callerMetadata?.startsWith("outbox:")) {
          this.processedEventIds.add(entry.callerMetadata.slice("outbox:".length));
        }
      }

      const deliveredIds: string[] = [];
      let failedCount = 0;
      let skippedBackoffCount = 0;
      const nowMs = Date.now();

      for (const evt of pending) {
        if (this.processedEventIds.has(evt.eventId)) {
          deliveredIds.push(evt.eventId);
          this.retryState.delete(evt.eventId);
          continue;
        }
        const retry = this.retryState.get(evt.eventId);
        if (!options.ignoreBackoff && retry && nowMs < retry.nextRetryAtMs) {
          skippedBackoffCount += 1;
          continue;
        }
        try {
          await this.deliverOne(evt);
          this.processedEventIds.add(evt.eventId);
          this.retryState.delete(evt.eventId);
          deliveredIds.push(evt.eventId);
        } catch (err) {
          failedCount += 1;
          const attempts = (retry?.attempts ?? 0) + 1;
          const backoffMs = Math.min(30_000, 250 * 2 ** Math.min(attempts - 1, 7));
          this.retryState.set(evt.eventId, {
            attempts,
            nextRetryAtMs: Date.now() + backoffMs,
            lastError: err instanceof Error ? err.message : String(err),
          });
        }
      }

      if (deliveredIds.length > 0) {
        await this.durableStore.markOutboxDispatched(deliveredIds);
      }

      return { deliveredCount: deliveredIds.length, failedCount, skippedBackoffCount };
    } finally {
      this.draining = false;
    }
  }

  private async deliverOne(evt: AuditOutboxEvent): Promise<AuditEntry> {
    const params = evt.payload as unknown as AppendAuditParams;
    return this.ledger.append({
      ...params,
      callerMetadata: params.callerMetadata ?? `outbox:${evt.eventId}`,
    });
  }
}
