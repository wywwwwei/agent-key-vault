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

  constructor(
    private readonly ledger: AuditLedger,
    private readonly durableStore: DurableAuthorityStore
  ) {}

  async flushPending(): Promise<{ deliveredCount: number; failedCount: number }> {
    const snap = await this.durableStore.readSnapshot();
    const pending = snap.outbox.filter((evt) => !evt.dispatchedAtMs);
    if (pending.length === 0) {
      return { deliveredCount: 0, failedCount: 0 };
    }

    const existingEntries = await this.ledger.getEntries();
    for (const entry of existingEntries) {
      if (entry.callerMetadata?.startsWith("outbox:")) {
        this.processedEventIds.add(entry.callerMetadata.slice("outbox:".length));
      }
    }

    const deliveredIds: string[] = [];
    let failedCount = 0;

    for (const evt of pending) {
      if (this.processedEventIds.has(evt.eventId)) {
        deliveredIds.push(evt.eventId);
        continue;
      }
      try {
        await this.deliverOne(evt);
        this.processedEventIds.add(evt.eventId);
        deliveredIds.push(evt.eventId);
      } catch {
        failedCount += 1;
      }
    }

    if (deliveredIds.length > 0) {
      await this.durableStore.markOutboxDispatched(deliveredIds);
    }

    return { deliveredCount: deliveredIds.length, failedCount };
  }

  private async deliverOne(evt: AuditOutboxEvent): Promise<AuditEntry> {
    const params = evt.payload as unknown as AppendAuditParams;
    return this.ledger.append({
      ...params,
      callerMetadata: params.callerMetadata ?? `outbox:${evt.eventId}`,
    });
  }
}
