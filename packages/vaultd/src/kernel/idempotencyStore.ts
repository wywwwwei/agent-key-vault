import type { DurableAuthorityStore, IdempotencyEntry } from "./durableAuthorityStore";

/**
 * Durable Command Idempotency Store (`AO-P0-03` / `AO-P1-05`):
 * Persists command results in `DurableAuthorityStore` Snapshot/WAL so daemon restarts
 * never replay side effects for identical `commandId` / `idempotencyKey`.
 */
export class IdempotencyStore {
  private readonly memoryCache = new Map<string, IdempotencyEntry>();

  constructor(private readonly durableStore?: DurableAuthorityStore) {}

  async getValid(commandId: string, nowMs = Date.now()): Promise<IdempotencyEntry | null> {
    const inMem = this.memoryCache.get(commandId);
    if (inMem && inMem.expiresAtMs > nowMs) {
      return inMem;
    }
    if (this.durableStore) {
      const snap = await this.durableStore.readSnapshot();
      const persisted = snap.idempotency[commandId];
      if (persisted && persisted.expiresAtMs > nowMs) {
        this.memoryCache.set(commandId, persisted);
        return persisted;
      }
    }
    return null;
  }

  async recordCommitted(params: {
    commandId: string;
    actorId: string;
    result: unknown;
    ttlMs?: number;
    nowMs?: number;
  }): Promise<void> {
    const nowMs = params.nowMs ?? Date.now();
    const entry: IdempotencyEntry = {
      commandId: params.commandId,
      actorId: params.actorId,
      status: "committed",
      result: params.result,
      expiresAtMs: nowMs + Math.max(1_000, params.ttlMs ?? 5 * 60_000),
      updatedAtMs: nowMs,
    };
    this.memoryCache.set(params.commandId, entry);

    if (this.durableStore) {
      const tx = await this.durableStore.begin({
        commandId: params.commandId,
        actorId: params.actorId,
        startedAtMs: nowMs,
      });
      try {
        tx.recordIdempotency({
          commandId: entry.commandId,
          actorId: entry.actorId,
          status: entry.status,
          result: entry.result,
          expiresAtMs: entry.expiresAtMs,
        });
        await tx.commit();
      } catch {
        await tx.abort("idempotency_record_failed");
      }
    }
  }

  pruneExpired(nowMs = Date.now()): number {
    let pruned = 0;
    for (const [k, v] of this.memoryCache.entries()) {
      if (v.expiresAtMs <= nowMs) {
        this.memoryCache.delete(k);
        pruned += 1;
      }
    }
    return pruned;
  }
}
