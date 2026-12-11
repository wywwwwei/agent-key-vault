import type { DurableAuthorityStore, IdempotencyEntry } from "./durableAuthorityStore";

export class IdempotencyConflictError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "IdempotencyConflictError";
    this.code = code;
  }
}

export function buildScopedIdempotencyKey(actorId: string, idempotencyKey: string): string {
  return `${actorId}::${idempotencyKey}`;
}

/**
 * Durable Command Idempotency Store (`AO-P0-03` / `F06`):
 * - Scoped by `actorId::idempotencyKey` (Actor B cannot read/collide with Actor A)
 * - Enforces `requestDigest` equality on replay
 * - Atomically claims `pending` in `DurableAuthorityStore` before side effects
 * - Persists `committed`/`failed` in the same `DurableAuthorityStore` Snapshot/WAL.
 */
export class IdempotencyStore {
  private readonly memoryCache = new Map<string, IdempotencyEntry>();
  private readonly inFlight = new Map<string, Promise<unknown>>();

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

  getInFlight(scopedKey: string): Promise<unknown> | undefined {
    return this.inFlight.get(scopedKey);
  }

  setInFlight(scopedKey: string, promise: Promise<unknown>): void {
    this.inFlight.set(scopedKey, promise);
  }

  clearInFlight(scopedKey: string): void {
    this.inFlight.delete(scopedKey);
  }

  async claimPending(params: {
    scopedKey: string;
    actorId: string;
    requestDigest?: string;
    ttlMs?: number;
    nowMs?: number;
  }): Promise<IdempotencyEntry | null> {
    const nowMs = params.nowMs ?? Date.now();
    const existing = await this.getValid(params.scopedKey, nowMs);
    if (existing) {
      if (
        existing.requestDigest &&
        params.requestDigest &&
        existing.requestDigest !== params.requestDigest
      ) {
        throw new IdempotencyConflictError(
          "IDEMPOTENCY_DIGEST_MISMATCH",
          `Idempotency key "${params.scopedKey}" reused with a different request payload.`
        );
      }
      return existing;
    }

    const entry: IdempotencyEntry = {
      commandId: params.scopedKey,
      actorId: params.actorId,
      requestDigest: params.requestDigest,
      status: "pending",
      expiresAtMs: nowMs + Math.max(1_000, params.ttlMs ?? 5 * 60_000),
      updatedAtMs: nowMs,
    };
    this.memoryCache.set(params.scopedKey, entry);

    if (this.durableStore) {
      const tx = await this.durableStore.begin({
        commandId: `claim:${params.scopedKey}`,
        actorId: params.actorId,
        startedAtMs: nowMs,
      });
      try {
        tx.recordIdempotency({
          commandId: entry.commandId,
          actorId: entry.actorId,
          requestDigest: entry.requestDigest,
          status: "pending",
          expiresAtMs: entry.expiresAtMs,
        });
        await tx.commit();
      } catch (err) {
        await tx.abort("idempotency_claim_failed");
        throw err;
      }
    }

    return null;
  }

  cacheCommitted(params: {
    scopedKey: string;
    actorId: string;
    requestDigest?: string;
    result: unknown;
    ttlMs?: number;
    nowMs?: number;
  }): IdempotencyEntry {
    const nowMs = params.nowMs ?? Date.now();
    const entry: IdempotencyEntry = {
      commandId: params.scopedKey,
      actorId: params.actorId,
      requestDigest: params.requestDigest,
      status: "committed",
      result: params.result,
      expiresAtMs: nowMs + Math.max(1_000, params.ttlMs ?? 5 * 60_000),
      updatedAtMs: nowMs,
    };
    this.memoryCache.set(params.scopedKey, entry);
    return entry;
  }

  async recordFailed(params: {
    scopedKey: string;
    actorId: string;
    requestDigest?: string;
    errorCode: string;
    ttlMs?: number;
    nowMs?: number;
  }): Promise<void> {
    const nowMs = params.nowMs ?? Date.now();
    const entry: IdempotencyEntry = {
      commandId: params.scopedKey,
      actorId: params.actorId,
      requestDigest: params.requestDigest,
      status: "failed",
      errorCode: params.errorCode,
      expiresAtMs: nowMs + Math.max(1_000, params.ttlMs ?? 5 * 60_000),
      updatedAtMs: nowMs,
    };
    this.memoryCache.set(params.scopedKey, entry);
    if (this.durableStore) {
      const tx = await this.durableStore.begin({
        commandId: `fail:${params.scopedKey}`,
        actorId: params.actorId,
        startedAtMs: nowMs,
      });
      try {
        tx.recordIdempotency({
          commandId: entry.commandId,
          actorId: entry.actorId,
          requestDigest: entry.requestDigest,
          status: "failed",
          errorCode: params.errorCode,
          expiresAtMs: entry.expiresAtMs,
        });
        await tx.commit();
      } catch {
        await tx.abort("idempotency_fail_record_failed");
      }
    }
  }

  async recordCommitted(params: {
    commandId: string;
    actorId: string;
    requestDigest?: string;
    result: unknown;
    ttlMs?: number;
    nowMs?: number;
  }): Promise<void> {
    const entry = this.cacheCommitted({
      scopedKey: params.commandId,
      actorId: params.actorId,
      requestDigest: params.requestDigest,
      result: params.result,
      ttlMs: params.ttlMs,
      nowMs: params.nowMs,
    });

    if (this.durableStore) {
      const tx = await this.durableStore.begin({
        commandId: params.commandId,
        actorId: params.actorId,
        startedAtMs: entry.updatedAtMs,
      });
      try {
        tx.recordIdempotency({
          commandId: entry.commandId,
          actorId: entry.actorId,
          requestDigest: entry.requestDigest,
          status: entry.status,
          result: entry.result,
          expiresAtMs: entry.expiresAtMs,
        });
        await tx.commit();
      } catch (err) {
        await tx.abort("idempotency_record_failed");
        throw err;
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
