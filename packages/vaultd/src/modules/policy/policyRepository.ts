import { createMemoryStore, type KeyValueStore } from "../../infrastructure/storage";
import { VaultCorruptedError } from "../../infrastructure/errors";

export const RATE_LIMIT_STORAGE_KEY = "agent_key_vault_rate_limits_v1";

export interface RateLimitStore {
  consume(credentialId: string, limitPerMinute: number, nowMs?: number): Promise<boolean>;
  clear(credentialId?: string): Promise<void>;
}

export class InMemoryRateLimitStore implements RateLimitStore {
  private readonly windows = new Map<string, number[]>();

  async consume(credentialId: string, limitPerMinute: number, nowMs = Date.now()): Promise<boolean> {
    const recent = (this.windows.get(credentialId) ?? []).filter((t) => nowMs - t < 60_000);
    if (recent.length >= limitPerMinute) {
      this.windows.set(credentialId, recent);
      return false;
    }
    recent.push(nowMs);
    this.windows.set(credentialId, recent);
    return true;
  }

  async clear(credentialId?: string): Promise<void> {
    if (credentialId) {
      this.windows.delete(credentialId);
    } else {
      this.windows.clear();
    }
  }
}

/**
 * Policy state owner: atomic, fail-closed persistent sliding-window rate limiter
 * backed by `AuthorityDatabase.rateLimitStore`.
 */
export class PersistentRateLimitStore implements RateLimitStore {
  private readonly store: KeyValueStore;
  private readonly storageKey: string;
  private queue: Promise<void> = Promise.resolve();

  constructor(store: KeyValueStore = createMemoryStore(), storageKey: string = RATE_LIMIT_STORAGE_KEY) {
    this.store = store;
    this.storageKey = storageKey;
  }

  private withMutex<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.queue.then(fn, fn);
    this.queue = run.then(
      () => undefined,
      () => undefined
    );
    return run;
  }

  private parseMapStrict(raw: string | null): Record<string, number[]> {
    if (!raw) return {};
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      throw new VaultCorruptedError(
        `Rate-limit state is corrupted (fail-closed): ${err instanceof Error ? err.message : String(err)}`
      );
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new VaultCorruptedError("Rate-limit state root must be a JSON object (fail-closed).");
    }
    return parsed as Record<string, number[]>;
  }

  async consume(credentialId: string, limitPerMinute: number, nowMs = Date.now()): Promise<boolean> {
    return this.withMutex(async () => {
      let allowed = false;
      if (this.store.updateItem) {
        await this.store.updateItem(this.storageKey, (raw) => {
          const map = this.parseMapStrict(raw);
          const recent = (Array.isArray(map[credentialId]) ? map[credentialId] : []).filter(
            (t) => typeof t === "number" && nowMs - t < 60_000
          );
          if (recent.length >= limitPerMinute) {
            map[credentialId] = recent;
            allowed = false;
            return JSON.stringify(map);
          }
          recent.push(nowMs);
          map[credentialId] = recent;
          allowed = true;
          return JSON.stringify(map);
        });
        return allowed;
      }

      const raw = await this.store.getItem(this.storageKey);
      const map = this.parseMapStrict(raw);
      const recent = (Array.isArray(map[credentialId]) ? map[credentialId] : []).filter(
        (t) => typeof t === "number" && nowMs - t < 60_000
      );
      if (recent.length >= limitPerMinute) {
        map[credentialId] = recent;
        await this.store.setItem(this.storageKey, JSON.stringify(map));
        return false;
      }
      recent.push(nowMs);
      map[credentialId] = recent;
      await this.store.setItem(this.storageKey, JSON.stringify(map));
      return true;
    });
  }

  async clear(credentialId?: string): Promise<void> {
    return this.withMutex(async () => {
      if (!credentialId) {
        await this.store.removeItem(this.storageKey);
        return;
      }
      const raw = await this.store.getItem(this.storageKey);
      const map = this.parseMapStrict(raw);
      delete map[credentialId];
      await this.store.setItem(this.storageKey, JSON.stringify(map));
    });
  }
}

export class PolicyRepository {
  readonly rateLimitStore: RateLimitStore;

  constructor(store?: KeyValueStore) {
    this.rateLimitStore = store ? new PersistentRateLimitStore(store) : new InMemoryRateLimitStore();
  }
}
