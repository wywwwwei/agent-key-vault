import { FileKeyValueStore } from "./fileEnvelopeStore";
import { createMemoryStore, type KeyValueStore } from "./storage";

/**
 * Minimal Backend-Agnostic Authority Storage Abstraction Layer (SQLite-extensible):
 * Defines narrow per-domain stores + atomic transaction boundary so Module Repositories
 * decouple completely from physical persistence. Currently backed by zero-native-dependency
 * atomic files (`FileAuthorityDatabase`); swap to `SqliteAuthorityDatabase` without altering
 * Kernel, Capability Modules, or Workflows.
 */
export interface AuthorityDatabase {
  readonly driver: "file" | "memory" | "sqlite";
  /** Primary encrypted envelope & credential store (`vault.json`) */
  readonly envelopeStore: KeyValueStore;
  /** Separated hash-chained Audit & Checkpoint journal (`vault.json.audit.json`) */
  readonly auditStore: KeyValueStore;
  /** Persistent RateLimit sliding window store (`vault.json.ratelimits.json`) */
  readonly rateLimitStore: KeyValueStore;
  /** Persistent Token Session & Revocation store (`vault.json.sessions.json`) */
  readonly sessionStore: KeyValueStore;
  /** Persistent Migration plan & stage store (`vault.json.migrations.json`) */
  readonly migrationStore: KeyValueStore;
  /** Transaction boundary ready for future SQLite BEGIN/COMMIT wrapping */
  withTransaction<T>(fn: () => Promise<T>): Promise<T>;
}

export function createFileAuthorityDatabase(vaultPath: string): AuthorityDatabase {
  const mainStore = new FileKeyValueStore(vaultPath);
  const rateLimitStore = new FileKeyValueStore(`${vaultPath}.ratelimits.json`);
  const sessionStore = new FileKeyValueStore(`${vaultPath}.sessions.json`);
  const migrationStore = new FileKeyValueStore(`${vaultPath}.migrations.json`);
  let txQueue: Promise<void> = Promise.resolve();

  return {
    driver: "file",
    envelopeStore: mainStore,
    auditStore: mainStore,
    rateLimitStore,
    sessionStore,
    migrationStore,
    async withTransaction<T>(fn: () => Promise<T>): Promise<T> {
      let out!: T;
      const run = txQueue.then(async () => {
        out = await fn();
      });
      txQueue = run.catch(() => {});
      await run;
      return out;
    },
  };
}

export function createMemoryAuthorityDatabase(
  sharedStore: KeyValueStore = createMemoryStore()
): AuthorityDatabase {
  let txQueue: Promise<void> = Promise.resolve();
  return {
    driver: "memory",
    envelopeStore: sharedStore,
    auditStore: sharedStore,
    rateLimitStore: sharedStore,
    sessionStore: sharedStore,
    migrationStore: sharedStore,
    async withTransaction<T>(fn: () => Promise<T>): Promise<T> {
      let out!: T;
      const run = txQueue.then(async () => {
        out = await fn();
      });
      txQueue = run.catch(() => {});
      await run;
      return out;
    },
  };
}
