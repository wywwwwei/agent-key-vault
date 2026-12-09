import type { TokenScope } from "@agent-key-vault/client-vaultd-api";
import { createMemoryStore, type KeyValueStore } from "../../infrastructure/storage";
import { VaultCorruptedError } from "../../infrastructure/errors";

export const SESSIONS_STORAGE_KEY = "agent_key_vault_sessions_v1";

export interface TokenSessionRecord {
  sessionId: string;
  label: string;
  scope: TokenScope;
  tokenHash: string;
  createdAtMs: number;
  expiresAtMs?: number;
  revokedAtMs?: number;
  lastUsedAtMs?: number;
  bootstrap?: boolean;
}

/**
 * Identity state owner: exclusively reads/writes persisted TokenSessionRecords
 * inside `AuthorityDatabase.sessionStore`.
 */
export class SessionRepository {
  private writeQueue: Promise<void> = Promise.resolve();

  constructor(private readonly store: KeyValueStore = createMemoryStore()) {}

  async loadSessions(): Promise<TokenSessionRecord[]> {
    const raw = await this.store.getItem(SESSIONS_STORAGE_KEY);
    if (!raw) return [];
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      throw new VaultCorruptedError(
        `Session store JSON corrupted: ${err instanceof Error ? err.message : String(err)}`
      );
    }
    const list = Array.isArray((parsed as { sessions?: unknown }).sessions)
      ? (parsed as { sessions: unknown[] }).sessions
      : Array.isArray(parsed)
        ? (parsed as unknown[])
        : null;
    if (!list) {
      throw new VaultCorruptedError("Session store root must contain a sessions array.");
    }
    return list as TokenSessionRecord[];
  }

  saveSessions(records: TokenSessionRecord[]): Promise<void> {
    const persistent = records.filter((r) => !r.bootstrap);
    const payload = JSON.stringify({ version: 1, sessions: persistent });
    const run = this.writeQueue.then(() => this.store.setItem(SESSIONS_STORAGE_KEY, payload));
    this.writeQueue = run.catch(() => {});
    return run;
  }

  async flush(): Promise<void> {
    await this.writeQueue;
  }
}
