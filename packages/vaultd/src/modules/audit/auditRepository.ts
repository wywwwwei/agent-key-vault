import type { AuditEntry } from "@agent-key-vault/client-vaultd-api";
import {
  createMemoryStore,
  VAULT_AUDIT_JOURNAL_STORAGE_KEY,
  type KeyValueStore,
} from "../../infrastructure/storage";
import { VaultVersionConflictError } from "../../infrastructure/errors";

export const AUDIT_SIGNER_STORAGE_KEY = "t3_vaultguard_enclave_signer_v1";

export interface AuditCheckpoint {
  seq: number;
  entryHash: string;
  updatedAtMs: number;
}

/**
 * Audit state owner: exclusively reads/writes append-only audit journal entries
 * inside `AuthorityDatabase.auditStore`.
 */
export class AuditRepository {
  constructor(
    private readonly store: KeyValueStore = createMemoryStore(),
    private readonly fallbackLegacyEntries?: () => Promise<AuditEntry[]>
  ) {}

  async getEntries(): Promise<AuditEntry[]> {
    const rawJournal = await this.store.getItem(VAULT_AUDIT_JOURNAL_STORAGE_KEY);
    if (rawJournal) {
      try {
        const parsed = JSON.parse(rawJournal) as { entries?: AuditEntry[] } | AuditEntry[];
        if (Array.isArray(parsed)) return parsed;
        return Array.isArray(parsed.entries) ? parsed.entries : [];
      } catch {
        return [];
      }
    }
    if (this.fallbackLegacyEntries) {
      return this.fallbackLegacyEntries();
    }
    return [];
  }

  async appendEntry(entry: AuditEntry): Promise<void> {
    if (this.store.updateItem) {
      const hasJournal = await this.store.getItem(VAULT_AUDIT_JOURNAL_STORAGE_KEY);
      const legacySeed =
        !hasJournal && this.fallbackLegacyEntries ? await this.fallbackLegacyEntries() : [];
      await this.store.updateItem(VAULT_AUDIT_JOURNAL_STORAGE_KEY, (current) => {
        let existing: AuditEntry[] = [];
        if (current) {
          const parsed = JSON.parse(current) as { entries?: AuditEntry[] } | AuditEntry[];
          existing = Array.isArray(parsed)
            ? parsed
            : Array.isArray(parsed.entries)
              ? parsed.entries
              : [];
        } else if (legacySeed.length > 0) {
          existing = legacySeed;
        }
        const expectedNextSeq = existing.length + 1;
        const expectedPrevHash =
          existing.length > 0 ? existing[existing.length - 1].entryHash : "0".repeat(64);
        if (entry.seq !== expectedNextSeq || entry.prevHash !== expectedPrevHash) {
          throw new VaultVersionConflictError(
            `Audit append CAS conflict: expected seq=${expectedNextSeq}, got seq=${entry.seq}`
          );
        }
        return JSON.stringify({
          version: 1,
          checkpoint: {
            seq: entry.seq,
            entryHash: entry.entryHash,
            updatedAtMs: entry.timestampMs,
          } satisfies AuditCheckpoint,
          entries: [...existing, entry],
        });
      });
      return;
    }

    const existing = await this.getEntries();
    const expectedNextSeq = existing.length + 1;
    const expectedPrevHash =
      existing.length > 0 ? existing[existing.length - 1].entryHash : "0".repeat(64);
    if (entry.seq !== expectedNextSeq || entry.prevHash !== expectedPrevHash) {
      throw new VaultVersionConflictError(
        `Audit append CAS conflict: expected seq=${expectedNextSeq}, got seq=${entry.seq}`
      );
    }
    await this.store.setItem(
      VAULT_AUDIT_JOURNAL_STORAGE_KEY,
      JSON.stringify({
        version: 1,
        checkpoint: {
          seq: entry.seq,
          entryHash: entry.entryHash,
          updatedAtMs: entry.timestampMs,
        } satisfies AuditCheckpoint,
        entries: [...existing, entry],
      })
    );
  }

  async clearEntries(): Promise<void> {
    await this.store.setItem(
      VAULT_AUDIT_JOURNAL_STORAGE_KEY,
      JSON.stringify({ version: 1, entries: [] })
    );
  }

  async readRawSigner(): Promise<{ publicKeyJwk: JsonWebKey; privateKeyJwk: JsonWebKey } | null> {
    const raw = await this.store.getItem(AUDIT_SIGNER_STORAGE_KEY);
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw) as {
        publicKeyJwk?: JsonWebKey;
        privateKeyJwk?: JsonWebKey;
      };
      if (parsed.publicKeyJwk && parsed.privateKeyJwk) {
        return { publicKeyJwk: parsed.publicKeyJwk, privateKeyJwk: parsed.privateKeyJwk };
      }
    } catch {
      // ignore corrupted standalone key
    }
    return null;
  }

  async writeRawSigner(signer: {
    publicKeyJwk: JsonWebKey;
    privateKeyJwk: JsonWebKey;
  }): Promise<void> {
    await this.store.setItem(AUDIT_SIGNER_STORAGE_KEY, JSON.stringify(signer));
  }
}
