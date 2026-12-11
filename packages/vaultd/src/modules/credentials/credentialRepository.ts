import { VaultCorruptedError, VaultNotInitializedError } from "../../infrastructure/errors";
import {
  createMemoryStore,
  VAULT_ENVELOPE_STORAGE_KEY,
  type KeyValueStore,
} from "../../infrastructure/storage";
import type { CredentialBindingV2, SealedSecretRecord, VaultEnvelopeV2 } from "../../infrastructure/vaultTypes";
import type { AuthorityTransaction } from "../../kernel/durableAuthorityStore";

/**
 * Credentials state owner: exclusively reads/mutates `secrets` & `credentialBinding`
 * inside `AuthorityDatabase.envelopeStore` and registers mutations in active `AuthorityTransaction`.
 */
export class CredentialRepository {
  constructor(
    private readonly store: KeyValueStore = createMemoryStore(),
    private readonly withTx: <T>(fn: () => Promise<T>) => Promise<T> = (fn) => fn(),
    private readonly getActiveTx?: () => AuthorityTransaction | undefined
  ) {}

  private async readEnvelopeOptional(): Promise<VaultEnvelopeV2 | null> {
    const raw = await this.store.getItem(VAULT_ENVELOPE_STORAGE_KEY);
    if (!raw) return null;
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      throw new VaultCorruptedError(
        `Stored vault JSON is corrupted: ${err instanceof Error ? err.message : String(err)}`
      );
    }
    if (!parsed || typeof parsed !== "object" || !Array.isArray((parsed as VaultEnvelopeV2).secrets)) {
      throw new VaultCorruptedError("Vault envelope secrets field is missing or corrupted.");
    }
    return parsed as VaultEnvelopeV2;
  }

  private async readEnvelopeRequired(): Promise<VaultEnvelopeV2> {
    const env = await this.readEnvelopeOptional();
    if (!env) {
      throw new VaultNotInitializedError();
    }
    return env;
  }

  async listRecords(): Promise<SealedSecretRecord[]> {
    const env = await this.readEnvelopeOptional();
    return env ? env.secrets : [];
  }

  async findById(credentialId: string): Promise<SealedSecretRecord | null> {
    const env = await this.readEnvelopeOptional();
    if (!env) return null;
    return env.secrets.find((r) => r.id === credentialId) ?? null;
  }

  async findRequiredById(credentialId: string): Promise<SealedSecretRecord> {
    const env = await this.readEnvelopeRequired();
    const record = env.secrets.find((r) => r.id === credentialId);
    if (!record) {
      throw new Error(`Credential missing or revoked: ${credentialId}`);
    }
    return record;
  }

  async appendRecord(record: SealedSecretRecord): Promise<void> {
    await this.withTx(async () => {
      const env = await this.readEnvelopeRequired();
      const next: VaultEnvelopeV2 = {
        ...env,
        revision: (env.revision ?? 0) + 1,
        secrets: [...env.secrets, record],
      };
      this.getActiveTx?.()?.mutate("credentials", {
        namespace: "credentials",
        op: "put",
        key: record.id,
        afterImage: record,
      });
      await this.store.setItem(VAULT_ENVELOPE_STORAGE_KEY, JSON.stringify(next));
    });
  }

  async updateRecord(
    credentialId: string,
    updater: (current: SealedSecretRecord) => SealedSecretRecord
  ): Promise<SealedSecretRecord> {
    return this.withTx(async () => {
      const env = await this.readEnvelopeRequired();
      const idx = env.secrets.findIndex((r) => r.id === credentialId);
      if (idx === -1) {
        throw new Error(`Credential not found: ${credentialId}`);
      }
      const updated = updater(env.secrets[idx]);
      const nextSecrets = [...env.secrets];
      nextSecrets[idx] = updated;
      const next: VaultEnvelopeV2 = {
        ...env,
        revision: (env.revision ?? 0) + 1,
        secrets: nextSecrets,
      };
      this.getActiveTx?.()?.mutate("credentials", {
        namespace: "credentials",
        op: "put",
        key: updated.id,
        afterImage: updated,
      });
      await this.store.setItem(VAULT_ENVELOPE_STORAGE_KEY, JSON.stringify(next));
      return updated;
    });
  }

  async updateBindingFenced(params: {
    credentialId: string;
    expectedRevision: number;
    nextBinding: CredentialBindingV2;
    syncedToT3n?: boolean;
  }): Promise<SealedSecretRecord> {
    return this.withTx(async () => {
      const env = await this.readEnvelopeRequired();
      const idx = env.secrets.findIndex((r) => r.id === params.credentialId);
      if (idx === -1) {
        throw new Error(`Credential missing or revoked: ${params.credentialId}`);
      }
      const current = env.secrets[idx];
      const currentRev = current.credentialBinding?.bindingRevision ?? 1;
      if (currentRev !== params.expectedRevision) {
        throw new Error(
          `Credential binding fencing conflict for "${params.credentialId}": expected revision ${params.expectedRevision}, actual ${currentRev}`
        );
      }
      const updated: SealedSecretRecord = {
        ...current,
        updatedAtMs: params.nextBinding.boundAtMs,
        credentialBinding: params.nextBinding,
        ...(params.syncedToT3n !== undefined ? { syncedToT3n: params.syncedToT3n } : {}),
      };
      const nextSecrets = [...env.secrets];
      nextSecrets[idx] = updated;
      const next: VaultEnvelopeV2 = {
        ...env,
        revision: (env.revision ?? 0) + 1,
        secrets: nextSecrets,
      };
      this.getActiveTx?.()?.mutate("credentials", {
        namespace: "credentials",
        op: "put",
        key: updated.id,
        afterImage: updated,
      });
      await this.store.setItem(VAULT_ENVELOPE_STORAGE_KEY, JSON.stringify(next));
      return updated;
    });
  }

  async deleteRecord(credentialId: string): Promise<SealedSecretRecord | null> {
    return this.withTx(async () => {
      const env = await this.readEnvelopeRequired();
      const target = env.secrets.find((r) => r.id === credentialId);
      if (!target) return null;
      const next: VaultEnvelopeV2 = {
        ...env,
        revision: (env.revision ?? 0) + 1,
        secrets: env.secrets.filter((r) => r.id !== credentialId),
      };
      this.getActiveTx?.()?.mutate("credentials", {
        namespace: "credentials",
        op: "delete",
        key: credentialId,
      });
      await this.store.setItem(VAULT_ENVELOPE_STORAGE_KEY, JSON.stringify(next));
      return target;
    });
  }
}
