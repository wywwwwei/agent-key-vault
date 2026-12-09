import { VaultCorruptedError, VaultNotInitializedError } from "../../infrastructure/errors";
import {
  createMemoryStore,
  VAULT_ENVELOPE_STORAGE_KEY,
  type KeyValueStore,
} from "../../infrastructure/storage";
import type { VaultEnvelopeV2 } from "../../infrastructure/vaultTypes";

export function assertValidEnvelope(raw: unknown): VaultEnvelopeV2 {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new VaultCorruptedError("Vault envelope is not a JSON object.");
  }
  const env = raw as Partial<VaultEnvelopeV2>;
  if (env.version !== 2) {
    throw new VaultCorruptedError(`Unsupported or corrupted vault version: ${String(env.version)}`);
  }
  if (!env.kdf || typeof env.kdf.algorithm !== "string" || typeof env.kdf.saltB64 !== "string") {
    throw new VaultCorruptedError("Vault envelope is missing valid KDF configuration.");
  }
  if (
    !env.wrappedDek ||
    typeof env.wrappedDek.ciphertextB64 !== "string" ||
    typeof env.wrappedDek.nonceB64 !== "string"
  ) {
    throw new VaultCorruptedError("Vault envelope is missing wrappedDek.");
  }
  if (!Array.isArray(env.secrets)) {
    throw new VaultCorruptedError("Vault envelope secrets field must be an array.");
  }
  return env as VaultEnvelopeV2;
}

/**
 * Lifecycle state owner for envelope header/keying fields (`kdf`, `wrappedDek`,
 * `audit.signerPublicKeyJwk`, `audit.wrappedSigningPrivateKey`, `revision`).
 */
export class LifecycleRepository {
  constructor(
    private readonly store: KeyValueStore = createMemoryStore(),
    private readonly withTx: <T>(fn: () => Promise<T>) => Promise<T> = (fn) => fn()
  ) {}

  async readEnvelopeOptional(): Promise<VaultEnvelopeV2 | null> {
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
    return assertValidEnvelope(parsed);
  }

  async readEnvelopeRequired(): Promise<VaultEnvelopeV2> {
    const env = await this.readEnvelopeOptional();
    if (!env) {
      throw new VaultNotInitializedError();
    }
    return env;
  }

  async writeEnvelope(envelope: VaultEnvelopeV2): Promise<void> {
    await this.withTx(async () => {
      const nextEnv: VaultEnvelopeV2 = {
        ...envelope,
        revision: (envelope.revision ?? 0) + 1,
      };
      await this.store.setItem(VAULT_ENVELOPE_STORAGE_KEY, JSON.stringify(nextEnv));
    });
  }

  async mutateHeader(mutator: (env: VaultEnvelopeV2) => Promise<VaultEnvelopeV2> | VaultEnvelopeV2): Promise<VaultEnvelopeV2> {
    return this.withTx(async () => {
      const current = await this.readEnvelopeRequired();
      const updated = await mutator(current);
      const nextEnv: VaultEnvelopeV2 = {
        ...updated,
        revision: (current.revision ?? 0) + 1,
      };
      await this.store.setItem(VAULT_ENVELOPE_STORAGE_KEY, JSON.stringify(nextEnv));
      return nextEnv;
    });
  }
}
