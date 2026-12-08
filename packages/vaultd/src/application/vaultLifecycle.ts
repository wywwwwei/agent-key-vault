import { AuditLedger, AuditLedgerAdapter } from "../domain/auditLedger";
import {
  Argon2idParams,
  base64ToBytes,
  bytesToBase64,
  DEFAULT_ARGON2ID_PARAMS,
  DEFAULT_SCRYPT_PARAMS,
  deriveKekArgon2id,
  deriveKekScrypt,
  EnclaveSigningIdentity,
  generateEnclaveSigningIdentity,
  importAesKeyFromRawBytes,
  importSigningIdentity,
  randomBytes,
  ScryptParams,
  sealWithAesGcm,
  unsealWithAesGcm,
  unwrapDekWithKek,
  wrapDekWithKek,
  zeroizeBytes,
} from "../domain/crypto";
import { BrowserBridgeKeychainProvider, KeychainProvider } from "../infrastructure/keychainTypes";
import {
  KeyValueStore,
  unifiedStorage,
  VAULT_AUDIT_JOURNAL_STORAGE_KEY,
  VAULT_ENVELOPE_STORAGE_KEY,
} from "../infrastructure/storage";
import {
  AuditEntry,
  InvalidMasterPasswordError,
  KdfConfig,
  SealedSecretRecord,
  VaultAlreadyInitializedError,
  VaultCorruptedError,
  VaultEnvelopeV2,
  VaultError,
  VaultLockedError,
  VaultLockStatus,
  VaultNotInitializedError,
} from "../domain/types";

export const DEFAULT_IDLE_TIMEOUT_MS = 15 * 60 * 1000;
export const MIN_MASTER_PASSWORD_LENGTH = 12;

export interface VaultInitOptions {
  mode?: "keychain" | "password";
  masterPassword?: string;
  kdfAlgorithm?: "argon2id" | "scrypt";
  account?: string;
}

export interface VaultLifecycleOptions {
  keychain?: KeychainProvider;
  idleTimeoutMs?: number;
  argon2idParams?: Argon2idParams;
  scryptParams?: ScryptParams;
  onLockChange?: (locked: boolean) => void;
}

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
 * Manages the VaultEnvelopeV2 cryptographic lifecycle:
 * - KDF (OS Keychain, Argon2id, or scrypt)
 * - Random 256-bit DEK wrapping/unwrapping
 * - Lock/unlock state & idle auto-lock timer
 * - Master password change (DEK re-wrap only) and DEK rotation
 * - Atomic envelope persistence & AuditLedgerAdapter binding
 */
export class VaultLifecycleManager {
  readonly store: KeyValueStore;
  readonly keychain: KeychainProvider;
  readonly ledger: AuditLedger;

  private readonly argon2idParams: Argon2idParams;
  private readonly scryptParams: ScryptParams;
  private readonly onLockChange?: (locked: boolean) => void;

  private dekKey: CryptoKey | null = null;
  private signingIdentity: EnclaveSigningIdentity | null = null;
  private idleTimeoutMs: number;
  private idleTimer: ReturnType<typeof setTimeout> | null = null;
  private autoLockAtMs: number | null = null;

  constructor(store: KeyValueStore = unifiedStorage, options: VaultLifecycleOptions = {}) {
    this.store = store;
    this.keychain = options.keychain ?? new BrowserBridgeKeychainProvider();
    this.idleTimeoutMs = options.idleTimeoutMs ?? DEFAULT_IDLE_TIMEOUT_MS;
    this.argon2idParams = options.argon2idParams ?? DEFAULT_ARGON2ID_PARAMS;
    this.scryptParams = options.scryptParams ?? DEFAULT_SCRYPT_PARAMS;
    this.onLockChange = options.onLockChange;

    const adapter: AuditLedgerAdapter = {
      getEntries: async () => {
        const rawJournal = await this.store.getItem(VAULT_AUDIT_JOURNAL_STORAGE_KEY);
        if (rawJournal) {
          const parsed = JSON.parse(rawJournal) as { entries?: AuditEntry[] };
          return Array.isArray(parsed.entries) ? parsed.entries : [];
        }
        // Fallback migration for legacy vaults where entries lived inside vault.json
        const env = await this.readEnvelopeOptional();
        return env?.audit?.entries ?? [];
      },
      appendEntry: async (entry: AuditEntry) => {
        if (this.store.updateItem) {
          await this.store.updateItem(VAULT_AUDIT_JOURNAL_STORAGE_KEY, (current) => {
            const parsed = current ? (JSON.parse(current) as { entries?: AuditEntry[] }) : {};
            const existing = Array.isArray(parsed.entries) ? parsed.entries : [];
            return JSON.stringify({ version: 1, entries: [...existing, entry] });
          });
          return;
        }
        const rawJournal = await this.store.getItem(VAULT_AUDIT_JOURNAL_STORAGE_KEY);
        let existing: AuditEntry[] = [];
        if (rawJournal) {
          const parsed = JSON.parse(rawJournal) as { entries?: AuditEntry[] };
          existing = Array.isArray(parsed.entries) ? parsed.entries : [];
        } else {
          const env = await this.readEnvelopeOptional();
          existing = env?.audit?.entries ?? [];
        }
        await this.store.setItem(
          VAULT_AUDIT_JOURNAL_STORAGE_KEY,
          JSON.stringify({ version: 1, entries: [...existing, entry] })
        );
      },
      getSignerIdentity: async () => {
        if (!this.signingIdentity) {
          throw new VaultLockedError("Vault must be unlocked to sign new audit entries.");
        }
        return this.signingIdentity;
      },
      clearEntries: async () => {
        await this.store.setItem(
          VAULT_AUDIT_JOURNAL_STORAGE_KEY,
          JSON.stringify({ version: 1, entries: [] })
        );
      },
    };

    this.ledger = new AuditLedger(store, adapter);
  }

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
    const nextEnv: VaultEnvelopeV2 = {
      ...envelope,
      revision: (envelope.revision ?? 0) + 1,
    };
    await this.store.setItem(VAULT_ENVELOPE_STORAGE_KEY, JSON.stringify(nextEnv));
  }

  private clearIdleTimer(): void {
    if (this.idleTimer !== null) {
      clearTimeout(this.idleTimer);
      this.idleTimer = null;
    }
    this.autoLockAtMs = null;
  }

  resetIdleTimer(): void {
    this.clearIdleTimer();
    if (!this.dekKey || this.idleTimeoutMs <= 0) return;

    this.autoLockAtMs = Date.now() + this.idleTimeoutMs;
    const timer = setTimeout(() => {
      this.lock();
    }, this.idleTimeoutMs);
    if (typeof timer === "object" && timer !== null && "unref" in timer) {
      (timer as { unref: () => void }).unref();
    }
    this.idleTimer = timer;
  }

  requireUnlockedDek(): CryptoKey {
    if (!this.dekKey) {
      throw new VaultLockedError();
    }
    this.resetIdleTimer();
    return this.dekKey;
  }

  private async deriveKekFromKdf(kdf: KdfConfig, password?: string): Promise<Uint8Array> {
    const saltBytes = base64ToBytes(kdf.saltB64);

    if (kdf.algorithm === "os-keychain") {
      const account = kdf.params.account;
      if (!account) {
        throw new VaultCorruptedError("OS Keychain account reference missing from vault KDF.");
      }
      const kekB64 = await this.keychain.getKek(account);
      if (!kekB64) {
        throw new InvalidMasterPasswordError(
          "KEK not found in system keychain; unlock denied."
        );
      }
      return base64ToBytes(kekB64);
    }

    if (!password) {
      throw new InvalidMasterPasswordError("Master password is required to unlock the vault.");
    }

    if (kdf.algorithm === "argon2id") {
      return deriveKekArgon2id(password, saltBytes, {
        t: kdf.params.t ?? this.argon2idParams.t,
        m: kdf.params.m ?? this.argon2idParams.m,
        p: kdf.params.p ?? this.argon2idParams.p,
        dkLen: kdf.params.dkLen ?? 32,
      });
    }

    if (kdf.algorithm === "scrypt") {
      return deriveKekScrypt(password, saltBytes, {
        N: kdf.params.N ?? this.scryptParams.N,
        r: kdf.params.r ?? this.scryptParams.r,
        p: kdf.params.p ?? this.scryptParams.p,
        dkLen: kdf.params.dkLen ?? 32,
      });
    }

    throw new VaultCorruptedError(`Unsupported KDF algorithm: ${String(kdf.algorithm)}`);
  }

  isLocked(): boolean {
    return this.dekKey === null;
  }

  setIdleTimeoutMs(ms: number): void {
    this.idleTimeoutMs = Math.max(0, ms);
    if (this.dekKey) {
      this.resetIdleTimer();
    }
  }

  async getStatus(): Promise<VaultLockStatus> {
    const kcAvail = await this.keychain.checkAvailability();
    try {
      const env = await this.readEnvelopeOptional();
      return {
        initialized: env !== null,
        locked: this.dekKey === null,
        kdfAlgorithm: env?.kdf.algorithm,
        secretCount: env?.secrets.length ?? 0,
        idleTimeoutMs: this.idleTimeoutMs,
        autoLockAtMs: this.autoLockAtMs,
        keychainAvailable: kcAvail.available,
        keychainPlatform: kcAvail.platform,
      };
    } catch (err) {
      return {
        initialized: true,
        locked: true,
        secretCount: 0,
        idleTimeoutMs: this.idleTimeoutMs,
        autoLockAtMs: null,
        keychainAvailable: kcAvail.available,
        keychainPlatform: kcAvail.platform,
        corrupted: true,
        recoveryMode: true,
        errorCode: err instanceof VaultError ? err.code : "VAULT_READ_ERROR",
        errorMessage: err instanceof Error ? err.message : String(err),
      };
    }
  }

  async initialize(options: VaultInitOptions = {}): Promise<VaultLockStatus> {
    const existing = await this.readEnvelopeOptional();
    if (existing) {
      throw new VaultAlreadyInitializedError();
    }

    const kcAvail = await this.keychain.checkAvailability();
    const chosenMode =
      options.mode ?? (kcAvail.available && !options.masterPassword ? "keychain" : "password");

    let kekBytes: Uint8Array | null = null;
    let dekBytes: Uint8Array | null = null;

    try {
      let kdf: KdfConfig;
      const saltBytes = randomBytes(16);
      const saltB64 = bytesToBase64(saltBytes);

      if (chosenMode === "keychain") {
        if (!kcAvail.available) {
          throw new Error(
            kcAvail.reason || "System keychain is unavailable; a Master Password is required."
          );
        }
        const account = options.account || `vault_${bytesToBase64(saltBytes).slice(0, 12)}`;
        kekBytes = randomBytes(32);
        await this.keychain.setKek(account, bytesToBase64(kekBytes));
        kdf = {
          algorithm: "os-keychain",
          saltB64,
          params: {
            platform: kcAvail.platform,
            account,
          },
        };
      } else {
        const password = options.masterPassword ?? "";
        if (password.length < MIN_MASTER_PASSWORD_LENGTH) {
          throw new Error(
            `Master password must be at least ${MIN_MASTER_PASSWORD_LENGTH} characters.`
          );
        }
        const algo = options.kdfAlgorithm ?? "argon2id";
        if (algo === "scrypt") {
          kekBytes = await deriveKekScrypt(password, saltBytes, this.scryptParams);
          kdf = {
            algorithm: "scrypt",
            saltB64,
            params: { ...this.scryptParams },
          };
        } else {
          kekBytes = await deriveKekArgon2id(password, saltBytes, this.argon2idParams);
          kdf = {
            algorithm: "argon2id",
            saltB64,
            params: { ...this.argon2idParams },
          };
        }
      }

      dekBytes = randomBytes(32);
      const wrappedDek = await wrapDekWithKek(kekBytes, dekBytes);
      const dekKey = await importAesKeyFromRawBytes(dekBytes);

      const signingIdentity = await generateEnclaveSigningIdentity();
      const wrappedSigningPrivateKey = await sealWithAesGcm(
        dekKey,
        JSON.stringify(signingIdentity.privateKeyJwk)
      );

      const envelope: VaultEnvelopeV2 = {
        version: 2,
        kdf,
        wrappedDek,
        secrets: [],
        audit: {
          signerPublicKeyJwk: signingIdentity.publicKeyJwk,
          wrappedSigningPrivateKey,
          entries: [],
        },
      };

      await this.writeEnvelope(envelope);
      this.dekKey = dekKey;
      this.signingIdentity = signingIdentity;
      this.resetIdleTimer();
      this.onLockChange?.(false);

      await this.ledger.append({
        executionMode: "local-vault",
        actor: "user:vault-owner",
        credentialId: "vault",
        credentialName: "Vault Envelope",
        placeholder: "n/a",
        method: "VAULT_INIT",
        targetUrl: "vault://local/init",
        egressHost: "local",
        verdict: "VAULT_MUTATION",
        policySummary: `KDF:${kdf.algorithm}`,
        requestPayloadForDigest: { action: "VAULT_INIT", algorithm: kdf.algorithm },
      });

      return this.getStatus();
    } finally {
      zeroizeBytes(kekBytes);
      zeroizeBytes(dekBytes);
    }
  }

  async unlock(password?: string): Promise<VaultLockStatus> {
    const envelope = await this.readEnvelopeRequired();
    let kekBytes: Uint8Array | null = null;
    let dekBytes: Uint8Array | null = null;

    try {
      kekBytes = await this.deriveKekFromKdf(envelope.kdf, password);
      try {
        dekBytes = await unwrapDekWithKek(kekBytes, envelope.wrappedDek);
      } catch {
        throw new InvalidMasterPasswordError(
          "Incorrect master password or corrupted wrapped DEK; vault remains locked."
        );
      }

      const dekKey = await importAesKeyFromRawBytes(dekBytes);

      let signingIdentity: EnclaveSigningIdentity;
      if (envelope.audit?.wrappedSigningPrivateKey && envelope.audit?.signerPublicKeyJwk) {
        try {
          const privJson = await unsealWithAesGcm(
            dekKey,
            envelope.audit.wrappedSigningPrivateKey.ciphertextB64,
            envelope.audit.wrappedSigningPrivateKey.nonceB64
          );
          const privJwk = JSON.parse(privJson) as JsonWebKey;
          signingIdentity = await importSigningIdentity(
            privJwk,
            envelope.audit.signerPublicKeyJwk
          );
        } catch {
          throw new VaultCorruptedError(
            "DEK unwrapped successfully, but wrapped audit signing key is corrupted."
          );
        }
      } else {
        signingIdentity = await generateEnclaveSigningIdentity();
      }

      this.dekKey = dekKey;
      this.signingIdentity = signingIdentity;
      this.resetIdleTimer();
      this.onLockChange?.(false);
      return this.getStatus();
    } finally {
      zeroizeBytes(kekBytes);
      zeroizeBytes(dekBytes);
    }
  }

  lock(): void {
    this.dekKey = null;
    this.signingIdentity = null;
    this.clearIdleTimer();
    this.onLockChange?.(true);
  }

  async changeMasterPassword(oldPassword: string, newPassword: string): Promise<void> {
    if (newPassword.length < MIN_MASTER_PASSWORD_LENGTH) {
      throw new Error(
        `New master password must be at least ${MIN_MASTER_PASSWORD_LENGTH} characters.`
      );
    }

    const envelope = await this.readEnvelopeRequired();
    let oldKekBytes: Uint8Array | null = null;
    let dekBytes: Uint8Array | null = null;
    let newKekBytes: Uint8Array | null = null;

    try {
      oldKekBytes =
        envelope.kdf.algorithm === "os-keychain"
          ? await this.deriveKekFromKdf(envelope.kdf)
          : await this.deriveKekFromKdf(envelope.kdf, oldPassword);

      try {
        dekBytes = await unwrapDekWithKek(oldKekBytes, envelope.wrappedDek);
      } catch {
        throw new InvalidMasterPasswordError(
          "Current master password is incorrect; vault was not modified."
        );
      }

      const newSalt = randomBytes(16);
      const newSaltB64 = bytesToBase64(newSalt);
      newKekBytes = await deriveKekArgon2id(newPassword, newSalt, this.argon2idParams);
      const newWrappedDek = await wrapDekWithKek(newKekBytes, dekBytes);

      const newKdf: KdfConfig = {
        algorithm: "argon2id",
        saltB64: newSaltB64,
        params: { ...this.argon2idParams },
      };

      const prevAccount =
        envelope.kdf.algorithm === "os-keychain" ? envelope.kdf.params.account : undefined;

      await this.writeEnvelope({
        ...envelope,
        kdf: newKdf,
        wrappedDek: newWrappedDek,
      });

      if (prevAccount) {
        await this.keychain.deleteKek(prevAccount);
      }

      if (!this.dekKey) {
        this.dekKey = await importAesKeyFromRawBytes(dekBytes);
        this.resetIdleTimer();
      }

      if (this.signingIdentity) {
        await this.ledger.append({
          executionMode: "local-vault",
          actor: "user:vault-owner",
          credentialId: "vault",
          credentialName: "Vault Envelope",
          placeholder: "n/a",
          method: "VAULT_PASSWD",
          targetUrl: "vault://local/password",
          egressHost: "local",
          verdict: "VAULT_MUTATION",
          policySummary: "DEK re-wrapped (secrets untouched)",
          requestPayloadForDigest: { action: "CHANGE_MASTER_PASSWORD" },
        });
      }
    } finally {
      zeroizeBytes(oldKekBytes);
      zeroizeBytes(dekBytes);
      zeroizeBytes(newKekBytes);
    }
  }

  async rotateDek(password?: string): Promise<void> {
    const oldDekKey = this.requireUnlockedDek();
    const envelope = await this.readEnvelopeRequired();

    let kekBytes: Uint8Array | null = null;
    let newDekBytes: Uint8Array | null = null;

    try {
      kekBytes = await this.deriveKekFromKdf(envelope.kdf, password);
      let checkOldDek: Uint8Array | null = null;
      try {
        checkOldDek = await unwrapDekWithKek(kekBytes, envelope.wrappedDek);
      } catch {
        throw new InvalidMasterPasswordError(
          "Master password / KEK verification failed; DEK rotation aborted."
        );
      } finally {
        zeroizeBytes(checkOldDek);
      }

      newDekBytes = randomBytes(32);
      const newDekKey = await importAesKeyFromRawBytes(newDekBytes);
      const newWrappedDek = await wrapDekWithKek(kekBytes, newDekBytes);

      const rotatedSecrets: SealedSecretRecord[] = [];
      for (const rec of envelope.secrets) {
        const plain = await unsealWithAesGcm(oldDekKey, rec.ciphertextB64, rec.nonceB64);
        const sealed = await sealWithAesGcm(newDekKey, plain);
        rotatedSecrets.push({
          ...rec,
          ciphertextB64: sealed.ciphertextB64,
          nonceB64: sealed.nonceB64,
          updatedAtMs: Date.now(),
        });
      }

      const wrappedSigningPrivateKey = this.signingIdentity
        ? await sealWithAesGcm(newDekKey, JSON.stringify(this.signingIdentity.privateKeyJwk))
        : envelope.audit?.wrappedSigningPrivateKey;

      await this.writeEnvelope({
        ...envelope,
        wrappedDek: newWrappedDek,
        secrets: rotatedSecrets,
        audit: {
          signerPublicKeyJwk: envelope.audit?.signerPublicKeyJwk,
          wrappedSigningPrivateKey,
          entries: envelope.audit?.entries ?? [],
        },
      });

      this.dekKey = newDekKey;
      this.resetIdleTimer();

      await this.ledger.append({
        executionMode: "local-vault",
        actor: "user:vault-owner",
        credentialId: "vault",
        credentialName: "Vault Envelope",
        placeholder: "n/a",
        method: "VAULT_ROTATE_DEK",
        targetUrl: "vault://local/dek",
        egressHost: "local",
        verdict: "VAULT_MUTATION",
        policySummary: `Rotated DEK across ${rotatedSecrets.length} secrets`,
        requestPayloadForDigest: {
          action: "ROTATE_DEK",
          secretCount: rotatedSecrets.length,
        },
      });
    } finally {
      zeroizeBytes(kekBytes);
      zeroizeBytes(newDekBytes);
    }
  }
}
