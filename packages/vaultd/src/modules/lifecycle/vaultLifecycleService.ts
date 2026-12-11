import type { VaultInitOptions, VaultLockStatus } from "@agent-key-vault/client-vaultd-api";
import {
  type Argon2idParams,
  base64ToBytes,
  bytesToBase64,
  DEFAULT_ARGON2ID_PARAMS,
  DEFAULT_SCRYPT_PARAMS,
  deriveKekArgon2id,
  deriveKekScrypt,
  type EnclaveSigningIdentity,
  generateEnclaveSigningIdentity,
  importAesKeyFromRawBytes,
  importSigningIdentity,
  randomBytes,
  type ScryptParams,
  sealWithAesGcm,
  unsealWithAesGcm,
  unwrapDekWithKek,
  wrapDekWithKek,
  zeroizeBytes,
} from "../../infrastructure/cryptoPrimitives";
import {
  InvalidMasterPasswordError,
  VaultAlreadyInitializedError,
  VaultCorruptedError,
  VaultError,
  VaultLockedError,
} from "../../infrastructure/errors";
import { type KeychainProvider, MemoryKeychainProvider } from "../../infrastructure/keychainTypes";
import type { KeyValueStore } from "../../infrastructure/storage";
import type { KdfConfig, SealedSecretRecord, VaultEnvelopeV2 } from "../../infrastructure/vaultTypes";
import { LifecycleRepository } from "./lifecycleRepository";

export const DEFAULT_IDLE_TIMEOUT_MS = 15 * 60 * 1000;
export const MIN_MASTER_PASSWORD_LENGTH = 12;

export interface LifecycleMutationAuditEvent {
  method: string;
  targetUrl: string;
  policySummary: string;
  requestPayloadForDigest: unknown;
}

export interface VaultLifecycleOptions {
  keychain?: KeychainProvider;
  idleTimeoutMs?: number;
  argon2idParams?: Argon2idParams;
  scryptParams?: ScryptParams;
  onLockChange?: (locked: boolean) => void;
  onMutationAudit?: (event: LifecycleMutationAuditEvent) => Promise<void>;
  withTransaction?: <T>(fn: () => Promise<T>) => Promise<T>;
}

/**
 * Manages the VaultEnvelopeV2 cryptographic lifecycle:
 * - KDF (OS Keychain, Argon2id, or scrypt)
 * - Random 256-bit DEK wrapping/unwrapping
 * - Lock/unlock state & idle auto-lock timer
 * - Master password change (DEK re-wrap only) and DEK rotation
 */
export class VaultLifecycleService {
  readonly repository: LifecycleRepository;
  readonly keychain: KeychainProvider;

  private readonly argon2idParams: Argon2idParams;
  private readonly scryptParams: ScryptParams;
  private onLockChange?: (locked: boolean) => void;
  private onMutationAudit?: (event: LifecycleMutationAuditEvent) => Promise<void>;

  private dekKey: CryptoKey | null = null;
  private signingIdentity: EnclaveSigningIdentity | null = null;
  private idleTimeoutMs: number;
  private idleTimer: ReturnType<typeof setTimeout> | null = null;
  private autoLockAtMs: number | null = null;

  constructor(storeOrRepo?: KeyValueStore | LifecycleRepository, options: VaultLifecycleOptions = {}) {
    this.repository =
      storeOrRepo instanceof LifecycleRepository
        ? storeOrRepo
        : new LifecycleRepository(storeOrRepo, options.withTransaction);
    this.keychain = options.keychain ?? new MemoryKeychainProvider(false);
    this.idleTimeoutMs = options.idleTimeoutMs ?? DEFAULT_IDLE_TIMEOUT_MS;
    this.argon2idParams = options.argon2idParams ?? DEFAULT_ARGON2ID_PARAMS;
    this.scryptParams = options.scryptParams ?? DEFAULT_SCRYPT_PARAMS;
    this.onLockChange = options.onLockChange;
    this.onMutationAudit = options.onMutationAudit;
  }

  private onRotateRemoteEnvelopes?: (params: {
    oldDekKey: CryptoKey;
    newDekKey: CryptoKey;
    records: SealedSecretRecord[];
    signingPrivateKey?: CryptoKey;
  }) => Promise<Map<string, SealedSecretRecord["credentialBinding"]>>;

  setOnMutationAudit(handler: (event: LifecycleMutationAuditEvent) => Promise<void>): void {
    this.onMutationAudit = handler;
  }

  setOnRotateRemoteEnvelopes(
    handler: NonNullable<VaultLifecycleService["onRotateRemoteEnvelopes"]>
  ): void {
    this.onRotateRemoteEnvelopes = handler;
  }

  setOnLockChange(handler: (locked: boolean) => void): void {
    const prev = this.onLockChange;
    this.onLockChange = prev
      ? (locked) => {
          prev(locked);
          handler(locked);
        }
      : handler;
  }

  async requireSigningIdentity(): Promise<EnclaveSigningIdentity> {
    if (!this.signingIdentity) {
      throw new VaultLockedError("Vault must be unlocked to sign audit entries.");
    }
    return this.signingIdentity;
  }

  async readLegacyAuditEntries(): Promise<NonNullable<VaultEnvelopeV2["audit"]>["entries"]> {
    const env = await this.repository.readEnvelopeOptional();
    return env?.audit?.entries ?? [];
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
      const env = await this.repository.readEnvelopeOptional();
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

  async initialize(options: VaultInitOptions & { account?: string } = {}): Promise<VaultLockStatus> {
    const existing = await this.repository.readEnvelopeOptional();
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

      await this.repository.writeEnvelope(envelope);
      this.dekKey = dekKey;
      this.signingIdentity = signingIdentity;
      this.resetIdleTimer();
      this.onLockChange?.(false);

      await this.onMutationAudit?.({
        method: "VAULT_INIT",
        targetUrl: "vault://local/init",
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
    const envelope = await this.repository.readEnvelopeRequired();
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

    const envelope = await this.repository.readEnvelopeRequired();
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

      await this.repository.mutateHeader((current) => ({
        ...current,
        kdf: newKdf,
        wrappedDek: newWrappedDek,
      }));

      if (prevAccount) {
        await this.keychain.deleteKek(prevAccount);
      }

      if (!this.dekKey) {
        this.dekKey = await importAesKeyFromRawBytes(dekBytes);
        this.resetIdleTimer();
      }

      if (this.signingIdentity) {
        await this.onMutationAudit?.({
          method: "VAULT_PASSWD",
          targetUrl: "vault://local/password",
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
    const envelope = await this.repository.readEnvelopeRequired();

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

      const remoteRecords = envelope.secrets.filter(
        (rec) => rec.credentialBinding?.storageRef?.providerId === "remote-storage"
      );
      let updatedRemoteBindings: Map<string, SealedSecretRecord["credentialBinding"]> | null = null;
      if (remoteRecords.length > 0) {
        if (!this.onRotateRemoteEnvelopes) {
          throw new Error(
            `DEK_ROTATION_BLOCKED: ${remoteRecords.length} remote-storage credential(s) require remote envelope rotation handler.`
          );
        }
        updatedRemoteBindings = await this.onRotateRemoteEnvelopes({
          oldDekKey,
          newDekKey,
          records: remoteRecords,
          signingPrivateKey: this.signingIdentity?.privateKey,
        });
      }

      let rotatedCount = 0;
      await this.repository.mutateHeader(async (current) => {
        const rotatedSecrets: SealedSecretRecord[] = [];
        for (const rec of current.secrets) {
          const plain = await unsealWithAesGcm(oldDekKey, rec.ciphertextB64, rec.nonceB64);
          const sealed = await sealWithAesGcm(newDekKey, plain);
          const rotatedBinding = updatedRemoteBindings?.get(rec.id) ?? rec.credentialBinding;
          rotatedSecrets.push({
            ...rec,
            ciphertextB64: sealed.ciphertextB64,
            nonceB64: sealed.nonceB64,
            credentialBinding: rotatedBinding,
            updatedAtMs: Date.now(),
          });
        }
        rotatedCount = rotatedSecrets.length;
        const wrappedSigningPrivateKey = this.signingIdentity
          ? await sealWithAesGcm(newDekKey, JSON.stringify(this.signingIdentity.privateKeyJwk))
          : current.audit?.wrappedSigningPrivateKey;
        return {
          ...current,
          wrappedDek: newWrappedDek,
          secrets: rotatedSecrets,
          audit: {
            signerPublicKeyJwk: current.audit?.signerPublicKeyJwk,
            wrappedSigningPrivateKey,
            entries: current.audit?.entries ?? [],
          },
        };
      });

      this.dekKey = newDekKey;
      this.resetIdleTimer();

      await this.onMutationAudit?.({
        method: "VAULT_ROTATE_DEK",
        targetUrl: "vault://local/dek",
        policySummary: `Rotated DEK across ${rotatedCount} secrets`,
        requestPayloadForDigest: {
          action: "ROTATE_DEK",
          secretCount: rotatedCount,
        },
      });
    } finally {
      zeroizeBytes(kekBytes);
      zeroizeBytes(newDekBytes);
    }
  }
}
