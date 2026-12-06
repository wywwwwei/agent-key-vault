import { AuditLedger, AuditLedgerAdapter } from "./auditLedger";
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
} from "./crypto";
import { KeychainProvider, BrowserBridgeKeychainProvider } from "./keychainTypes";
import {
  defaultPolicyForService,
  evaluatePolicy,
  summarizePolicy,
} from "./policyEngine";
import {
  DEFAULT_MAX_REDIRECTS,
  DEFAULT_MAX_REQUEST_BODY_BYTES,
  DEFAULT_MAX_RESPONSE_BODY_BYTES,
  DEFAULT_REQUEST_TIMEOUT_MS,
  DnsLookupResult,
  DnsResolver,
  getUtf8ByteLength,
  PinnedFetch,
  PinnedFetchRequestInit,
  readResponseTextWithLimit,
  resolveAndValidateDns,
  ResponseTooLargeError,
  stripCrossOriginAuthHeaders,
} from "./ssrfGuard";
import { KeyValueStore, unifiedStorage, VAULT_ENVELOPE_STORAGE_KEY } from "./storage";
import { scrubResponseForAgent, syncSecretToT3nOrgVault } from "./t3nAdapter";
import {
  AuditEntry,
  CredentialPolicy,
  EnclaveExecutionTrace,
  ExecutionMode,
  HttpMethod,
  InvalidMasterPasswordError,
  KdfConfig,
  SealedSecretRecord,
  ServiceKind,
  VaultAlreadyInitializedError,
  VaultCorruptedError,
  VaultEnvelopeV2,
  VaultError,
  VaultLockedError,
  VaultLockStatus,
  VaultNotInitializedError,
} from "./types";

export const DEFAULT_IDLE_TIMEOUT_MS = 15 * 60 * 1000;

export interface AddSecretInput {
  name: string;
  service: ServiceKind;
  secretValue: string;
  placeholder?: string;
  headerName?: string;
  headerPrefix?: string;
  policy?: CredentialPolicy;
}

export interface RedactedSecretView {
  id: string;
  name: string;
  service: ServiceKind;
  placeholder: string;
  last4: string;
  headerName: string;
  headerPrefix: string;
  version: number;
  policy: CredentialPolicy;
  createdAtMs: number;
  updatedAtMs: number;
  syncedToT3n?: boolean;
}

export interface EnclaveHttpRequest {
  credentialId: string;
  actor: string;
  stepTitle: string;
  method: HttpMethod;
  url: string;
  headers?: Record<string, string>;
  body?: string;
  executionMode?: ExecutionMode;
  fetchImpl?: typeof fetch;
  dnsResolver?: DnsResolver;
  timeoutMs?: number;
  maxRequestBodyBytes?: number;
  maxResponseBodyBytes?: number;
  maxRedirects?: number;
  followRedirects?: boolean;
  dryRun?: boolean;
  sandboxResponder?: (req: {
    method: HttpMethod;
    url: string;
    headers: Record<string, string>;
    body?: string;
  }) => Promise<{ status: number; body: string }>;
}

export interface EnclaveHttpResponse {
  allowed: boolean;
  statusCode: number;
  sanitizedBody: string;
  denyReason?: string;
  trace: EnclaveExecutionTrace;
}

export interface EnclaveVaultOptions {
  keychain?: KeychainProvider;
  idleTimeoutMs?: number;
  argon2idParams?: Argon2idParams;
  scryptParams?: ScryptParams;
  onLockChange?: (locked: boolean) => void;
  dnsResolver?: DnsResolver;
  pinnedFetch?: PinnedFetch;
}

export interface VaultInitOptions {
  mode?: "keychain" | "password";
  masterPassword?: string;
  kdfAlgorithm?: "argon2id" | "scrypt";
  account?: string;
}

export function slugifyPlaceholder(name: string, service: ServiceKind): string {
  const clean = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "");
  return `{{vault.${clean || `${service}_token`}}}`;
}

function assertValidEnvelope(raw: unknown): VaultEnvelopeV2 {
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
 * Envelope-encrypted Credential Vault:
 * - Random 256-bit DEK encrypts all Secrets (AES-256-GCM + fresh 12-byte nonce).
 * - DEK is wrapped by a 256-bit KEK stored in macOS Keychain OR derived from a
 *   Master Password via Argon2id / scrypt.
 * - Neither the KEK, raw DEK, nor Master Password is ever written to `vault.json`.
 */
export class EnclaveVault {
  private readonly store: KeyValueStore;
  private readonly keychain: KeychainProvider;
  private readonly argon2idParams: Argon2idParams;
  private readonly scryptParams: ScryptParams;
  private readonly onLockChange?: (locked: boolean) => void;
  private readonly dnsResolver?: DnsResolver;
  private readonly pinnedFetch?: PinnedFetch;
  readonly ledger: AuditLedger;

  private dekKey: CryptoKey | null = null;
  private signingIdentity: EnclaveSigningIdentity | null = null;
  private idleTimeoutMs: number;
  private idleTimer: ReturnType<typeof setTimeout> | null = null;
  private autoLockAtMs: number | null = null;

  constructor(store: KeyValueStore = unifiedStorage, options: EnclaveVaultOptions = {}) {
    this.store = store;
    this.keychain = options.keychain ?? new BrowserBridgeKeychainProvider();
    this.idleTimeoutMs = options.idleTimeoutMs ?? DEFAULT_IDLE_TIMEOUT_MS;
    this.argon2idParams = options.argon2idParams ?? DEFAULT_ARGON2ID_PARAMS;
    this.scryptParams = options.scryptParams ?? DEFAULT_SCRYPT_PARAMS;
    this.onLockChange = options.onLockChange;
    this.dnsResolver = options.dnsResolver;
    this.pinnedFetch = options.pinnedFetch;

    const adapter: AuditLedgerAdapter = {
      getEntries: async () => {
        const env = await this.readEnvelopeOptional();
        return env?.audit?.entries ?? [];
      },
      appendEntry: async (entry: AuditEntry) => {
        const env = await this.readEnvelopeRequired();
        const nextEnv: VaultEnvelopeV2 = {
          ...env,
          audit: {
            signerPublicKeyJwk: env.audit?.signerPublicKeyJwk ?? entry.signerPublicKeyJwk,
            wrappedSigningPrivateKey: env.audit?.wrappedSigningPrivateKey,
            entries: [...(env.audit?.entries ?? []), entry],
          },
        };
        await this.writeEnvelope(nextEnv);
      },
      getSignerIdentity: async () => {
        if (!this.signingIdentity) {
          throw new VaultLockedError("Vault must be unlocked to sign new audit entries.");
        }
        return this.signingIdentity;
      },
      clearEntries: async () => {
        const env = await this.readEnvelopeOptional();
        if (!env) return;
        await this.writeEnvelope({
          ...env,
          audit: {
            ...env.audit,
            entries: [],
          },
        });
      },
    };

    this.ledger = new AuditLedger(store, adapter);
  }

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
    return assertValidEnvelope(parsed);
  }

  private async readEnvelopeRequired(): Promise<VaultEnvelopeV2> {
    const env = await this.readEnvelopeOptional();
    if (!env) {
      throw new VaultNotInitializedError();
    }
    return env;
  }

  private async writeEnvelope(envelope: VaultEnvelopeV2): Promise<void> {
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

  private resetIdleTimer(): void {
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

  private requireUnlockedDek(): CryptoKey {
    if (!this.dekKey) {
      throw new VaultLockedError();
    }
    this.resetIdleTimer();
    return this.dekKey;
  }

  private async deriveKekFromKdf(kdf: KdfConfig, password?: string): Promise<Uint8Array> {
    if (kdf.algorithm === "os-keychain") {
      const account = kdf.params.account || "default";
      const kekB64 = await this.keychain.getKek(account);
      if (!kekB64) {
        throw new InvalidMasterPasswordError(
          `KEK not found in system keychain for account "${account}".`
        );
      }
      let kekBytes: Uint8Array;
      try {
        kekBytes = base64ToBytes(kekB64);
      } catch {
        throw new VaultCorruptedError("Corrupted KEK encoding in system keychain.");
      }
      if (kekBytes.byteLength !== 32) {
        throw new VaultCorruptedError("Corrupted KEK byte length in system keychain.");
      }
      return kekBytes;
    }

    if (!password) {
      throw new InvalidMasterPasswordError("Master password is required to unlock this vault.");
    }

    let saltBytes: Uint8Array;
    try {
      saltBytes = base64ToBytes(kdf.saltB64);
    } catch {
      throw new VaultCorruptedError("Corrupted KDF salt in vault file.");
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
        if (password.length < 6) {
          throw new Error("Master password must be at least 6 characters.");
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
        targetUrl: `vault://local/init`,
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

      // Unwrap audit signing key (or initialize if absent)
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

  /**
   * Changes the Master Password (or migrates an unlocked Keychain vault to Master Password)
   * by re-wrapping the existing DEK with a newly derived KEK.
   * Existing Secret ciphertexts are NEVER re-encrypted.
   */
  async changeMasterPassword(oldPassword: string, newPassword: string): Promise<void> {
    if (newPassword.length < 6) {
      throw new Error("New master password must be at least 6 characters.");
    }

    const envelope = await this.readEnvelopeRequired();
    let oldKekBytes: Uint8Array | null = null;
    let dekBytes: Uint8Array | null = null;
    let newKekBytes: Uint8Array | null = null;

    try {
      if (envelope.kdf.algorithm === "os-keychain") {
        // Verify keychain KEK can unwrap DEK
        oldKekBytes = await this.deriveKekFromKdf(envelope.kdf);
      } else {
        oldKekBytes = await this.deriveKekFromKdf(envelope.kdf, oldPassword);
      }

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

      // Secrets array is preserved verbatim without re-encrypting any Secret
      const updatedEnvelope: VaultEnvelopeV2 = {
        ...envelope,
        kdf: newKdf,
        wrappedDek: newWrappedDek,
      };

      await this.writeEnvelope(updatedEnvelope);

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

  /**
   * Generates a fresh random 256-bit DEK, re-encrypts every Secret with fresh
   * 12-byte AES-GCM nonces, re-wraps the audit signing key, and wraps the new
   * DEK with the active KEK.
   */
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

      const updatedEnvelope: VaultEnvelopeV2 = {
        ...envelope,
        wrappedDek: newWrappedDek,
        secrets: rotatedSecrets,
        audit: {
          signerPublicKeyJwk: envelope.audit?.signerPublicKeyJwk,
          wrappedSigningPrivateKey,
          entries: envelope.audit?.entries ?? [],
        },
      };

      await this.writeEnvelope(updatedEnvelope);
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

  /**
   * Returns ONLY redacted secret metadata (never ciphertext or plaintext),
   * safe to render in UI or return to an AI Planner / MCP client.
   */
  async listSecrets(): Promise<RedactedSecretView[]> {
    const env = await this.readEnvelopeOptional();
    if (!env) return [];
    return env.secrets.map(({ ciphertextB64: _c, nonceB64: _n, ...rest }) => rest);
  }

  /**
   * Generates the placeholder-only capability descriptor array for AI Agents:
   * exposes ONLY placeholder names, allowed hosts, and permission summary.
   */
  async getPlannerCapabilities(): Promise<
    Array<{
      id: string;
      name: string;
      service: ServiceKind;
      placeholder: string;
      allowedHosts: string[];
      policySummary: string;
    }>
  > {
    const env = await this.readEnvelopeOptional();
    if (!env) return [];
    return env.secrets.map((r) => ({
      id: r.id,
      name: r.name,
      service: r.service,
      placeholder: r.placeholder,
      allowedHosts: r.policy.allowedHosts,
      policySummary: summarizePolicy(r.policy),
    }));
  }

  async addSecret(
    input: AddSecretInput,
    executionMode: ExecutionMode = "local-vault"
  ): Promise<RedactedSecretView> {
    const dekKey = this.requireUnlockedDek();
    const secretTrimmed = input.secretValue.trim();
    if (!secretTrimmed) {
      throw new Error("Credential secret value cannot be empty");
    }

    const envelope = await this.readEnvelopeRequired();
    const { ciphertextB64, nonceB64 } = await sealWithAesGcm(dekKey, secretTrimmed);
    const nowMs = Date.now();
    const id = `cred_${nowMs.toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
    const policy = input.policy ?? defaultPolicyForService(input.service);
    const placeholder = input.placeholder?.trim() || slugifyPlaceholder(input.name, input.service);
    const last4 = secretTrimmed.slice(-4);

    let syncedToT3n = false;
    if (executionMode === "t3-hardware-tee" || executionMode === "t3-remote-unattested") {
      const syncRes = await syncSecretToT3nOrgVault({
        secretName: placeholder.replace(/[{}]/g, ""),
        secretValue: secretTrimmed,
        allowedHosts: policy.allowedHosts,
      });
      syncedToT3n = syncRes.synced;
    }

    const record: SealedSecretRecord = {
      id,
      name: input.name.trim(),
      service: input.service,
      placeholder,
      last4,
      headerName: input.headerName?.trim() || "Authorization",
      headerPrefix: input.headerPrefix !== undefined ? input.headerPrefix : "Bearer ",
      ciphertextB64,
      nonceB64,
      version: 1,
      policy,
      createdAtMs: nowMs,
      updatedAtMs: nowMs,
      syncedToT3n,
    };

    await this.writeEnvelope({
      ...envelope,
      secrets: [...envelope.secrets, record],
    });

    await this.ledger.append({
      executionMode,
      actor: "user:vault-owner",
      credentialId: record.id,
      credentialName: record.name,
      placeholder: record.placeholder,
      method: "VAULT_SEAL",
      targetUrl: `vault://local/${record.id}`,
      egressHost: policy.allowedHosts.join(",") || "none",
      verdict: "VAULT_MUTATION",
      policySummary: summarizePolicy(policy),
      requestPayloadForDigest: {
        action: "SEAL_CREDENTIAL",
        last4,
        policy,
      },
    });

    const { ciphertextB64: _c, nonceB64: _n, ...view } = record;
    return view;
  }

  async updatePolicy(
    credentialId: string,
    policy: CredentialPolicy,
    executionMode: ExecutionMode = "local-vault"
  ): Promise<RedactedSecretView> {
    this.requireUnlockedDek();
    const envelope = await this.readEnvelopeRequired();
    const idx = envelope.secrets.findIndex((r) => r.id === credentialId);
    if (idx === -1) {
      throw new Error(`Credential not found: ${credentialId}`);
    }
    const updated: SealedSecretRecord = {
      ...envelope.secrets[idx],
      policy,
      version: envelope.secrets[idx].version + 1,
      updatedAtMs: Date.now(),
    };
    const nextSecrets = [...envelope.secrets];
    nextSecrets[idx] = updated;
    await this.writeEnvelope({
      ...envelope,
      secrets: nextSecrets,
    });

    await this.ledger.append({
      executionMode,
      actor: "user:vault-owner",
      credentialId: updated.id,
      credentialName: updated.name,
      placeholder: updated.placeholder,
      method: "POLICY_UPDATE",
      targetUrl: `vault://local/${updated.id}/policy`,
      egressHost: policy.allowedHosts.join(",") || "none",
      verdict: "VAULT_MUTATION",
      policySummary: summarizePolicy(policy),
      requestPayloadForDigest: {
        action: "UPDATE_POLICY",
        version: updated.version,
        policy,
      },
    });

    const { ciphertextB64: _c, nonceB64: _n, ...view } = updated;
    return view;
  }

  async deleteSecret(
    credentialId: string,
    executionMode: ExecutionMode = "local-vault"
  ): Promise<void> {
    this.requireUnlockedDek();
    const envelope = await this.readEnvelopeRequired();
    const target = envelope.secrets.find((r) => r.id === credentialId);
    if (!target) return;

    await this.writeEnvelope({
      ...envelope,
      secrets: envelope.secrets.filter((r) => r.id !== credentialId),
    });

    await this.ledger.append({
      executionMode,
      actor: "user:vault-owner",
      credentialId: target.id,
      credentialName: target.name,
      placeholder: target.placeholder,
      method: "VAULT_REVOKE",
      targetUrl: `vault://local/${target.id}`,
      egressHost: "none",
      verdict: "VAULT_MUTATION",
      policySummary: "REVOKED",
      requestPayloadForDigest: {
        action: "REVOKE_CREDENTIAL",
        id: target.id,
      },
    });
  }

  /**
   * Policy-gated HTTP placeholder proxy:
   * 1. Requires the Vault to be unlocked (`dekKey` present in memory).
   * 2. Enforces max request body size, policy guardrails, SSRF IP/host checks, and DNS fail-closed BEFORE unsealing any secret.
   * 3. If ALLOWED -> unseals secret with DEK, substitutes placeholder, executes HTTP request with `redirect: "manual"`,
   *    validates every redirect hop (protocol, host, path, DNS/IP, no HTTPS->HTTP downgrade, cross-origin auth header stripping),
   *    enforces timeout & max response body size, scrubs response, and appends signed audit entry.
   */
  async executeWithEnclaveProxy(req: EnclaveHttpRequest): Promise<EnclaveHttpResponse> {
    const dekKey = this.requireUnlockedDek();
    const startMs = Date.now();
    const executionMode = req.executionMode ?? "local-vault";
    const envelope = await this.readEnvelopeRequired();
    const record = envelope.secrets.find((r) => r.id === req.credentialId);

    if (!record) {
      throw new Error(`Credential missing or revoked: ${req.credentialId}`);
    }

    const plannerHeaders: Record<string, string> = {
      ...(req.headers ?? {}),
      [record.headerName]: `${record.headerPrefix}${record.placeholder}`,
    };

    const policySummary = summarizePolicy(record.policy);

    const recordDenied = async (
      statusCode: number,
      verdictEval: ReturnType<typeof evaluatePolicy>,
      targetUrl: string
    ): Promise<EnclaveHttpResponse> => {
      const reason = verdictEval.reason ?? "Blocked by Vault Policy";
      const audit = await this.ledger.append({
        executionMode,
        actor: req.actor,
        credentialId: record.id,
        credentialName: record.name,
        placeholder: record.placeholder,
        method: verdictEval.method,
        targetUrl,
        egressHost: verdictEval.host,
        verdict: "DENIED",
        statusCode,
        denyReason: reason,
        policySummary,
        requestPayloadForDigest: {
          method: verdictEval.method,
          url: targetUrl,
          headers: plannerHeaders,
        },
      });

      const trace: EnclaveExecutionTrace = {
        id: `trace_${startMs}_${Math.random().toString(36).slice(2, 6)}`,
        timestampMs: startMs,
        stepTitle: req.stepTitle,
        plannerPayload: {
          method: req.method,
          url: req.url,
          headers: plannerHeaders,
          bodyPreview: req.body ? req.body.slice(0, 200) : undefined,
        },
        enclaveVerdict: verdictEval,
        sanitizedOutputPreview: `[POLICY BLOCKED ${statusCode}] ${reason}`,
        statusCode,
        latencyMs: Date.now() - startMs,
        auditHash: audit.entryHash,
        auditSeq: audit.seq,
      };

      return {
        allowed: false,
        statusCode,
        sanitizedBody: "",
        denyReason: reason,
        trace,
      };
    };

    const maxRequestBodyBytes = req.maxRequestBodyBytes ?? DEFAULT_MAX_REQUEST_BODY_BYTES;
    if (req.body && getUtf8ByteLength(req.body) > maxRequestBodyBytes) {
      let host = "invalid";
      let path = "/";
      try {
        const u = new URL(req.url);
        host = u.hostname.toLowerCase();
        path = u.pathname;
      } catch {
        // ignore URL parse failure here
      }
      return recordDenied(
        413,
        {
          allowed: false,
          ruleMatched: "REQUEST_BODY_TOO_LARGE",
          reason: `Request body exceeds maximum allowed size of ${maxRequestBodyBytes} bytes`,
          method: req.method,
          host,
          path,
        },
        req.url
      );
    }

    const evaluation = evaluatePolicy(
      record.id,
      record.policy,
      req.method,
      req.url,
      startMs
    );

    if (!evaluation.allowed) {
      return recordDenied(403, evaluation, req.url);
    }

    const activeDnsResolver = req.dnsResolver ?? this.dnsResolver;
    let currentPinnedAddress: DnsLookupResult | undefined;
    if (activeDnsResolver) {
      const dnsCheck = await resolveAndValidateDns(evaluation.host, activeDnsResolver);
      if (!dnsCheck.ok) {
        return recordDenied(
          403,
          {
            allowed: false,
            ruleMatched: dnsCheck.ruleMatched,
            reason: dnsCheck.reason,
            method: evaluation.method,
            host: evaluation.host,
            path: evaluation.path,
          },
          req.url
        );
      }
      currentPinnedAddress = dnsCheck.pinnedAddress;
    }

    // Allowed: unseal AES-GCM inside the proxy execution path ONLY
    let plaintextSecret: string;
    try {
      plaintextSecret = await unsealWithAesGcm(dekKey, record.ciphertextB64, record.nonceB64);
    } catch {
      throw new VaultCorruptedError(
        `Failed to decrypt credential "${record.name}": ciphertext or nonce is corrupted.`
      );
    }

    const injectedHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(plannerHeaders)) {
      injectedHeaders[k] = v.split(record.placeholder).join(plaintextSecret);
    }

    const timeoutMs = req.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
    const maxResponseBodyBytes = req.maxResponseBodyBytes ?? DEFAULT_MAX_RESPONSE_BODY_BYTES;
    const maxRedirects = req.maxRedirects ?? DEFAULT_MAX_REDIRECTS;
    const followRedirects = req.followRedirects ?? false;

    let statusCode = 200;
    let rawResponseBody = "";
    let simulatedUpstream = false;

    try {
      if (req.sandboxResponder && (req.dryRun || plaintextSecret.startsWith("demo_"))) {
        simulatedUpstream = true;
        const sim = await req.sandboxResponder({
          method: req.method,
          url: req.url,
          headers: injectedHeaders,
          body: req.body,
        });
        statusCode = sim.status;
        rawResponseBody = sim.body;
      } else {
        const fetchFn: PinnedFetch =
          req.fetchImpl ?? this.pinnedFetch ?? (globalThis.fetch as PinnedFetch);

        let currentUrl = new URL(req.url);
        let currentMethod: HttpMethod = req.method;
        let currentBody: string | undefined =
          currentMethod !== "GET" && currentMethod !== "HEAD" ? req.body : undefined;
        let currentHeaders: Record<string, string> = { ...injectedHeaders };
        let redirectCount = 0;

        while (true) {
          const controller = new AbortController();
          const timer = setTimeout(() => {
            const timeoutErr = new Error(`Request timed out after ${timeoutMs}ms`);
            timeoutErr.name = "TimeoutError";
            controller.abort(timeoutErr);
          }, timeoutMs);

          let resp: Response;
          try {
            const fetchInit: PinnedFetchRequestInit = {
              method: currentMethod,
              headers: currentHeaders,
              body: currentMethod !== "GET" && currentMethod !== "HEAD" ? currentBody : undefined,
              redirect: "manual",
              signal: controller.signal,
              pinnedAddress: currentPinnedAddress,
              timeoutMs,
              maxResponseBodyBytes,
            };
            resp = await fetchFn(currentUrl.toString(), fetchInit);
          } catch (err) {
            clearTimeout(timer);
            const isTimeout =
              controller.signal.aborted ||
              (err instanceof Error &&
                (err.name === "TimeoutError" ||
                  err.name === "AbortError" ||
                  err.message.toLowerCase().includes("timed out")));
            if (isTimeout) {
              return recordDenied(
                504,
                {
                  allowed: false,
                  ruleMatched: "REQUEST_TIMEOUT",
                  reason: `Upstream request timed out after ${timeoutMs}ms`,
                  method: currentMethod,
                  host: currentUrl.hostname.toLowerCase(),
                  path: currentUrl.pathname,
                },
                currentUrl.toString()
              );
            }
            if (err instanceof ResponseTooLargeError) {
              return recordDenied(
                502,
                {
                  allowed: false,
                  ruleMatched: "RESPONSE_BODY_TOO_LARGE",
                  reason: err.message,
                  method: currentMethod,
                  host: currentUrl.hostname.toLowerCase(),
                  path: currentUrl.pathname,
                },
                currentUrl.toString()
              );
            }
            throw err;
          } finally {
            clearTimeout(timer);
          }

          const isRedirect =
            resp.status === 301 ||
            resp.status === 302 ||
            resp.status === 303 ||
            resp.status === 307 ||
            resp.status === 308;

          if (isRedirect) {
            const location = resp.headers.get("location");
            try {
              await resp.body?.cancel();
            } catch {
              // ignore cancel error
            }

            if (!followRedirects) {
              return recordDenied(
                403,
                {
                  allowed: false,
                  ruleMatched: "REDIRECT_DISABLED",
                  reason: `Automatic redirects are disabled (received ${resp.status}${location ? ` -> ${location}` : ""})`,
                  method: currentMethod,
                  host: currentUrl.hostname.toLowerCase(),
                  path: currentUrl.pathname,
                },
                currentUrl.toString()
              );
            }

            if (!location) {
              statusCode = resp.status;
              rawResponseBody = "";
              break;
            }

            redirectCount += 1;
            if (redirectCount > maxRedirects) {
              return recordDenied(
                403,
                {
                  allowed: false,
                  ruleMatched: "MAX_REDIRECTS_EXCEEDED",
                  reason: `Redirect limit exceeded (max ${maxRedirects} hops)`,
                  method: currentMethod,
                  host: currentUrl.hostname.toLowerCase(),
                  path: currentUrl.pathname,
                },
                currentUrl.toString()
              );
            }

            let nextUrl: URL;
            try {
              nextUrl = new URL(location, currentUrl);
            } catch {
              return recordDenied(
                403,
                {
                  allowed: false,
                  ruleMatched: "INVALID_REDIRECT_URL",
                  reason: `Invalid redirect Location "${location}"`,
                  method: currentMethod,
                  host: currentUrl.hostname.toLowerCase(),
                  path: currentUrl.pathname,
                },
                currentUrl.toString()
              );
            }

            if (currentUrl.protocol === "https:" && nextUrl.protocol !== "https:") {
              return recordDenied(
                403,
                {
                  allowed: false,
                  ruleMatched: "HTTPS_DOWNGRADE_BLOCKED",
                  reason: `HTTPS downgrade blocked on redirect (${currentUrl.protocol} -> ${nextUrl.protocol})`,
                  method: currentMethod,
                  host: nextUrl.hostname.toLowerCase(),
                  path: nextUrl.pathname,
                },
                nextUrl.toString()
              );
            }

            const nextMethod: HttpMethod =
              resp.status === 301 || resp.status === 302 || resp.status === 303
                ? currentMethod === "HEAD"
                  ? "HEAD"
                  : "GET"
                : currentMethod;
            const nextBody =
              nextMethod === "GET" || nextMethod === "HEAD" ? undefined : currentBody;

            const hopEval = evaluatePolicy(
              record.id,
              record.policy,
              nextMethod,
              nextUrl.toString(),
              Date.now(),
              { skipRateLimit: true }
            );
            if (!hopEval.allowed) {
              return recordDenied(
                403,
                {
                  ...hopEval,
                  reason: `Redirect blocked (${hopEval.ruleMatched}): ${hopEval.reason}`,
                },
                nextUrl.toString()
              );
            }

            if (activeDnsResolver) {
              const hopDns = await resolveAndValidateDns(
                nextUrl.hostname.toLowerCase(),
                activeDnsResolver
              );
              if (!hopDns.ok) {
                return recordDenied(
                  403,
                  {
                    allowed: false,
                    ruleMatched: hopDns.ruleMatched,
                    reason: `Redirect ${hopDns.reason}`,
                    method: nextMethod,
                    host: nextUrl.hostname.toLowerCase(),
                    path: nextUrl.pathname,
                  },
                  nextUrl.toString()
                );
              }
              currentPinnedAddress = hopDns.pinnedAddress;
            }

            if (nextUrl.origin !== currentUrl.origin) {
              currentHeaders = stripCrossOriginAuthHeaders(currentHeaders, record.headerName);
            }

            currentUrl = nextUrl;
            currentMethod = nextMethod;
            currentBody = nextBody;
            continue;
          }

          statusCode = resp.status;
          try {
            rawResponseBody = await readResponseTextWithLimit(resp, maxResponseBodyBytes);
          } catch (err) {
            if (err instanceof ResponseTooLargeError) {
              return recordDenied(
                502,
                {
                  allowed: false,
                  ruleMatched: "RESPONSE_BODY_TOO_LARGE",
                  reason: err.message,
                  method: currentMethod,
                  host: currentUrl.hostname.toLowerCase(),
                  path: currentUrl.pathname,
                },
                currentUrl.toString()
              );
            }
            throw err;
          }
          break;
        }
      }
    } catch (err) {
      statusCode = 502;
      rawResponseBody = JSON.stringify({
        error: err instanceof Error ? err.message : "Upstream network error",
      });
    }

    const sanitizedBody = scrubResponseForAgent(rawResponseBody, [plaintextSecret]);

    const audit = await this.ledger.append({
      executionMode,
      actor: req.actor,
      credentialId: record.id,
      credentialName: record.name,
      placeholder: record.placeholder,
      method: req.method,
      targetUrl: req.url,
      egressHost: evaluation.host,
      verdict: "ALLOWED",
      statusCode,
      policySummary,
      requestPayloadForDigest: {
        method: req.method,
        url: req.url,
        headers: plannerHeaders,
      },
    });

    const trace: EnclaveExecutionTrace = {
      id: `trace_${startMs}_${Math.random().toString(36).slice(2, 6)}`,
      timestampMs: startMs,
      stepTitle: req.stepTitle,
      plannerPayload: {
        method: req.method,
        url: req.url,
        headers: plannerHeaders,
        bodyPreview: req.body ? req.body.slice(0, 200) : undefined,
      },
      enclaveVerdict: evaluation,
      sanitizedOutputPreview: sanitizedBody.slice(0, 500),
      statusCode,
      latencyMs: Date.now() - startMs,
      auditHash: audit.entryHash,
      auditSeq: audit.seq,
      simulatedUpstream,
    };

    return {
      allowed: true,
      statusCode,
      sanitizedBody,
      trace,
    };
  }
}
