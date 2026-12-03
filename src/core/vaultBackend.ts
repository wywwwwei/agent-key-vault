import {
  AddSecretInput,
  EnclaveHttpRequest,
  EnclaveHttpResponse,
  EnclaveVault,
  RedactedSecretView,
} from "./enclaveVault";
import { KeyValueStore, unifiedStorage } from "./storage";
import {
  connectT3nWithPrivateKey,
  disconnectT3nSession,
  getT3nNodeUrl,
  probeT3nEnclave,
  verifyT3nAgentApiKey,
} from "./t3nAdapter";
import {
  AuditEntry,
  CredentialPolicy,
  ExecutionMode,
  LedgerVerificationResult,
  ServiceKind,
  T3nConnectionState,
  T3nEnvironment,
} from "./types";

export type VaultBackendKind = "local-vault" | "t3-cloud";

export interface PlannerCapability {
  id: string;
  name: string;
  service: ServiceKind;
  placeholder: string;
  allowedHosts: string[];
  policySummary: string;
}

export interface VaultBackendStatus {
  kind: VaultBackendKind;
  executionMode: ExecutionMode;
  label: string;
  subtitle: string;
  connected: boolean;
  hardwareTeeAttested: boolean;
  t3nState: T3nConnectionState;
}

/**
 * Abstract Vault Backend interface decoupling secret storage, policy execution,
 * and audit logging from the underlying provider (Local Software Vault vs.
 * Terminal 3 Remote / Attested Hardware TEE).
 */
export interface VaultBackend {
  readonly kind: VaultBackendKind;
  getStatus(): VaultBackendStatus;
  listSecrets(): Promise<RedactedSecretView[]>;
  getCapabilities(): Promise<PlannerCapability[]>;
  addSecret(input: AddSecretInput): Promise<RedactedSecretView>;
  updatePolicy(credentialId: string, policy: CredentialPolicy): Promise<RedactedSecretView>;
  deleteSecret(credentialId: string): Promise<void>;
  executeProxy(req: Omit<EnclaveHttpRequest, "executionMode">): Promise<EnclaveHttpResponse>;
  getAuditEntries(): Promise<AuditEntry[]>;
  verifyAuditChain(): Promise<LedgerVerificationResult>;
  simulateTamperCheck(): Promise<{
    tamperedSeq: number;
    verification: LedgerVerificationResult;
  }>;
}

class BaseVaultBackend implements VaultBackend {
  readonly kind: VaultBackendKind;
  protected readonly vault: EnclaveVault;
  protected t3nState: T3nConnectionState;

  constructor(
    kind: VaultBackendKind,
    store: KeyValueStore = unifiedStorage,
    t3nState?: T3nConnectionState
  ) {
    this.kind = kind;
    this.vault = new EnclaveVault(store);
    this.t3nState = t3nState ?? {
      connected: false,
      environment: "testnet",
      nodeUrl: getT3nNodeUrl("testnet"),
      attestationVerified: false,
    };
  }

  protected executionMode(): ExecutionMode {
    if (this.kind === "local-vault") {
      return "local-vault";
    }
    return this.t3nState.connected && this.t3nState.attestationVerified
      ? "t3-hardware-tee"
      : "t3-remote-unattested";
  }

  getStatus(): VaultBackendStatus {
    const mode = this.executionMode();
    if (mode === "t3-hardware-tee") {
      return {
        kind: "t3-cloud",
        executionMode: mode,
        label: `T3 TEE (${this.t3nState.environment})`,
        subtitle: this.t3nState.did
          ? `Attested Hardware TEE active · ${this.t3nState.did}`
          : this.t3nState.attestationSummary || "Attested Terminal 3 Hardware TEE",
        connected: true,
        hardwareTeeAttested: true,
        t3nState: this.t3nState,
      };
    }
    if (mode === "t3-remote-unattested") {
      return {
        kind: "t3-cloud",
        executionMode: mode,
        label: `T3 Remote (Unattested)`,
        subtitle:
          this.t3nState.attestationSummary ||
          "Connected to T3N node without verified hardware quote (NOT verified TEE)",
        connected: this.t3nState.connected,
        hardwareTeeAttested: false,
        t3nState: this.t3nState,
      };
    }
    return {
      kind: "local-vault",
      executionMode: "local-vault",
      label: "Local Vault",
      subtitle: "Local software vault (AES-256-GCM + ECDSA P-256) · Not a hardware TEE",
      connected: true,
      hardwareTeeAttested: false,
      t3nState: this.t3nState,
    };
  }

  listSecrets(): Promise<RedactedSecretView[]> {
    return this.vault.listSecrets();
  }

  getCapabilities(): Promise<PlannerCapability[]> {
    return this.vault.getPlannerCapabilities();
  }

  addSecret(input: AddSecretInput): Promise<RedactedSecretView> {
    return this.vault.addSecret(input, this.executionMode());
  }

  updatePolicy(credentialId: string, policy: CredentialPolicy): Promise<RedactedSecretView> {
    return this.vault.updatePolicy(credentialId, policy, this.executionMode());
  }

  deleteSecret(credentialId: string): Promise<void> {
    return this.vault.deleteSecret(credentialId, this.executionMode());
  }

  executeProxy(req: Omit<EnclaveHttpRequest, "executionMode">): Promise<EnclaveHttpResponse> {
    return this.vault.executeWithEnclaveProxy({
      ...req,
      executionMode: this.executionMode(),
    });
  }

  getAuditEntries(): Promise<AuditEntry[]> {
    return this.vault.ledger.getEntries();
  }

  verifyAuditChain(): Promise<LedgerVerificationResult> {
    return this.vault.ledger.verifyChain();
  }

  simulateTamperCheck(): Promise<{
    tamperedSeq: number;
    verification: LedgerVerificationResult;
  }> {
    return this.vault.ledger.simulateTamperDetection();
  }
}

export class LocalVaultBackend extends BaseVaultBackend {
  constructor(store: KeyValueStore = unifiedStorage) {
    super("local-vault", store);
  }
}

export class T3CloudEnclaveBackend extends BaseVaultBackend {
  constructor(store: KeyValueStore = unifiedStorage, t3nState?: T3nConnectionState) {
    super("t3-cloud", store, t3nState);
  }

  updateT3nState(next: T3nConnectionState): void {
    this.t3nState = next;
  }
}

/**
 * Coordinates switching between the default Local Vault backend and the
 * external Terminal 3 (T3N) backend without changing callers.
 */
export class VaultBackendRegistry {
  private readonly store: KeyValueStore;
  private activeBackend: VaultBackend;

  constructor(store: KeyValueStore = unifiedStorage) {
    this.store = store;
    this.activeBackend = new LocalVaultBackend(store);
  }

  getBackend(): VaultBackend {
    return this.activeBackend;
  }

  switchToLocal(): VaultBackend {
    disconnectT3nSession();
    this.activeBackend = new LocalVaultBackend(this.store);
    return this.activeBackend;
  }

  async probeT3n(env: T3nEnvironment, customUrl?: string): Promise<T3nConnectionState> {
    const state = await probeT3nEnclave(env, customUrl);
    if (state.connected) {
      this.activeBackend = new T3CloudEnclaveBackend(this.store, state);
    }
    return state;
  }

  async connectT3nWithPrivateKey(params: {
    env: T3nEnvironment;
    ethPrivateKey: string;
    customUrl?: string;
    orgDid?: string;
  }): Promise<T3nConnectionState> {
    const state = await connectT3nWithPrivateKey(params);
    this.activeBackend = new T3CloudEnclaveBackend(this.store, state);
    return state;
  }

  async connectT3nWithApiKey(params: {
    env: T3nEnvironment;
    apiKey: string;
    customUrl?: string;
  }): Promise<T3nConnectionState> {
    const state = await verifyT3nAgentApiKey(params);
    this.activeBackend = new T3CloudEnclaveBackend(this.store, state);
    return state;
  }
}
