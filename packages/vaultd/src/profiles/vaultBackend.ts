import {
  AddSecretInput,
  EnclaveHttpRequest,
  EnclaveHttpResponse,
  EnclaveVault,
  EnclaveVaultOptions,
  RedactedSecretView,
  VaultInitOptions,
} from "../application/enclaveVault";
import { assertT3ProviderReady } from "../application/executionProvider";
import {
  probeRemoteIsolatedProxy,
  VaultdClientTransport as RemoteIsolatedProxyBackend,
  type VaultdConnectParams as RemoteProxyConnectParams,
} from "../../../clients/shared/vaultdClientTransport";
import { KeyValueStore, unifiedStorage } from "../infrastructure/storage";
import {
  connectT3nWithPrivateKey,
  disconnectT3nSession,
  executeT3nRemoteProxy,
  getActiveT3nSession,
  getT3nNodeUrl,
  probeT3nEnclave,
  RemoteProxyExecutor,
  verifyT3nAgentApiKey,
} from "./t3nAdapter";
import {
  AuditEntry,
  CredentialPolicy,
  ExecutionMode,
  LedgerVerificationResult,
  RemoteProxyConnectionState,
  ServiceKind,
  T3nConnectionState,
  T3nEnvironment,
  VaultLockStatus,
} from "../domain/types";

export type VaultBackendKind = "local-vault" | "remote-proxy" | "t3-cloud";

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
  remoteState?: RemoteProxyConnectionState;
  t3nState: T3nConnectionState;
}

/**
 * Abstract Vault Backend interface decoupling secret storage, policy execution,
 * key lifecycle (init/lock/unlock/passwd/rotate-dek), and audit logging from the
 * underlying provider (Local Software Vault vs. Terminal 3 Remote / Hardware TEE).
 */
export interface VaultBackend {
  readonly kind: VaultBackendKind;
  getStatus(): VaultBackendStatus;
  getLockStatus(): Promise<VaultLockStatus>;
  initializeVault(options?: VaultInitOptions): Promise<VaultLockStatus>;
  unlockVault(password?: string): Promise<VaultLockStatus>;
  lockVault(): void;
  setIdleTimeoutMs(ms: number): void;
  changeMasterPassword(oldPassword: string, newPassword: string): Promise<void>;
  rotateDek(password?: string): Promise<void>;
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
    vault: EnclaveVault,
    t3nState?: T3nConnectionState
  ) {
    this.kind = kind;
    this.vault = vault;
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
        label: "T3 Remote (Unattested)",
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
      subtitle: "Local software vault (Envelope DEK/KEK + ECDSA P-256) · Not a hardware TEE",
      connected: true,
      hardwareTeeAttested: false,
      t3nState: this.t3nState,
    };
  }

  getLockStatus(): Promise<VaultLockStatus> {
    return this.vault.getStatus();
  }

  initializeVault(options?: VaultInitOptions): Promise<VaultLockStatus> {
    return this.vault.initialize(options);
  }

  unlockVault(password?: string): Promise<VaultLockStatus> {
    return this.vault.unlock(password);
  }

  lockVault(): void {
    this.vault.lock();
  }

  setIdleTimeoutMs(ms: number): void {
    this.vault.setIdleTimeoutMs(ms);
  }

  changeMasterPassword(oldPassword: string, newPassword: string): Promise<void> {
    return this.vault.changeMasterPassword(oldPassword, newPassword);
  }

  rotateDek(password?: string): Promise<void> {
    return this.vault.rotateDek(password);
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
  constructor(
    storeOrVault: KeyValueStore | EnclaveVault = unifiedStorage,
    options?: EnclaveVaultOptions
  ) {
    const vault =
      storeOrVault instanceof EnclaveVault
        ? storeOrVault
        : new EnclaveVault(storeOrVault, options);
    super("local-vault", vault);
  }
}

export class T3CloudEnclaveBackend extends BaseVaultBackend {
  private readonly remoteExecutor?: RemoteProxyExecutor;

  constructor(
    storeOrVault: KeyValueStore | EnclaveVault = unifiedStorage,
    t3nState?: T3nConnectionState,
    options?: EnclaveVaultOptions & { remoteExecutor?: RemoteProxyExecutor }
  ) {
    const vault =
      storeOrVault instanceof EnclaveVault
        ? storeOrVault
        : new EnclaveVault(storeOrVault, options);
    super("t3-cloud", vault, t3nState);
    this.remoteExecutor = options?.remoteExecutor;
  }

  updateT3nState(next: T3nConnectionState): void {
    this.t3nState = next;
  }

  override async executeProxy(
    req: Omit<EnclaveHttpRequest, "executionMode">
  ): Promise<EnclaveHttpResponse> {
    const activeExecutor =
      req.remoteExecutor ??
      this.remoteExecutor ??
      (this.t3nState.connected && getActiveT3nSession() ? executeT3nRemoteProxy : undefined);

    let attestationIdentity: string | undefined;
    if (!req.dryRun && !req.sandboxResponder) {
      const readiness = assertT3ProviderReady({
        connected: this.t3nState.connected,
        attestationVerified: this.t3nState.attestationVerified,
        hasActiveSession: Boolean(req.remoteExecutor || this.remoteExecutor || getActiveT3nSession()),
        remoteExecutor: activeExecutor,
        did: this.t3nState.did,
      });
      attestationIdentity = readiness.attestationIdentity;
    }

    return this.vault.executeWithEnclaveProxy({
      ...req,
      remoteExecutor: activeExecutor,
      attestationIdentity,
      executionMode: this.executionMode(),
    });
  }
}

/**
 * Coordinates switching between Local Vault, Remote Isolated Proxy, and Terminal 3 (T3N).
 * Probe ONLY discovers availability; it never switches the active execution provider.
 */
export class VaultBackendRegistry {
  private readonly sharedVault: EnclaveVault;
  private activeBackend: VaultBackend;
  private lastT3nProbeState: T3nConnectionState | null = null;

  constructor(
    storeOrVault: KeyValueStore | EnclaveVault = unifiedStorage,
    options: EnclaveVaultOptions = {}
  ) {
    this.sharedVault =
      storeOrVault instanceof EnclaveVault
        ? storeOrVault
        : new EnclaveVault(storeOrVault, options);
    this.activeBackend = new LocalVaultBackend(this.sharedVault);
  }

  getBackend(): VaultBackend {
    return this.activeBackend;
  }

  getLastT3nProbeState(): T3nConnectionState | null {
    return this.lastT3nProbeState;
  }

  switchToLocal(): VaultBackend {
    disconnectT3nSession();
    this.activeBackend = new LocalVaultBackend(this.sharedVault);
    return this.activeBackend;
  }

  async probeRemoteProxy(params: RemoteProxyConnectParams): Promise<RemoteProxyConnectionState> {
    return probeRemoteIsolatedProxy(params);
  }

  async connectRemoteProxy(params: RemoteProxyConnectParams): Promise<RemoteProxyConnectionState> {
    const state = await probeRemoteIsolatedProxy(params);
    if (!state.connected) {
      throw new Error(state.error || `Failed to connect to remote isolated proxy at ${params.baseUrl}`);
    }
    disconnectT3nSession();
    this.activeBackend = new RemoteIsolatedProxyBackend(params, state);
    return state;
  }

  /**
   * Discovers/probes T3N node availability & hardware quotes ONLY.
   * Does NOT change `activeBackend` (prevents probe from silently switching execution mode).
   */
  async probeT3n(env: T3nEnvironment, customUrl?: string): Promise<T3nConnectionState> {
    const state = await probeT3nEnclave(env, customUrl);
    this.lastT3nProbeState = state;
    return state;
  }

  async connectT3nWithPrivateKey(params: {
    env: T3nEnvironment;
    ethPrivateKey: string;
    customUrl?: string;
    orgDid?: string;
  }): Promise<T3nConnectionState> {
    const state = await connectT3nWithPrivateKey(params);
    this.lastT3nProbeState = state;
    this.activeBackend = new T3CloudEnclaveBackend(this.sharedVault, state);
    return state;
  }

  async connectT3nWithApiKey(params: {
    env: T3nEnvironment;
    apiKey: string;
    customUrl?: string;
  }): Promise<T3nConnectionState> {
    const state = await verifyT3nAgentApiKey(params);
    this.lastT3nProbeState = state;
    // Stateless API key has no ML-KEM session or hardware quote verification;
    // do not activate T3 execution without an attested session.
    return state;
  }
}
