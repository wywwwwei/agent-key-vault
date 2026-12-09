import {
  ProfileSpiError,
  type ExecutionOutcome,
  type ProfileCapabilities,
  type ProfileExecutionRequest,
  type ProfileExecutionResult,
  type ProfileHealth,
  type ProfileManifest,
  type ProfileProvider,
  type RetryDisposition,
} from "@agent-key-vault/profile-spi";

export * from "./t3nAdapter";

export interface T3ProfileBridge {
  isConnected: () => boolean;
  isAttested: () => boolean;
  getAttestationIdentity: () => string | undefined;
  executeRemoteTee: (req: ProfileExecutionRequest) => Promise<{
    status: number;
    body: string;
    headers?: Record<string, string>;
    outcome?: ExecutionOutcome;
    sent?: boolean;
    retryDisposition?: RetryDisposition;
  }>;
}

export class T3ProfileProvider implements ProfileProvider {
  readonly manifest: ProfileManifest = {
    profileId: "t3-cloud",
    kind: "t3",
    spiVersion: "1.0",
    displayName: "Terminal 3 TEE Enclave",
    requiresAttestation: true,
    supportsSubprocessIsolation: true,
  };

  private readonly bridge: T3ProfileBridge;

  constructor(bridge: T3ProfileBridge) {
    this.bridge = bridge;
  }

  getCapabilities(): ProfileCapabilities {
    return {
      supportsExecuteProxy: true,
      supportsMigration: false,
      supportsAttestation: true,
    };
  }

  async healthCheck(): Promise<ProfileHealth> {
    const connected = this.bridge.isConnected();
    const attested = this.bridge.isAttested();
    return {
      profileId: this.manifest.profileId,
      lifecycleState: attested ? "ACTIVATED" : connected ? "CONNECTED" : "DISCOVERED",
      ready: connected && attested,
      attested,
      reason:
        connected && attested
          ? undefined
          : "Terminal 3 session or hardware attestation is not verified (Fail Closed)",
      checkedAtMs: Date.now(),
    };
  }

  async execute(req: ProfileExecutionRequest): Promise<ProfileExecutionResult> {
    if (!this.bridge.isConnected() || !this.bridge.isAttested()) {
      throw new ProfileSpiError(
        "PROFILE_NOT_ATTESTED",
        this.manifest.profileId,
        "Terminal 3 profile is not connected & attested; refusing fallback to Local"
      );
    }
    const res = await this.bridge.executeRemoteTee(req);
    return {
      ...res,
      evidence: {
        effectiveProfileId: this.manifest.profileId,
        executionMode: "t3-hardware-tee",
        attested: true,
        attestationIdentity: this.bridge.getAttestationIdentity(),
        outcome: res.outcome,
        sent: res.sent,
        retryDisposition: res.retryDisposition,
      },
    };
  }
}
