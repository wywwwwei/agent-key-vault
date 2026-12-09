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

export interface LocalProfileTransport {
  executeLocal: (req: ProfileExecutionRequest) => Promise<{
    status: number;
    body: string;
    headers?: Record<string, string>;
    outcome?: ExecutionOutcome;
    sent?: boolean;
    retryDisposition?: RetryDisposition;
  }>;
  isUnlocked: () => boolean;
}

export class LocalProfileProvider implements ProfileProvider {
  readonly manifest: ProfileManifest = {
    profileId: "local-vault",
    kind: "local",
    spiVersion: "1.0",
    displayName: "Local Vault (Node.js Process)",
    requiresAttestation: false,
    supportsSubprocessIsolation: false,
  };

  private readonly transport: LocalProfileTransport;

  constructor(transport: LocalProfileTransport) {
    this.transport = transport;
  }

  getCapabilities(): ProfileCapabilities {
    return {
      supportsExecuteProxy: true,
      supportsMigration: true,
      supportsAttestation: false,
    };
  }

  async healthCheck(): Promise<ProfileHealth> {
    const unlocked = this.transport.isUnlocked();
    return {
      profileId: this.manifest.profileId,
      lifecycleState: unlocked ? "ACTIVATED" : "READY",
      ready: unlocked,
      attested: false,
      reason: unlocked ? undefined : "Local vault is locked",
      checkedAtMs: Date.now(),
    };
  }

  async execute(req: ProfileExecutionRequest): Promise<ProfileExecutionResult> {
    if (!this.transport.isUnlocked()) {
      throw new ProfileSpiError(
        "PROFILE_UNAVAILABLE",
        this.manifest.profileId,
        "Local profile vault is locked"
      );
    }
    const res = await this.transport.executeLocal(req);
    return {
      ...res,
      evidence: {
        effectiveProfileId: this.manifest.profileId,
        executionMode: "local-vault",
        attested: false,
        outcome: res.outcome,
        sent: res.sent,
        retryDisposition: res.retryDisposition,
      },
    };
  }
}
