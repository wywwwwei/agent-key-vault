import {
  ProfileSpiError,
  type ProfileCapabilities,
  type ProfileExecutionRequest,
  type ProfileExecutionResult,
  type ProfileHealth,
  type ProfileManifest,
  type ProfileProvider,
} from "@agent-key-vault/profile-spi";

export class TemplateProfileProvider implements ProfileProvider {
  readonly manifest: ProfileManifest = {
    profileId: "template-profile",
    kind: "third-party",
    spiVersion: "1.0",
    displayName: "Third-Party Profile Template",
    requiresAttestation: false,
    supportsSubprocessIsolation: true,
  };

  getCapabilities(): ProfileCapabilities {
    return {
      supportsExecuteProxy: true,
      supportsMigration: false,
      supportsAttestation: false,
    };
  }

  async healthCheck(): Promise<ProfileHealth> {
    return {
      profileId: this.manifest.profileId,
      lifecycleState: "DISCOVERED",
      ready: false,
      attested: false,
      reason: "Template profile not configured",
      checkedAtMs: Date.now(),
    };
  }

  async execute(_req: ProfileExecutionRequest): Promise<ProfileExecutionResult> {
    throw new ProfileSpiError(
      "PROFILE_UNAVAILABLE",
      this.manifest.profileId,
      "Template profile is a scaffold only"
    );
  }
}
