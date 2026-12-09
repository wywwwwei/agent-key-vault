import {
  ProfileSpiError,
  type ProfileHealth,
  type ProfileManifest,
  type ProfileProvider,
} from "@agent-key-vault/profile-spi";
import { ProfileRepository } from "./profileRepository";

export interface ProfileStateSnapshot {
  manifest: ProfileManifest;
  health: ProfileHealth;
  isDefault: boolean;
}

/**
 * Profiles control-plane registry: provider registration, readiness checks,
 * conformance gates, and default placement selection.
 */
export class ProfileRegistry {
  private readonly providers = new Map<string, ProfileProvider>();

  constructor(private readonly repository = new ProfileRepository()) {}

  register(provider: ProfileProvider): void {
    this.providers.set(provider.manifest.profileId, provider);
    this.repository.upsertDescriptor(provider.manifest);
  }

  get(profileId: string): ProfileProvider | undefined {
    return this.providers.get(profileId);
  }

  getDefaultProfileId(): string {
    return this.repository.getDefaultProfileId();
  }

  setDefaultProfileId(profileId: string): void {
    if (!this.providers.has(profileId)) {
      throw new ProfileSpiError(
        "PROFILE_UNAVAILABLE",
        profileId,
        `Cannot set default profile to unregistered profile "${profileId}"`
      );
    }
    this.repository.setDefaultProfileId(profileId);
  }

  listProviders(): ProfileProvider[] {
    return Array.from(this.providers.values());
  }

  async listProfileStates(): Promise<ProfileStateSnapshot[]> {
    const out: ProfileStateSnapshot[] = [];
    for (const provider of this.providers.values()) {
      const health = await provider.healthCheck();
      this.repository.updateHealth(provider.manifest.profileId, health);
      out.push({
        manifest: provider.manifest,
        health,
        isDefault: provider.manifest.profileId === this.repository.getDefaultProfileId(),
      });
    }
    return out;
  }

  async verifyProfileReady(profileId: string): Promise<ProfileHealth> {
    const provider = this.providers.get(profileId);
    if (!provider) {
      throw new ProfileSpiError(
        "PROFILE_UNAVAILABLE",
        profileId,
        `Profile "${profileId}" is not registered`
      );
    }
    const health = await provider.healthCheck();
    this.repository.updateHealth(profileId, health);
    if (!health.ready) {
      throw new ProfileSpiError(
        provider.manifest.requiresAttestation && !health.attested
          ? "PROFILE_NOT_ATTESTED"
          : "PROFILE_UNAVAILABLE",
        profileId,
        health.reason || `Profile "${profileId}" is not ready (${health.lifecycleState})`
      );
    }
    return health;
  }
}
