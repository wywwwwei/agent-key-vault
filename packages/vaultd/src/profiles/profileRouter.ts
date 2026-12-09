import {
  ProfileSpiError,
  type ProfileExecutionRequest,
  type ProfileExecutionResult,
  type ProfileHealth,
  type ProfileManifest,
  type ProfileProvider,
} from "@agent-key-vault/profile-spi";
import type { SealedSecretRecord } from "../domain/types";

export interface ProfileStateSnapshot {
  manifest: ProfileManifest;
  health: ProfileHealth;
  isDefault: boolean;
}

/**
 * Resolves each credential's persistent `credentialBinding.profileId` to its
 * registered Profile SPI provider. Never falls back silently to Local.
 */
export class ProfileRouter {
  private readonly providers = new Map<string, ProfileProvider>();
  private defaultProfileId = "local-vault";

  register(provider: ProfileProvider): void {
    this.providers.set(provider.manifest.profileId, provider);
  }

  getDefaultProfileId(): string {
    return this.defaultProfileId;
  }

  setDefaultProfileId(profileId: string): void {
    if (!this.providers.has(profileId)) {
      throw new ProfileSpiError(
        "PROFILE_UNAVAILABLE",
        profileId,
        `Cannot set default profile to unregistered profile "${profileId}"`
      );
    }
    this.defaultProfileId = profileId;
  }

  listProfiles(): ProfileProvider[] {
    return Array.from(this.providers.values());
  }

  async listProfileStates(): Promise<ProfileStateSnapshot[]> {
    const out: ProfileStateSnapshot[] = [];
    for (const provider of this.providers.values()) {
      const health = await provider.healthCheck();
      out.push({
        manifest: provider.manifest,
        health,
        isDefault: provider.manifest.profileId === this.defaultProfileId,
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

  resolveForCredential(record: Pick<SealedSecretRecord, "id" | "credentialBinding">): ProfileProvider {
    const profileId = record.credentialBinding?.profileId || "local-vault";
    const provider = this.providers.get(profileId);
    if (!provider) {
      throw new ProfileSpiError(
        "PROFILE_UNAVAILABLE",
        profileId,
        `Bound profile "${profileId}" for credential "${record.id}" is not registered; refusing fallback`
      );
    }
    return provider;
  }

  async executeForCredential(
    record: Pick<SealedSecretRecord, "id" | "credentialBinding">,
    req: ProfileExecutionRequest
  ): Promise<ProfileExecutionResult> {
    const provider = this.resolveForCredential(record);
    if (req.delegation && req.delegation.hopCount > req.delegation.maxHops) {
      throw new ProfileSpiError(
        "DELEGATION_HOP_LIMIT",
        provider.manifest.profileId,
        `Delegation hop limit exceeded (${req.delegation.hopCount} > ${req.delegation.maxHops})`
      );
    }
    return provider.execute(req);
  }
}
