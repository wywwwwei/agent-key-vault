import {
  ProfileSpiError,
  type ProfileExecutionRequest,
  type ProfileExecutionResult,
  type ProfileProvider,
} from "@agent-key-vault/profile-spi";
import type { SealedSecretRecord } from "../domain/types";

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
    return provider.execute(req);
  }
}
