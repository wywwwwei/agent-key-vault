import {
  ProfileSpiError,
  type ProfileExecutionRequest,
  type ProfileExecutionResult,
  type ProfileProvider,
} from "@agent-key-vault/profile-spi";
import type { SealedSecretRecord } from "../../infrastructure/vaultTypes";
import { ProfileRegistry, type ProfileStateSnapshot } from "./profileRegistry";

export type { ProfileStateSnapshot };

/**
 * Resolves each credential's persistent `credentialBinding.profileId` to its
 * registered Profile SPI provider. Never falls back silently to Local.
 */
export class ProfileRouter {
  constructor(private readonly registry = new ProfileRegistry()) {}

  register(provider: ProfileProvider): void {
    this.registry.register(provider);
  }

  async load(): Promise<void> {
    await this.registry.load();
  }

  getDefaultProfileId(): string {
    return this.registry.getDefaultProfileId();
  }

  setDefaultProfileId(profileId: string) {
    return this.registry.setDefaultProfileId(profileId);
  }

  listProfiles(): ProfileProvider[] {
    return this.registry.listProviders();
  }

  listProfileStates(): Promise<ProfileStateSnapshot[]> {
    return this.registry.listProfileStates();
  }

  verifyProfileReady(profileId: string) {
    return this.registry.verifyProfileReady(profileId);
  }

  resolveForCredential(
    record: Pick<SealedSecretRecord, "id" | "credentialBinding">
  ): ProfileProvider {
    const binding = record.credentialBinding;
    const profileId = binding?.executionRef?.providerId || binding?.profileId || "local-vault";
    if (binding?.executionRef && binding.profileId && binding.executionRef.providerId !== binding.profileId) {
      throw new ProfileSpiError(
        "PROFILE_UNAVAILABLE",
        profileId,
        `Credential "${record.id}" binding mismatch: executionRef (${binding.executionRef.providerId}) != profileId (${binding.profileId})`
      );
    }
    const provider = this.registry.get(profileId);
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
        `Delegation hopCount (${req.delegation.hopCount}) exceeds maxHops (${req.delegation.maxHops})`
      );
    }
    return provider.execute(req);
  }
}
