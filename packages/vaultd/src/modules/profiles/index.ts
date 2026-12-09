import type {
  ProfileExecutionRequest,
  ProfileExecutionResult,
  ProfileHealth,
  ProfileProvider,
} from "@agent-key-vault/profile-spi";
import { ProfileRouter, type ProfileStateSnapshot } from "../../profiles/profileRouter";
import type { SealedSecretRecord } from "../../domain/types";

export type { ProfileStateSnapshot };
export { ProfileRouter };

/**
 * Profiles capability owner: Provider registration, readiness/attestation checks,
 * default profile for new credentials, and binding-driven execution routing.
 */
export class ProfilesModule {
  constructor(private readonly router = new ProfileRouter()) {}

  get underlyingRouter(): ProfileRouter {
    return this.router;
  }

  register(provider: ProfileProvider): void {
    this.router.register(provider);
  }

  listProfileStates(): Promise<ProfileStateSnapshot[]> {
    return this.router.listProfileStates();
  }

  getDefaultProfileId(): string {
    return this.router.getDefaultProfileId();
  }

  setDefaultProfileId(profileId: string): void {
    this.router.setDefaultProfileId(profileId);
  }

  verifyProfileReady(profileId: string): Promise<ProfileHealth> {
    return this.router.verifyProfileReady(profileId);
  }

  resolveForCredential(record: Pick<SealedSecretRecord, "id" | "credentialBinding">): ProfileProvider {
    return this.router.resolveForCredential(record);
  }

  executeForCredential(
    record: Pick<SealedSecretRecord, "id" | "credentialBinding">,
    req: ProfileExecutionRequest
  ): Promise<ProfileExecutionResult> {
    return this.router.executeForCredential(record, req);
  }
}
