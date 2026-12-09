import { VaultLockedError } from "../domain/types";
import type { AuthorityKernel } from "../kernel/authorityKernel";
import type { LifecycleModule } from "../modules/lifecycle";
import type { MigrationModule } from "../modules/migration";
import type { ProfilesModule } from "../modules/profiles";

export interface MigrateCredentialWorkflowDeps {
  kernel: AuthorityKernel;
  lifecycle: LifecycleModule;
  profiles: ProfilesModule;
  migration: MigrationModule;
}

/**
 * Cross-module workflow orchestrating credential migration across placement Profiles:
 * Lifecycle -> MigrationLease -> Target Profile Readiness -> Material CAS Copy -> Binding Switch -> Audit.
 */
export async function migrateCredentialWorkflow(
  deps: MigrateCredentialWorkflowDeps,
  params: {
    requestId: string;
    credentialId: string;
    targetProfileId: string;
    actor?: string;
  }
) {
  return deps.kernel.executeCommand(
    {
      requestId: params.requestId,
      actorId: params.actor ?? "owner:admin",
      startedAtMs: Date.now(),
    },
    async () => {
      if (deps.lifecycle.isLocked()) {
        throw new VaultLockedError("Cannot migrate credential while Vault is locked.");
      }
      return deps.migration.migrateCredential({
        credentialId: params.credentialId,
        targetProfileId: params.targetProfileId,
        verifyTargetReady: async (pid) => {
          await deps.profiles.verifyProfileReady(pid);
        },
        actor: params.actor,
      });
    }
  );
}
