import { VaultLockedError } from "../infrastructure/errors";
import type { AuthorityKernel } from "../kernel/authorityKernel";
import type { AuditModule } from "../modules/audit";
import type { CredentialsModule } from "../modules/credentials";
import type { LifecycleModule } from "../modules/lifecycle";
import {
  buildRemoteEnvelopeForMigration,
  type MigrationModule,
} from "../modules/migration";
import { summarizePolicy } from "../modules/policy";
import type { ProfilesModule } from "../modules/profiles";

export interface MigrateCredentialWorkflowDeps {
  kernel: AuthorityKernel;
  lifecycle: LifecycleModule;
  credentials: CredentialsModule;
  profiles: ProfilesModule;
  migration: MigrationModule;
  audit: AuditModule;
}

/**
 * Cross-module workflow orchestrating credential migration across placement Profiles:
 * Lifecycle -> Target Profile Readiness -> Material CAS Copy -> Fenced Binding Switch -> Audit -> Rollback.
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
        actor: params.actor,
        getSealedRecord: (id) => deps.credentials.getSealedRecordForAuthority(id),
        summarizePolicy: (rec) => summarizePolicy(rec.policy),
        verifyTargetReady: async (pid) => {
          await deps.profiles.verifyProfileReady(pid);
        },
        sealRemoteEnvelope: async ({ record, storeId, objectId, version }) => {
          const dekKey = deps.lifecycle.requireUnlockedDek();
          const signer = await deps.lifecycle.requireSigningIdentity();
          return buildRemoteEnvelopeForMigration({
            dekKey,
            record,
            storeId,
            objectId,
            version,
            signingPrivateKey: signer.privateKey,
          });
        },
        provisionT3Credential: async ({ record, targetProfileId }) => {
          const health = await deps.profiles.verifyProfileReady(targetProfileId);
          if (!health.attested) {
            throw new Error(
              `T3_ATTESTATION_REQUIRED: cannot migrate "${record.id}" to unattested T3 provider.`
            );
          }
          const dekKey = deps.lifecycle.requireUnlockedDek();
          const plain = await deps.credentials.unsealForVerifiedProvisioning(record.id, dekKey);
          const syncRes = await deps.credentials.provisionToRemoteIfConfigured({
            credentialId: record.id,
            profileId: targetProfileId,
            secretName: record.placeholder.replace(/[{}]/g, ""),
            secretValue: plain,
            allowedHosts: record.policy.allowedHosts,
          });
          if (!syncRes.synced || !syncRes.materialRef) {
            throw new Error(
              `T3_PROVISIONING_FAILED: T3 provider did not return a verified material handle.`
            );
          }
          return { materialHandle: syncRes.materialRef, attested: true };
        },
        commitBinding: (bindingParams) => deps.credentials.updateBindingFenced(bindingParams),
        auditPort: deps.audit,
      });
    }
  );
}
