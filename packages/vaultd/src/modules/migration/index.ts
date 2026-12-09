import type { VaultStorePort } from "@agent-key-vault/profile-spi";
import type { EnclaveVault } from "../../application/enclaveVault";
import type { AuthorityKernel } from "../../kernel/authorityKernel";

/**
 * Migration capability owner: Coordinated ciphertext material preparation/verification,
 * fenced binding transition, and deterministic rollback on failure.
 */
export class MigrationModule {
  constructor(
    private readonly vault: EnclaveVault,
    private readonly kernel?: AuthorityKernel,
    private readonly remoteStores: Map<string, VaultStorePort> = new Map()
  ) {}

  registerRemoteStore(profileId: string, storePort: VaultStorePort): void {
    this.remoteStores.set(profileId, storePort);
  }

  async migrateCredential(params: {
    credentialId: string;
    targetProfileId: string;
    verifyTargetReady: (profileId: string) => Promise<void>;
    actor?: string;
  }) {
    const desc = await this.vault.getCredentialExecutionDescriptor(params.credentialId);
    const previousProfileId = desc.credentialBinding?.profileId || "local-vault";
    const expectedBindingRevision = desc.credentialBinding?.bindingRevision ?? 1;
    const lease = this.kernel?.permits.issueMigrationLease({
      credentialId: params.credentialId,
      fromProfileId: previousProfileId,
      toProfileId: params.targetProfileId,
      expectedBindingRevision,
    });

    try {
      return await this.vault.migrateCredentialProfile({
        ...params,
        prepareMaterial: async ({ credentialId, toProfileId, sealedMaterial }) => {
          const targetStore = this.remoteStores.get(toProfileId);
          if (!targetStore) return;
          const saved = await targetStore.putEnvelope({
            credentialId,
            ciphertextB64: sealedMaterial.ciphertextB64,
            nonceB64: sealedMaterial.nonceB64,
            version: sealedMaterial.version,
            etag: `v${sealedMaterial.version}_${sealedMaterial.updatedAtMs}`,
            updatedAtMs: sealedMaterial.updatedAtMs,
          });
          const verified = await targetStore.getEnvelope(credentialId);
          if (!verified || verified.etag !== saved.etag) {
            throw new Error(`Remote ciphertext verification failed on ${toProfileId}`);
          }
        },
        rollbackMaterial: async ({ credentialId, toProfileId }) => {
          const targetStore = this.remoteStores.get(toProfileId);
          if (targetStore) {
            await targetStore.deleteEnvelope(credentialId);
          }
        },
      });
    } finally {
      if (lease && this.kernel) {
        this.kernel.permits.releaseMigrationLease(lease.leaseId);
      }
    }
  }
}
