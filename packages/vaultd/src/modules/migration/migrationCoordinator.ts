import type { ExecutionMode } from "@agent-key-vault/client-vaultd-api";
import type { VaultStorePort } from "@agent-key-vault/profile-spi";
import type { AuthorityKernel } from "../../kernel/authorityKernel";
import type { SealedSecretRecord } from "../../infrastructure/vaultTypes";
import { MigrationRepository, type MigrationPlanRecord } from "./migrationRepository";

export interface MigrationAuditPort {
  append(params: {
    executionMode: ExecutionMode;
    actor: string;
    credentialId: string;
    credentialName: string;
    placeholder: string;
    method: string;
    targetUrl: string;
    egressHost: string;
    verdict: "VAULT_MUTATION" | "DENIED";
    phase?: "FAILED";
    denyReason?: string;
    policySummary: string;
    requestPayloadForDigest: unknown;
  }): Promise<unknown>;
}

export interface MigrateCredentialParams {
  credentialId: string;
  targetProfileId: string;
  actor?: string;
  getSealedRecord: (credentialId: string) => Promise<SealedSecretRecord>;
  summarizePolicy: (record: SealedSecretRecord) => string;
  verifyTargetReady: (profileId: string) => Promise<void>;
  commitBinding: (params: {
    credentialId: string;
    expectedRevision: number;
    nextProfileId: string;
    materialRef?: string;
  }) => Promise<unknown>;
  auditPort?: MigrationAuditPort;
}

export interface MigrateCredentialResult {
  migrationId: string;
  credentialId: string;
  previousProfileId: string;
  targetProfileId: string;
  bindingRevision: number;
  migratedAtMs: number;
}

/**
 * Migration Coordinator: orchestrates plan -> destination readiness ->
 * ciphertext-only remote CAS copy/verify -> fenced binding transition -> commit/rollback.
 */
export class MigrationCoordinator {
  constructor(
    private readonly repository: MigrationRepository = new MigrationRepository(),
    private readonly kernel?: AuthorityKernel,
    private readonly remoteStores: Map<string, VaultStorePort> = new Map()
  ) {}

  registerRemoteStore(profileId: string, storePort: VaultStorePort): void {
    this.remoteStores.set(profileId, storePort);
  }

  listPlans(): Promise<MigrationPlanRecord[]> {
    return this.repository.listPlans();
  }

  async migrateCredential(params: MigrateCredentialParams): Promise<MigrateCredentialResult> {
    const record = await params.getSealedRecord(params.credentialId);
    const previousProfileId = record.credentialBinding?.profileId || "local-vault";
    const expectedBindingRevision = record.credentialBinding?.bindingRevision ?? 1;
    const nextRevision = expectedBindingRevision + 1;
    const actor = params.actor || "owner:admin";
    const nowMs = Date.now();
    const migrationId = `mig_${nowMs.toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
    const policySummary = params.summarizePolicy(record);

    const lease = this.kernel?.permits.issueMigrationLease({
      credentialId: record.id,
      fromProfileId: previousProfileId,
      toProfileId: params.targetProfileId,
      expectedBindingRevision,
    });

    const plan: MigrationPlanRecord = {
      migrationId,
      credentialId: record.id,
      fromProfileId: previousProfileId,
      toProfileId: params.targetProfileId,
      expectedBindingRevision,
      targetBindingRevision: nextRevision,
      stage: "PLAN",
      createdAtMs: nowMs,
      updatedAtMs: nowMs,
    };
    await this.repository.upsertPlan(plan);

    await params.auditPort?.append({
      executionMode: "local-vault",
      actor,
      credentialId: record.id,
      credentialName: record.name,
      placeholder: record.placeholder,
      method: "MIGRATION_PLAN",
      targetUrl: `vault://migration/${record.id}/${previousProfileId}->${params.targetProfileId}`,
      egressHost: "local",
      verdict: "VAULT_MUTATION",
      policySummary,
      requestPayloadForDigest: {
        action: "MIGRATION_PLAN",
        migrationId,
        previousProfileId,
        targetProfileId: params.targetProfileId,
        expectedBindingRevision,
      },
    });

    let materialPrepared = false;
    let materialRef: string | undefined;
    const targetStore = this.remoteStores.get(params.targetProfileId);

    try {
      await params.verifyTargetReady(params.targetProfileId);
      await this.repository.upsertPlan({
        ...plan,
        stage: "DESTINATION_READY",
        updatedAtMs: Date.now(),
      });

      if (targetStore) {
        const saved = await targetStore.putEnvelope({
          credentialId: record.id,
          ciphertextB64: record.ciphertextB64,
          nonceB64: record.nonceB64,
          version: record.version,
          etag: `v${record.version}_${nowMs}`,
          updatedAtMs: nowMs,
        });
        materialPrepared = true;
        materialRef = saved.etag;
        await this.repository.upsertPlan({
          ...plan,
          stage: "MATERIAL_PREPARED",
          materialRef,
          updatedAtMs: Date.now(),
        });

        const verified = await targetStore.getEnvelope(record.id);
        if (!verified || verified.etag !== saved.etag) {
          throw new Error(`Remote ciphertext verification failed on ${params.targetProfileId}`);
        }
        await this.repository.upsertPlan({
          ...plan,
          stage: "VERIFIED",
          materialRef,
          updatedAtMs: Date.now(),
        });
      }

      await params.commitBinding({
        credentialId: record.id,
        expectedRevision: expectedBindingRevision,
        nextProfileId: params.targetProfileId,
        materialRef,
      });

      await this.repository.upsertPlan({
        ...plan,
        stage: "COMPLETED",
        materialRef,
        updatedAtMs: Date.now(),
      });

      await params.auditPort?.append({
        executionMode: "local-vault",
        actor,
        credentialId: record.id,
        credentialName: record.name,
        placeholder: record.placeholder,
        method: "MIGRATION_COMPLETED",
        targetUrl: `vault://migration/${record.id}/${params.targetProfileId}`,
        egressHost: "local",
        verdict: "VAULT_MUTATION",
        policySummary,
        requestPayloadForDigest: {
          action: "MIGRATION_COMPLETED",
          migrationId,
          previousProfileId,
          targetProfileId: params.targetProfileId,
          bindingRevision: nextRevision,
          materialPrepared,
        },
      });

      return {
        migrationId,
        credentialId: record.id,
        previousProfileId,
        targetProfileId: params.targetProfileId,
        bindingRevision: nextRevision,
        migratedAtMs: Date.now(),
      };
    } catch (err) {
      if (materialPrepared && targetStore) {
        try {
          await targetStore.deleteEnvelope(record.id);
        } catch {
          // preserve primary migration error
        }
      }
      await this.repository.upsertPlan({
        ...plan,
        stage: "ROLLED_BACK",
        materialRef,
        error: err instanceof Error ? err.message : String(err),
        updatedAtMs: Date.now(),
      });
      await params.auditPort?.append({
        executionMode: "local-vault",
        actor,
        credentialId: record.id,
        credentialName: record.name,
        placeholder: record.placeholder,
        method: "MIGRATION_ROLLED_BACK",
        targetUrl: `vault://migration/${record.id}/${previousProfileId}`,
        egressHost: "local",
        verdict: "DENIED",
        phase: "FAILED",
        denyReason: err instanceof Error ? err.message : String(err),
        policySummary,
        requestPayloadForDigest: {
          action: "MIGRATION_ROLLED_BACK",
          migrationId,
          previousProfileId,
          targetProfileId: params.targetProfileId,
        },
      });
      throw err;
    } finally {
      if (lease && this.kernel) {
        this.kernel.permits.releaseMigrationLease(lease.leaseId);
      }
    }
  }
}
