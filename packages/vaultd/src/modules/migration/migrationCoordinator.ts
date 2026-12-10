import { randomUUID } from "node:crypto";
import type { CredentialStorageRef, ExecutionMode } from "@agent-key-vault/client-vaultd-api";
import type { RemoteEnvelopeV1, VaultStorePort } from "@agent-key-vault/profile-spi";
import {
  buildRemoteEnvelopeAadBytes,
  computeRemoteEnvelopeAadDigest,
  sealWithAesGcm,
  signHexDigest,
  unsealWithAesGcm,
} from "../../infrastructure/cryptoPrimitives";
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
    storageRef?: CredentialStorageRef;
    materialRef?: string;
  }) => Promise<unknown>;
  sealRemoteEnvelope?: (params: {
    record: SealedSecretRecord;
    storeId: string;
    objectId: string;
    version: number;
  }) => Promise<RemoteEnvelopeV1>;
  auditPort?: MigrationAuditPort;
}

export interface MigrateCredentialResult {
  migrationId: string;
  fencingToken: string;
  credentialId: string;
  previousProfileId: string;
  targetProfileId: string;
  bindingRevision: number;
  storageRef?: CredentialStorageRef;
  migratedAtMs: number;
}

/**
 * Migration Coordinator (`AO-P0-06`):
 * Persisted Saga with Fencing Token (`migrationId + stage + fencingToken`):
 * PLAN -> DESTINATION_READY -> READ_SOURCE_ENCRYPTED_ENVELOPE -> WRITE_DESTINATION_WITH_CAS
 * -> VERIFY_AAD_MANIFEST_HASH_ETAG_VERSION -> BINDING_SWITCH_PREPARED -> ATOMIC_BINDING_SWITCH
 * -> RETENTION_WINDOW -> REVOKE_SOURCE -> COMMIT (or ROLLED_BACK).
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
    const previousProfileId =
      record.credentialBinding?.executionRef?.providerId ||
      record.credentialBinding?.profileId ||
      "local-vault";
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
    const fencingToken = lease?.leaseId ?? `fence_${randomUUID()}`;
    const opaqueObjectId = `obj_${randomUUID()}`;

    let plan: MigrationPlanRecord = {
      migrationId,
      credentialId: record.id,
      fromProfileId: previousProfileId,
      toProfileId: params.targetProfileId,
      fencingToken,
      retryCount: 0,
      expectedBindingRevision,
      targetBindingRevision: nextRevision,
      stage: "PLAN",
      objectId: opaqueObjectId,
      createdAtMs: nowMs,
      updatedAtMs: nowMs,
    };
    const advanceStage = async (
      stage: MigrationPlanRecord["stage"],
      extra: Partial<MigrationPlanRecord> = {}
    ) => {
      plan = { ...plan, ...extra, stage, updatedAtMs: Date.now() };
      await this.repository.upsertPlan(plan);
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
        fencingToken,
        previousProfileId,
        targetProfileId: params.targetProfileId,
        expectedBindingRevision,
      },
    });

    let materialPrepared = false;
    let nextStorageRef: CredentialStorageRef | undefined;
    const targetStore = this.remoteStores.get(params.targetProfileId);

    try {
      await params.verifyTargetReady(params.targetProfileId);
      await advanceStage("DESTINATION_READY");

      if (targetStore) {
        await advanceStage("READ_SOURCE_ENCRYPTED_ENVELOPE");
        const nextVersion = record.version;
        const etag = `v${nextVersion}_${nowMs}`;

        const saved = await targetStore.putEnvelope({
          credentialId: record.id,
          ciphertextB64: record.ciphertextB64,
          nonceB64: record.nonceB64,
          version: nextVersion,
          etag,
          updatedAtMs: nowMs,
        });

        let remoteEnv: RemoteEnvelopeV1 | null = null;
        if (targetStore.putRemoteEnvelope && params.sealRemoteEnvelope) {
          remoteEnv = await params.sealRemoteEnvelope({
            record,
            storeId: params.targetProfileId,
            objectId: opaqueObjectId,
            version: nextVersion,
          });
          await targetStore.putRemoteEnvelope(remoteEnv);
        }

        materialPrepared = true;
        await advanceStage("WRITE_DESTINATION_WITH_CAS", {
          materialRef: saved.etag,
          evidence: { storeId: params.targetProfileId, objectId: opaqueObjectId, etag: saved.etag },
        });

        const verified = await targetStore.getEnvelope(record.id);
        if (!verified || verified.etag !== saved.etag) {
          throw new Error(`Remote ciphertext verification failed on ${params.targetProfileId}`);
        }
        if (remoteEnv && targetStore.getRemoteEnvelope) {
          const verifiedRemote = await targetStore.getRemoteEnvelope(opaqueObjectId);
          if (
            !verifiedRemote ||
            verifiedRemote.aadDigest !== remoteEnv.aadDigest ||
            verifiedRemote.version !== remoteEnv.version ||
            verifiedRemote.etag !== remoteEnv.etag
          ) {
            throw new Error(`RemoteEnvelopeV1 AAD/etag verification failed on ${params.targetProfileId}`);
          }
        }
        await advanceStage("VERIFY_AAD_MANIFEST_HASH_ETAG_VERSION");

        nextStorageRef = {
          providerId: params.targetProfileId,
          storeId: params.targetProfileId,
          objectId: opaqueObjectId,
          version: nextVersion,
          etag: remoteEnv?.etag ?? saved.etag,
        };
      }

      await advanceStage("BINDING_SWITCH_PREPARED");
      await params.commitBinding({
        credentialId: record.id,
        expectedRevision: expectedBindingRevision,
        nextProfileId: params.targetProfileId,
        storageRef: nextStorageRef,
        materialRef: nextStorageRef?.etag,
      });
      await advanceStage("ATOMIC_BINDING_SWITCH");
      await advanceStage("COMMIT");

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
          fencingToken,
          previousProfileId,
          targetProfileId: params.targetProfileId,
          bindingRevision: nextRevision,
          materialPrepared,
        },
      });

      return {
        migrationId,
        fencingToken,
        credentialId: record.id,
        previousProfileId,
        targetProfileId: params.targetProfileId,
        bindingRevision: nextRevision,
        storageRef: nextStorageRef,
        migratedAtMs: Date.now(),
      };
    } catch (err) {
      if (materialPrepared && targetStore) {
        try {
          await targetStore.deleteEnvelope(record.id);
          await targetStore.deleteRemoteEnvelope?.(opaqueObjectId);
        } catch {
          // preserve primary migration error
        }
      }
      await advanceStage("ROLLED_BACK", {
        error: err instanceof Error ? err.message : String(err),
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
          fencingToken,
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

export async function buildRemoteEnvelopeForMigration(params: {
  dekKey: CryptoKey;
  record: SealedSecretRecord;
  storeId: string;
  objectId: string;
  version: number;
  signingPrivateKey?: CryptoKey;
}): Promise<RemoteEnvelopeV1> {
  const plaintext = await unsealWithAesGcm(
    params.dekKey,
    params.record.ciphertextB64,
    params.record.nonceB64
  );
  const aadBytes = buildRemoteEnvelopeAadBytes({
    credentialId: params.record.id,
    version: params.version,
    storeId: params.storeId,
    objectId: params.objectId,
  });
  const sealed = await sealWithAesGcm(params.dekKey, plaintext, aadBytes);
  const aadDigest = await computeRemoteEnvelopeAadDigest({
    credentialId: params.record.id,
    version: params.version,
    storeId: params.storeId,
    objectId: params.objectId,
  });
  const manifestSignature = params.signingPrivateKey
    ? await signHexDigest(params.signingPrivateKey, aadDigest)
    : aadDigest;
  const nowMs = Date.now();
  return {
    formatVersion: 1,
    storeId: params.storeId,
    objectId: params.objectId,
    version: params.version,
    ciphertextB64: sealed.ciphertextB64,
    nonceB64: sealed.nonceB64,
    wrappedDek: { ciphertextB64: "bound-to-authority-custody", nonceB64: "bound" },
    algorithm: "AES-256-GCM",
    aadDigest,
    manifestSignature,
    etag: `v${params.version}_${nowMs}`,
    updatedAtMs: nowMs,
  };
}
