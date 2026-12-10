import type { VaultStorePort } from "@agent-key-vault/profile-spi";
import type { KeyValueStore } from "../../infrastructure/storage";
import type { AuthorityKernel } from "../../kernel/authorityKernel";
import {
  buildRemoteEnvelopeForMigration,
  MigrationCoordinator,
  type MigrateCredentialParams,
  type MigrateCredentialResult,
  type MigrationAuditPort,
} from "./migrationCoordinator";
import {
  MIGRATIONS_STORAGE_KEY,
  MigrationRepository,
  type MigrationPlanRecord,
  type MigrationStage,
} from "./migrationRepository";

export type {
  MigrateCredentialParams,
  MigrateCredentialResult,
  MigrationAuditPort,
  MigrationPlanRecord,
  MigrationStage,
};
export {
  buildRemoteEnvelopeForMigration,
  MigrationCoordinator,
  MigrationRepository,
  MIGRATIONS_STORAGE_KEY,
};

/**
 * Migration capability owner: Coordinated ciphertext material preparation/verification,
 * fenced binding transition, and deterministic rollback on failure.
 */
export class MigrationModule {
  readonly coordinator: MigrationCoordinator;

  constructor(
    storeOrRepo?: KeyValueStore | MigrationRepository,
    kernel?: AuthorityKernel,
    remoteStores: Map<string, VaultStorePort> = new Map()
  ) {
    const repo =
      storeOrRepo instanceof MigrationRepository
        ? storeOrRepo
        : new MigrationRepository(storeOrRepo);
    this.coordinator = new MigrationCoordinator(repo, kernel, remoteStores);
  }

  registerRemoteStore(profileId: string, storePort: VaultStorePort): void {
    this.coordinator.registerRemoteStore(profileId, storePort);
  }

  listPlans(): Promise<MigrationPlanRecord[]> {
    return this.coordinator.listPlans();
  }

  migrateCredential(params: MigrateCredentialParams): Promise<MigrateCredentialResult> {
    return this.coordinator.migrateCredential(params);
  }
}
