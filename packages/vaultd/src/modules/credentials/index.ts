import type {
  AddSecretInput,
  CredentialPolicy,
  ExecutionMode,
  PlannerCapability,
  RedactedSecretView,
} from "@agent-key-vault/client-vaultd-api";
import type { SealedSecretRecord } from "../../infrastructure/vaultTypes";
import { CredentialRepository } from "./credentialRepository";
import {
  CredentialService,
  type CredentialAuditPort,
  type CredentialPolicyPort,
  type CredentialServiceDeps,
} from "./credentialService";

export type {
  AddSecretInput,
  CredentialAuditPort,
  CredentialPolicyPort,
  CredentialServiceDeps,
  PlannerCapability,
  RedactedSecretView,
};
export { CredentialRepository, CredentialService };

/**
 * Credentials capability owner: Redacted CRUD, Policy assignment, Binding descriptor & revisions.
 * Never returns plaintext secrets or activates providers directly.
 */
export class CredentialsModule {
  readonly service: CredentialService;

  constructor(depsOrService: CredentialService | CredentialServiceDeps) {
    this.service =
      depsOrService instanceof CredentialService
        ? depsOrService
        : new CredentialService(depsOrService);
  }

  setDefaultProfileIdResolver(resolver: () => string): void {
    this.service.setDefaultProfileIdResolver(resolver);
  }

  setTargetProfileReadinessVerifier(
    verifier: NonNullable<CredentialServiceDeps["verifyTargetProfileReady"]>
  ): void {
    this.service.setTargetProfileReadinessVerifier(verifier);
  }

  setPrepareRemoteStorageForCreate(
    preparer: NonNullable<CredentialServiceDeps["prepareRemoteStorageForCreate"]>
  ): void {
    this.service.setPrepareRemoteStorageForCreate(preparer);
  }

  unsealForVerifiedProvisioning(credentialId: string, dekKey: CryptoKey): Promise<string> {
    return this.service.unsealForVerifiedProvisioning(credentialId, dekKey);
  }

  provisionToRemoteIfConfigured(params: {
    credentialId: string;
    profileId: string;
    secretName: string;
    secretValue: string;
    allowedHosts: string[];
  }): Promise<{ synced: boolean; materialRef?: string }> {
    return this.service.provisionToRemoteIfConfigured(params);
  }

  listRedacted(): Promise<RedactedSecretView[]> {
    return this.service.listSecrets();
  }

  getPlannerCapabilities(): Promise<PlannerCapability[]> {
    return this.service.getPlannerCapabilities();
  }

  getExecutionDescriptor(credentialId: string) {
    return this.service.getExecutionDescriptor(credentialId);
  }

  getSealedRecordForAuthority(credentialId: string): Promise<SealedSecretRecord> {
    return this.service.getSealedRecordForAuthority(credentialId);
  }

  addCredential(
    input: AddSecretInput,
    executionMode: ExecutionMode = "local-vault"
  ): Promise<RedactedSecretView> {
    return this.service.addSecret(input, executionMode);
  }

  updatePolicy(
    credentialId: string,
    policy: CredentialPolicy,
    executionMode: ExecutionMode = "local-vault"
  ): Promise<RedactedSecretView> {
    return this.service.updatePolicy(credentialId, policy, executionMode);
  }

  deleteCredential(
    credentialId: string,
    executionMode: ExecutionMode = "local-vault"
  ): Promise<void> {
    return this.service.deleteSecret(credentialId, executionMode);
  }

  updateBindingFenced(params: {
    credentialId: string;
    expectedRevision: number;
    nextProfileId: string;
    storageRef?: import("@agent-key-vault/client-vaultd-api").CredentialStorageRef;
    materialRef?: string;
    syncedToT3n?: boolean;
  }): Promise<RedactedSecretView> {
    return this.service.updateBindingFenced(params);
  }
}
