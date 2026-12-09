import type {
  AddSecretInput,
  EnclaveVault,
  RedactedSecretView,
} from "../../application/enclaveVault";
import type { CredentialPolicy, ExecutionMode } from "../../domain/types";

export type { AddSecretInput, RedactedSecretView };

/**
 * Credentials capability owner: Redacted CRUD, Policy assignment, Binding descriptor & revisions.
 * Never returns plaintext secrets or activates providers directly.
 */
export class CredentialsModule {
  constructor(private readonly vault: EnclaveVault) {}

  listRedacted(): Promise<RedactedSecretView[]> {
    return this.vault.listSecrets();
  }

  getPlannerCapabilities() {
    return this.vault.getPlannerCapabilities();
  }

  getExecutionDescriptor(credentialId: string) {
    return this.vault.getCredentialExecutionDescriptor(credentialId);
  }

  addCredential(
    input: AddSecretInput,
    executionMode: ExecutionMode = "local-vault"
  ): Promise<RedactedSecretView> {
    return this.vault.addSecret(input, executionMode);
  }

  updatePolicy(
    credentialId: string,
    policy: CredentialPolicy,
    executionMode: ExecutionMode = "local-vault"
  ): Promise<RedactedSecretView> {
    return this.vault.updatePolicy(credentialId, policy, executionMode);
  }

  deleteCredential(
    credentialId: string,
    executionMode: ExecutionMode = "local-vault"
  ): Promise<void> {
    return this.vault.deleteSecret(credentialId, executionMode);
  }
}
