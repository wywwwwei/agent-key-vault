import type { ProfileCapabilities, ProfileHealth } from "./capability";
import type { ProfileManifest } from "./manifest";

export type { AttestationPort } from "./attestation";
export type { KeyCustodyPort } from "./custody";
export type { ExecutionPort } from "./execution";
export type { CredentialMaterialPort } from "./material";
export type { MigrationPort } from "./migration";
export type { ProvisioningPort } from "./provisioning";
export type { RemoteEnvelopeV1, SealedCiphertextRecord, VaultStorePort } from "./store";

export interface OrthogonalProfileDescriptor {
  manifest: ProfileManifest;
  capabilities: ProfileCapabilities;
  health: ProfileHealth;
}
