import type { SealedCiphertextRecord } from "./store";

/** Migration prepare / verify / commit / rollback port */
export interface MigrationPort {
  prepareMaterial(params: {
    credentialId: string;
    sealedMaterial: Omit<SealedCiphertextRecord, "etag">;
  }): Promise<{ stagedHandle: string }>;
  verifyStagedMaterial(credentialId: string): Promise<boolean>;
  rollbackStagedMaterial(credentialId: string): Promise<void>;
}
