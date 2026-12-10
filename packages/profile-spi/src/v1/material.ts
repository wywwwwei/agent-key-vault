import type { SealedCiphertextRecord } from "./store";

/** Credential material lifecycle port — explicitly omits getSecret() */
export interface CredentialMaterialPort {
  provisionMaterial(params: {
    credentialId: string;
    sealedMaterial: Omit<SealedCiphertextRecord, "etag">;
  }): Promise<{ materialHandle: string; etag: string }>;
  verifyMaterial(credentialId: string): Promise<{ present: boolean; etag?: string }>;
  revokeMaterial(credentialId: string): Promise<void>;
}
