/** Dedicated T3/TEE provisioning port — ordinary ExecutionPort never accepts plaintext secrets */
export interface ProvisioningPort {
  openProvisioningChannel(params: { targetEndpoint: string; attestationIdentity: string }): Promise<{ channelId: string }>;
  provisionSecretMaterial(params: {
    channelId: string;
    credentialId: string;
    secretName: string;
    secretValue: string;
    allowedHosts: string[];
  }): Promise<{ materialHandle: string; version: number }>;
  verifyMaterialHandle(materialHandle: string): Promise<{ valid: boolean; version?: number }>;
  revokeMaterialHandle(materialHandle: string): Promise<void>;
}
