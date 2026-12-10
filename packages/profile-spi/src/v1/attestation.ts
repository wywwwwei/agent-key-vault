/** Hardware/TEE attestation verification port */
export interface AttestationPort {
  verifyAttestation(): Promise<{
    verified: boolean;
    identity?: string;
    summary?: string;
  }>;
}
