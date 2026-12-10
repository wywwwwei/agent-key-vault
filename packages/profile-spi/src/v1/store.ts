export interface SealedCiphertextRecord {
  credentialId: string;
  ciphertextB64: string;
  nonceB64: string;
  version: number;
  etag: string;
  updatedAtMs: number;
}

/**
 * Full Remote Storage Envelope (`AO-P0-05`):
 * Stored in Remote Ciphertext CAS keyed by random opaque `objectId` (never Credential Name/Policy).
 * AEAD AAD binds `credentialId + version + storeId + objectId`.
 */
export interface RemoteEnvelopeV1 {
  formatVersion: 1;
  storeId: string;
  objectId: string;
  version: number;
  ciphertextB64: string;
  nonceB64: string;
  wrappedDek: {
    ciphertextB64: string;
    nonceB64: string;
  };
  algorithm: "AES-256-GCM";
  aadDigest: string;
  manifestSignature: string;
  etag: string;
  updatedAtMs: number;
}

/** Persistent encrypted envelope storage port (ciphertext + CAS etag ONLY; never KEK/plaintext) */
export interface VaultStorePort {
  getEnvelope(credentialId: string): Promise<SealedCiphertextRecord | null>;
  putEnvelope(record: SealedCiphertextRecord, expectedEtag?: string): Promise<SealedCiphertextRecord>;
  deleteEnvelope(credentialId: string): Promise<void>;
  getRemoteEnvelope?(objectId: string): Promise<RemoteEnvelopeV1 | null>;
  putRemoteEnvelope?(envelope: RemoteEnvelopeV1, expectedEtag?: string): Promise<RemoteEnvelopeV1>;
  deleteRemoteEnvelope?(objectId: string): Promise<void>;
  ping(): Promise<{ ok: boolean; latencyMs: number; reason?: string }>;
}
