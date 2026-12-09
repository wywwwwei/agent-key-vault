import type { ProfileExecutionRequest } from "./request";
import type { ProfileExecutionResult } from "./result";
import type { ProfileManifest } from "./manifest";
import type { ProfileCapabilities, ProfileHealth } from "./capability";

export interface SealedCiphertextRecord {
  credentialId: string;
  ciphertextB64: string;
  nonceB64: string;
  version: number;
  etag: string;
  updatedAtMs: number;
}

/** Persistent encrypted envelope storage port (ciphertext + CAS etag ONLY; never KEK/DEK/plaintext) */
export interface VaultStorePort {
  getEnvelope(credentialId: string): Promise<SealedCiphertextRecord | null>;
  putEnvelope(record: SealedCiphertextRecord, expectedEtag?: string): Promise<SealedCiphertextRecord>;
  deleteEnvelope(credentialId: string): Promise<void>;
  ping(): Promise<{ ok: boolean; latencyMs: number; reason?: string }>;
}

/** Opaque Key Custody port — exposes wrap/unwrap or signing handles, never raw export */
export interface KeyCustodyPort {
  getKeyHandle(): Promise<{ keyId: string; algorithm: string; hardwareBacked: boolean }>;
  isUnlocked(): boolean;
}

/** Credential material lifecycle port — explicitly omits getSecret() */
export interface CredentialMaterialPort {
  provisionMaterial(params: {
    credentialId: string;
    sealedMaterial: Omit<SealedCiphertextRecord, "etag">;
  }): Promise<{ materialHandle: string; etag: string }>;
  verifyMaterial(credentialId: string): Promise<{ present: boolean; etag?: string }>;
  revokeMaterial(credentialId: string): Promise<void>;
}

/** Outbound policy-checked execution port */
export interface ExecutionPort {
  execute(req: ProfileExecutionRequest): Promise<ProfileExecutionResult>;
}

/** Append-only audit storage port */
export interface AuditStorePort {
  appendRecord(record: Record<string, unknown>): Promise<{ seq: number; entryHash: string }>;
}

/** Hardware/TEE attestation verification port */
export interface AttestationPort {
  verifyAttestation(): Promise<{
    verified: boolean;
    identity?: string;
    summary?: string;
  }>;
}

/** Migration prepare / verify / commit / rollback port */
export interface MigrationPort {
  prepareMaterial(params: {
    credentialId: string;
    sealedMaterial: Omit<SealedCiphertextRecord, "etag">;
  }): Promise<{ stagedHandle: string }>;
  verifyStagedMaterial(credentialId: string): Promise<boolean>;
  rollbackStagedMaterial(credentialId: string): Promise<void>;
}

export interface OrthogonalProfileDescriptor {
  manifest: ProfileManifest;
  capabilities: ProfileCapabilities;
  health: ProfileHealth;
}
