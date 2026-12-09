import type {
  AuditEntry,
  CredentialBindingView,
  CredentialPolicy,
  KdfAlgorithm,
  ServiceKind,
} from "@agent-key-vault/client-vaultd-api";

export interface ActorContext {
  actorId: string;
  sessionId: string;
  tokenId?: string;
  scope: "admin" | "agent";
  issuedAtMs: number;
  expiresAtMs?: number;
  callerMetadata?: string;
}

export interface WrappedKeyBlob {
  ciphertextB64: string;
  nonceB64: string;
}

export interface KdfConfig {
  algorithm: KdfAlgorithm;
  saltB64: string;
  params: {
    platform?: string;
    account?: string;
    t?: number;
    m?: number;
    p?: number;
    dkLen?: number;
    N?: number;
    r?: number;
  };
}

export interface CredentialBindingV2 extends CredentialBindingView {
  profileId: string;
  boundAtMs: number;
  bindingRevision: number;
  materialRef?: string;
  placement?: "local-vault" | "remote-storage" | "t3-strict";
}

export interface SealedSecretRecord {
  id: string;
  name: string;
  service: ServiceKind;
  placeholder: string;
  last4: string;
  headerName: string;
  headerPrefix: string;
  ciphertextB64: string;
  nonceB64: string;
  version: number;
  policy: CredentialPolicy;
  createdAtMs: number;
  updatedAtMs: number;
  credentialBinding?: CredentialBindingV2;
  syncedToT3n?: boolean;
  t3nSecretVersion?: number;
}

export interface VaultEnvelopeV2 {
  version: 2;
  revision?: number;
  kdf: KdfConfig;
  wrappedDek: WrappedKeyBlob;
  secrets: SealedSecretRecord[];
  audit?: {
    signerPublicKeyJwk?: JsonWebKey;
    wrappedSigningPrivateKey?: WrappedKeyBlob;
    entries: AuditEntry[];
  };
}
