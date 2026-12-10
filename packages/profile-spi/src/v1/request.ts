/**
 * Opaque credential reference passed across the Profile SPI boundary.
 * Never exposes raw DEK, KEK, master password, or general getSecret() APIs.
 */
export interface CredentialReference {
  credentialId: string;
  placeholder: string;
  headerName: string;
  headerPrefix: string;
  /** Material handle or sealed reference resolved strictly inside the bound Profile */
  materialHandle?: string;
  storageRef?: {
    providerId: string;
    storeId: string;
    objectId: string;
    version: number;
    etag: string;
  };
  materialRef?: {
    providerId: string;
    handle: string;
    version: number;
  };
  executionRef?: {
    providerId: string;
  };
}

export interface DelegationContext {
  requestId: string;
  originAuthorityId: string;
  authorityChain: string[];
  hopCount: number;
  maxHops: number;
  delegationToken?: string;
}

export interface ProfileActorContext {
  actorId: string;
  sessionId: string;
  tokenId?: string;
  scope: "admin" | "agent";
  issuedAtMs: number;
  expiresAtMs?: number;
  callerMetadata?: string;
}

export interface ProfileExecutionRequest {
  requestId: string;
  idempotencyKey?: string;
  credential: CredentialReference;
  method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD";
  url: string;
  headers?: Record<string, string>;
  body?: string;
  timeoutMs?: number;
  dryRun?: boolean;
  actorContext?: ProfileActorContext;
  delegation?: DelegationContext;
}
