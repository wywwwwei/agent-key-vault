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
}

export interface DelegationContext {
  requestId: string;
  originAuthorityId: string;
  authorityChain: string[];
  hopCount: number;
  maxHops: number;
  delegationToken?: string;
}

export interface ProfileExecutionRequest {
  requestId: string;
  credential: CredentialReference;
  method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD";
  url: string;
  headers?: Record<string, string>;
  body?: string;
  timeoutMs?: number;
  dryRun?: boolean;
  delegation?: DelegationContext;
}
