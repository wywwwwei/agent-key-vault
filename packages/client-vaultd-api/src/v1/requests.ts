export interface VaultInitRequest {
  mode: "keychain" | "password";
  masterPassword?: string;
}

export interface VaultUnlockRequest {
  password?: string;
}

export interface AddCredentialRequest {
  name: string;
  service: "github" | "email" | "llm" | "slack" | "custom";
  secretValue: string;
  placeholder?: string;
  headerName?: string;
  headerPrefix?: string;
  profileId?: string;
}

export interface ProxyExecuteRequest {
  credentialId: string;
  actor?: string;
  stepTitle?: string;
  method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD";
  url: string;
  headers?: Record<string, string>;
  body?: string;
  followRedirects?: boolean;
  maxRedirects?: number;
  timeoutMs?: number;
  dryRun?: boolean;
  delegation?: {
    requestId: string;
    originAuthorityId: string;
    authorityChain: string[];
    hopCount: number;
    maxHops: number;
    delegationToken?: string;
  };
}

export interface MigrateCredentialRequest {
  credentialId: string;
  targetProfileId: string;
}
