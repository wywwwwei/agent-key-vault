import type { TokenScope } from "./scopes";

export interface AuthoritativeVaultState {
  initialized: boolean;
  locked: boolean;
  secretCount: number;
  defaultProfileId?: string;
}

export interface ClientResponseMeta {
  requestId: string;
  authorityId: string;
  sessionId: string;
  authoritativeState?: AuthoritativeVaultState;
}

export interface HealthResponse extends ClientResponseMeta {
  ok: true;
  service: string;
  role: TokenScope;
  initialized: boolean;
  locked: boolean;
}

export interface CredentialBindingDto {
  profileId: string;
  boundAtMs: number;
}

export interface MigrationOutcomeDto extends ClientResponseMeta {
  credentialId: string;
  previousProfileId: string;
  targetProfileId: string;
  migratedAtMs: number;
}
