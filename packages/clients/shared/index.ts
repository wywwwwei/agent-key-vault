export type {
  AuthoritativeVaultState,
  ClientApiErrorCode,
  ClientOperation,
  ClientResponseMeta,
  ClientTransportConfig,
  CredentialBindingDto,
  HealthResponse,
  MigrateCredentialRequest,
  MigrationOutcomeDto,
  ProxyExecuteRequest,
  TokenScope,
  VaultInitRequest,
  VaultUnlockRequest,
} from "@agent-key-vault/client-vaultd-api";
export { ClientApiError, hasScopePermission, SCOPE_PERMISSIONS } from "@agent-key-vault/client-vaultd-api";
export {
  probeRemoteIsolatedProxy,
  RemoteIsolatedProxyBackend,
  testRemoteIsolatedProxy,
} from "../../../src/core/remoteProxyBackend";
