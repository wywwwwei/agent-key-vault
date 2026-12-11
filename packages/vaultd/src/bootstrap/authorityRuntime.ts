import type { HttpMethod } from "@agent-key-vault/client-vaultd-api";
import { MemoryCiphertextCasStore } from "@agent-key-vault/profile-remote-storage";
import type { VaultStorePort } from "@agent-key-vault/profile-spi";
import type { T3ConnectionManager } from "@agent-key-vault/profile-t3";
import type { InProcessCoreTransport } from "../gateway/coreTransport";
import type {
  AuthorityDatabase,
  DnsResolver,
  DurableAuthorityStore,
  KeychainProvider,
  PinnedFetch,
} from "../infrastructure";
import type { AuthorityKernel } from "../kernel/authorityKernel";
import type { AuditModule, AuditOutboxConsumer } from "../modules/audit";
import type { CredentialsModule } from "../modules/credentials";
import type { ExecutionModule } from "../modules/execution";
import type { IdentityModule } from "../modules/identity";
import type { LifecycleModule, VaultLifecycleOptions } from "../modules/lifecycle";
import type { MigrationModule } from "../modules/migration";
import type { PolicyRepository } from "../modules/policy";
import type { ProfilesModule } from "../modules/profiles";
import { createConfiguredAuthorityKernel } from "./createAuthorityKernel";
import { createAuthorityStores } from "./createAuthorityStore";
import { createAuthorityWorkflows } from "./createAuthorityWorkflows";
import { createCapabilityModules } from "./createCapabilityModules";
import { createCoreDispatcher } from "./createCoreDispatcher";
import { createProviderRegistry } from "./createProviderRegistry";

export interface AuthorityRuntimeOptions {
  database?: AuthorityDatabase;
  durableStore?: DurableAuthorityStore;
  keychain?: KeychainProvider;
  idleTimeoutMs?: number;
  argon2idParams?: VaultLifecycleOptions["argon2idParams"];
  scryptParams?: VaultLifecycleOptions["scryptParams"];
  dnsResolver?: DnsResolver;
  pinnedFetch?: PinnedFetch;
  remoteStorePort?: VaultStorePort;
  adminToken?: string;
  agentToken?: string;
  authorityId?: string;
  vaultFilePath?: string;
  allowPersistentRateLimit?: boolean;
  sandboxResponder?: (req: {
    method: HttpMethod;
    url: string;
    headers: Record<string, string>;
    body?: string;
  }) => Promise<{ status: number; body: string }>;
}

export interface AuthorityRuntime {
  readonly authorityId: string;
  readonly database: AuthorityDatabase;
  readonly durableStore: DurableAuthorityStore;
  readonly kernel: AuthorityKernel;
  readonly identity: IdentityModule;
  readonly lifecycle: LifecycleModule;
  readonly credentials: CredentialsModule;
  readonly policy: PolicyRepository;
  readonly execution: ExecutionModule;
  readonly audit: AuditModule;
  readonly auditOutboxConsumer?: AuditOutboxConsumer;
  readonly profiles: ProfilesModule;
  readonly migration: MigrationModule;
  readonly coreTransport: InProcessCoreTransport;
  readonly t3Manager: T3ConnectionManager;
}

/**
 * Slim Composition Root (`AO-P1-04`): wires Store -> Kernel -> Modules -> Providers -> Workflows -> Dispatcher.
 */
export function createAuthorityRuntime(options: AuthorityRuntimeOptions = {}): AuthorityRuntime {
  const authorityId = options.authorityId || `vaultd:${process.pid}`;
  const { database, durableStore } = createAuthorityStores({
    database: options.database,
    durableStore: options.durableStore,
    vaultFilePath: options.vaultFilePath,
  });
  const kernel = createConfiguredAuthorityKernel(durableStore);
  const remoteStore =
    options.remoteStorePort ??
    (process.env.AGENT_VAULT_REMOTE_STORAGE_MEMORY === "1"
      ? new MemoryCiphertextCasStore()
      : undefined);

  const modules = createCapabilityModules({
    database,
    kernel,
    adminToken: options.adminToken,
    agentToken: options.agentToken,
    keychain: options.keychain,
    idleTimeoutMs: options.idleTimeoutMs,
    argon2idParams: options.argon2idParams,
    scryptParams: options.scryptParams,
    allowPersistentRateLimit: options.allowPersistentRateLimit,
    remoteStore,
  });

  const profiles = createProviderRegistry({
    modules,
    remoteStore,
    dnsResolver: options.dnsResolver,
    pinnedFetch: options.pinnedFetch,
    sandboxResponder: options.sandboxResponder,
  });

  const workflows = createAuthorityWorkflows({
    kernel,
    modules,
    profiles,
  });

  const coreTransport = createCoreDispatcher({
    authorityId,
    vaultFilePath: options.vaultFilePath,
    modules,
    profiles,
    workflows,
  });

  return {
    authorityId,
    database,
    durableStore,
    kernel,
    identity: modules.identity,
    lifecycle: modules.lifecycle,
    credentials: modules.credentials,
    policy: modules.policy,
    execution: modules.execution,
    audit: modules.audit,
    auditOutboxConsumer: modules.auditOutboxConsumer,
    profiles,
    migration: modules.migration,
    coreTransport,
    t3Manager: modules.t3Manager,
  };
}
