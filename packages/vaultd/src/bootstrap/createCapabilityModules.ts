import type { HttpMethod } from "@agent-key-vault/client-vaultd-api";
import type { VaultStorePort } from "@agent-key-vault/profile-spi";
import { syncSecretToT3nOrgVault, T3ConnectionManager } from "@agent-key-vault/profile-t3";
import {
  type AuthorityDatabase,
  type DnsResolver,
  type KeychainProvider,
  type PinnedFetch,
} from "../infrastructure";
import type { AuthorityKernel } from "../kernel/authorityKernel";
import { AuditModule, AuditOutboxConsumer } from "../modules/audit";
import { CredentialRepository, CredentialsModule } from "../modules/credentials";
import { ExecutionModule, type ExecutionPolicyPort } from "../modules/execution";
import { IdentityModule } from "../modules/identity";
import { LifecycleModule, type VaultLifecycleOptions } from "../modules/lifecycle";
import { MigrationModule, MigrationRepository } from "../modules/migration";
import { ProfileRepository } from "../modules/profiles";
import {
  defaultPolicyForService,
  evaluatePolicy,
  PolicyRepository,
  slugifyPlaceholder,
  summarizePolicy,
} from "../modules/policy";

export interface CapabilityModulesBundle {
  identity: IdentityModule;
  lifecycle: LifecycleModule;
  audit: AuditModule;
  auditOutboxConsumer?: AuditOutboxConsumer;
  policy: PolicyRepository;
  executionPolicyPort: ExecutionPolicyPort;
  credentials: CredentialsModule;
  execution: ExecutionModule;
  migration: MigrationModule;
  profileRepository: ProfileRepository;
  t3Manager: T3ConnectionManager;
}

export function createCapabilityModules(params: {
  database: AuthorityDatabase;
  kernel: AuthorityKernel;
  adminToken?: string;
  agentToken?: string;
  keychain?: KeychainProvider;
  idleTimeoutMs?: number;
  argon2idParams?: VaultLifecycleOptions["argon2idParams"];
  scryptParams?: VaultLifecycleOptions["scryptParams"];
  allowPersistentRateLimit?: boolean;
  remoteStore?: VaultStorePort;
  dnsResolver?: DnsResolver;
  pinnedFetch?: PinnedFetch;
  sandboxResponder?: (req: {
    method: HttpMethod;
    url: string;
    headers: Record<string, string>;
    body?: string;
  }) => Promise<{ status: number; body: string }>;
}): CapabilityModulesBundle {
  const { database, kernel } = params;

  const identity = IdentityModule.createPersistent(database.sessionStore);
  if (params.adminToken) {
    identity.tokenManager.registerBootstrapToken({
      token: params.adminToken,
      scope: "admin",
      label: "bootstrap-admin",
    });
  }
  if (params.agentToken) {
    identity.tokenManager.registerBootstrapToken({
      token: params.agentToken,
      scope: "agent",
      label: "bootstrap-agent",
    });
  }

  const lifecycle = LifecycleModule.create(
    database.envelopeStore,
    {
      keychain: params.keychain,
      idleTimeoutMs: params.idleTimeoutMs,
      argon2idParams: params.argon2idParams,
      scryptParams: params.scryptParams,
      withTransaction: (fn) => database.withTransaction(fn),
      onLockChange: (locked) => {
        if (locked) {
          kernel.permits.revokeAllForVaultLock();
        }
      },
    },
    kernel
  );

  const audit = AuditModule.createWithVaultSigner({
    auditStore: database.auditStore,
    getSignerIdentity: () => lifecycle.requireSigningIdentity(),
    fallbackLegacyEntries: () => lifecycle.service.readLegacyAuditEntries(),
  });

  lifecycle.service.setOnMutationAudit(async (event) => {
    await audit.append({
      executionMode: "local-vault",
      actor: "user:vault-owner",
      credentialId: "vault",
      credentialName: "Vault Envelope",
      placeholder: "n/a",
      method: event.method,
      targetUrl: event.targetUrl,
      egressHost: "local",
      verdict: "VAULT_MUTATION",
      policySummary: event.policySummary,
      requestPayloadForDigest: event.requestPayloadForDigest,
    });
  });

  const policy = new PolicyRepository(
    params.allowPersistentRateLimit === false ? undefined : database.rateLimitStore
  );
  const executionPolicyPort: ExecutionPolicyPort = {
    evaluate: evaluatePolicy,
    summarize: summarizePolicy,
    consumeRateLimit: (credId, limit, nowMs) =>
      policy.rateLimitStore.consume(credId, limit, nowMs),
  };

  const t3Manager = new T3ConnectionManager();
  const credentials = new CredentialsModule({
    repository: new CredentialRepository(
      database.envelopeStore,
      (fn) => database.withTransaction(fn),
      () => kernel.getActiveTransaction()
    ),
    requireUnlockedDek: () => lifecycle.requireUnlockedDek(),
    policyPort: {
      defaultForService: defaultPolicyForService,
      summarize: summarizePolicy,
      slugifyPlaceholder,
    },
    auditPort: audit,
    syncRemoteMaterial: async ({ secretName, secretValue, allowedHosts }) => {
      const state = t3Manager.getState();
      if (!state.connected) {
        return { synced: false };
      }
      const res = await syncSecretToT3nOrgVault({
        secretName,
        secretValue,
        allowedHosts,
      });
      return {
        synced: res.synced,
        materialRef: res.synced ? `t3://${secretName}` : undefined,
      };
    },
  });

  const execution = new ExecutionModule(kernel);
  const migration = new MigrationModule(
    new MigrationRepository(database.migrationStore, () => kernel.getActiveTransaction()),
    kernel
  );
  if (params.remoteStore) {
    migration.registerRemoteStore("remote-storage", params.remoteStore);
  }
  const profileRepository = new ProfileRepository(
    database.envelopeStore,
    () => kernel.getActiveTransaction()
  );
  const auditOutboxConsumer = kernel.durableStore
    ? new AuditOutboxConsumer(audit.underlyingLedger, kernel.durableStore)
    : undefined;

  return {
    identity,
    lifecycle,
    audit,
    auditOutboxConsumer,
    policy,
    executionPolicyPort,
    credentials,
    execution,
    migration,
    profileRepository,
    t3Manager,
  };
}
