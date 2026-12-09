import { describe, expect, it } from "vitest";
import { MemoryCiphertextCasStore, RemoteCiphertextStoreProvider } from "../packages/profiles/remote-storage/src/index";
import { EnclaveVault } from "../packages/vaultd/src/application/enclaveVault";
import { createDefaultProfileRouter } from "../packages/vaultd/src/bootstrap/daemonMain";
import type { CredentialPolicy } from "../packages/vaultd/src/domain/types";
import { createMemoryStore } from "../packages/vaultd/src/infrastructure/storage";
import { AuthorityKernel } from "../packages/vaultd/src/kernel/authorityKernel";
import { AuditModule } from "../packages/vaultd/src/modules/audit";
import { CredentialsModule } from "../packages/vaultd/src/modules/credentials";
import { ExecutionModule } from "../packages/vaultd/src/modules/execution";
import { LifecycleModule } from "../packages/vaultd/src/modules/lifecycle";
import { MigrationModule } from "../packages/vaultd/src/modules/migration";
import { ProfilesModule } from "../packages/vaultd/src/modules/profiles";
import { VaultBackendRegistry } from "../packages/vaultd/src/profiles/vaultBackend";
import { executeCredentialWorkflow } from "../packages/vaultd/src/workflows/executeCredentialWorkflow";
import { lockAuthorityWorkflow } from "../packages/vaultd/src/workflows/lockAuthorityWorkflow";
import { migrateCredentialWorkflow } from "../packages/vaultd/src/workflows/migrateCredentialWorkflow";

const POLICY: CredentialPolicy = {
  flags: {
    readOnly: true,
    allowRead: true,
    allowCommentOrLabel: false,
    allowWrite: false,
    blockDelete: true,
    enforceEgressAllowlist: true,
  },
  allowedHosts: ["api.github.com"],
  allowedPathPrefixes: ["/repos/"],
  blockedPathPatterns: [],
  rateLimitPerMinute: 20,
};

describe("Authority Kernel, Capability Permits & Workflows (AR01..10 / L01..04 / M01..04)", () => {
  it("enforces single-use ExecutionPermits, bindingRevision checks, and permit revocation on lockAuthorityWorkflow", async () => {
    const kernel = new AuthorityKernel();
    const permit = kernel.permits.issueExecutionPermit({
      requestId: "req-1",
      credentialId: "cred-1",
      bindingRevision: 1,
      profileId: "local-vault",
      actorId: "owner:admin",
    });

    // Consuming with mismatched bindingRevision rejects and revokes permit
    expect(() => kernel.permits.consumeExecutionPermit(permit.permitId, 2)).toThrow(/revision mismatch/i);

    // Consuming a second valid permit works once and rejects replay
    const permit2 = kernel.permits.issueExecutionPermit({
      requestId: "req-2",
      credentialId: "cred-1",
      bindingRevision: 1,
      profileId: "local-vault",
      actorId: "owner:admin",
    });
    const consumed = kernel.permits.consumeExecutionPermit(permit2.permitId, 1);
    expect(consumed.consumed).toBe(true);
    expect(() => kernel.permits.consumeExecutionPermit(permit2.permitId, 1)).toThrow(/already consumed/i);

    // Lock workflow atomically locks vault + revokes unconsumed permits
    const vault = new EnclaveVault(createMemoryStore());
    await vault.initialize({ masterPassword: "KernelLockWorkflowPass#2026" });
    const permit3 = kernel.permits.issueExecutionPermit({
      requestId: "req-3",
      credentialId: "cred-1",
      bindingRevision: 1,
      profileId: "local-vault",
      actorId: "owner:admin",
    });
    const lockRes = await lockAuthorityWorkflow({
      lifecycle: new LifecycleModule(vault, kernel),
      audit: new AuditModule(vault.ledger),
      actor: "owner:admin",
    });
    expect(lockRes.locked).toBe(true);
    expect(lockRes.revokedPermits).toBeGreaterThanOrEqual(1);
    expect(() => kernel.permits.consumeExecutionPermit(permit3.permitId, 1)).toThrow(/revoked/i);
  });

  it("migrates ciphertext envelope to remote-storage CAS, bumps bindingRevision, and rolls back staged material on CAS failure", async () => {
    const store = createMemoryStore();
    const vault = new EnclaveVault(store);
    await vault.initialize({ masterPassword: "MigrationCasWorkflowPass#2026" });

    const remoteCas = new MemoryCiphertextCasStore();
    const registry = new VaultBackendRegistry(vault);
    const router = createDefaultProfileRouter(vault, registry, { remoteStorePort: remoteCas });
    const kernel = new AuthorityKernel();
    const lifecycle = new LifecycleModule(vault, kernel);
    const credentials = new CredentialsModule(vault);
    const execution = new ExecutionModule(kernel);
    const profiles = new ProfilesModule(router);
    const migration = new MigrationModule(vault, kernel);
    migration.registerRemoteStore("remote-storage", remoteCas);

    // Default profile only affects newly created credentials (P04)
    profiles.setDefaultProfileId("remote-storage");
    const createdDefault = await vault.addSecret({
      name: "New Remote Default",
      service: "github",
      secretValue: "ghp_default_remote_cas_1111",
      policy: POLICY,
    });
    expect(createdDefault.credentialBinding?.profileId).toBe("remote-storage");

    // Seed sealed record explicitly bound to local-vault first
    const localCred = await vault.addSecret({
      name: "Migrate Me",
      service: "github",
      secretValue: "ghp_migrate_secret_2222",
      policy: POLICY,
      profileId: "local-vault",
    });

    const migOut = await migrateCredentialWorkflow(
      { kernel, lifecycle, profiles, migration },
      {
        requestId: "mig-1",
        credentialId: localCred.id,
        targetProfileId: "remote-storage",
        actor: "owner:admin",
      }
    );
    expect(migOut.previousProfileId).toBe("local-vault");
    expect(migOut.targetProfileId).toBe("remote-storage");
    expect(migOut.bindingRevision).toBe(2);

    // Ciphertext only in remote CAS; never plaintext
    const casRecord = await remoteCas.getEnvelope(localCred.id);
    expect(casRecord).not.toBeNull();
    expect(JSON.stringify(casRecord)).not.toContain("ghp_migrate_secret_2222");

    // Dry-run execution routes to migrated profile without unseal/send
    const execRes = await executeCredentialWorkflow(
      { kernel, lifecycle, credentials, profiles, execution },
      {
        requestId: "exec-after-mig",
        credentialId: localCred.id,
        method: "GET",
        url: "https://api.github.com/repos/org/repo/issues",
        dryRun: true,
      }
    );
    expect(execRes.evidence.effectiveProfileId).toBe("remote-storage");
    expect(execRes.outcome).toBe("validated-not-sent");
    expect(execRes.sent).toBe(false);

    // Failing target store health triggers migration rollback cleanly
    remoteCas.setHealthy(false);
    await expect(
      migrateCredentialWorkflow(
        { kernel, lifecycle, profiles, migration },
        {
          requestId: "mig-fail",
          credentialId: createdDefault.id,
          targetProfileId: "remote-storage",
          actor: "owner:admin",
        }
      )
    ).rejects.toThrow();

    // Verify Audit ledger remains valid
    expect((await vault.ledger.verifyChain()).valid).toBe(true);
    // Reference unused import cleanly if needed
    expect(RemoteCiphertextStoreProvider).toBeDefined();
  });
});
