import { describe, expect, it } from "vitest";
import type { CredentialPolicy } from "@agent-key-vault/client-vaultd-api";
import { MemoryCiphertextCasStore } from "../packages/profiles/remote-storage/src/index";
import { createAuthorityRuntime } from "../packages/vaultd/src/bootstrap";
import { AuthorityKernel } from "../packages/vaultd/src/kernel/authorityKernel";
import {
  executeCredentialWorkflow,
  lockAuthorityWorkflow,
  migrateCredentialWorkflow,
} from "../packages/vaultd/src/workflows";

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

    expect(() => kernel.permits.consumeExecutionPermit(permit.permitId, 2)).toThrow(
      /revision mismatch/i
    );

    const permit2 = kernel.permits.issueExecutionPermit({
      requestId: "req-2",
      credentialId: "cred-1",
      bindingRevision: 1,
      profileId: "local-vault",
      actorId: "owner:admin",
    });
    const consumed = kernel.permits.consumeExecutionPermit(permit2.permitId, 1);
    expect(consumed.consumed).toBe(true);
    expect(() => kernel.permits.consumeExecutionPermit(permit2.permitId, 1)).toThrow(
      /already consumed/i
    );

    const rt = createAuthorityRuntime();
    await rt.lifecycle.initialize({ masterPassword: "KernelLockWorkflowPass#2026" });
    const permit3 = rt.kernel.permits.issueExecutionPermit({
      requestId: "req-3",
      credentialId: "cred-1",
      bindingRevision: 1,
      profileId: "local-vault",
      actorId: "owner:admin",
    });
    const lockRes = await lockAuthorityWorkflow({
      lifecycle: rt.lifecycle,
      audit: rt.audit,
      actor: "owner:admin",
    });
    expect(lockRes.locked).toBe(true);
    expect(lockRes.revokedPermits).toBeGreaterThanOrEqual(1);
    expect(() => rt.kernel.permits.consumeExecutionPermit(permit3.permitId, 1)).toThrow(
      /revoked/i
    );
  });

  it("migrates ciphertext envelope to remote-storage CAS, bumps bindingRevision, and rolls back staged material on CAS failure", async () => {
    const remoteCas = new MemoryCiphertextCasStore();
    const rt = createAuthorityRuntime({ remoteStorePort: remoteCas });
    await rt.lifecycle.initialize({ masterPassword: "MigrationCasWorkflowPass#2026" });

    rt.profiles.setDefaultProfileId("remote-storage");
    const createdDefault = await rt.credentials.addCredential({
      name: "New Remote Default",
      service: "github",
      secretValue: "ghp_default_remote_cas_1111",
      policy: POLICY,
    });
    expect(createdDefault.credentialBinding?.profileId).toBe("remote-storage");

    const localCred = await rt.credentials.addCredential({
      name: "Migrate Me",
      service: "github",
      secretValue: "ghp_migrate_secret_2222",
      policy: POLICY,
      profileId: "local-vault",
    });

    const migOut = await migrateCredentialWorkflow(
      {
        kernel: rt.kernel,
        lifecycle: rt.lifecycle,
        credentials: rt.credentials,
        profiles: rt.profiles,
        migration: rt.migration,
        audit: rt.audit,
      },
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

    const casRecord = await remoteCas.getEnvelope(localCred.id);
    expect(casRecord).not.toBeNull();
    expect(JSON.stringify(casRecord)).not.toContain("ghp_migrate_secret_2222");

    const execRes = await executeCredentialWorkflow(
      {
        kernel: rt.kernel,
        lifecycle: rt.lifecycle,
        credentials: rt.credentials,
        profiles: rt.profiles,
        execution: rt.execution,
      },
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

    remoteCas.setHealthy(false);
    await expect(
      migrateCredentialWorkflow(
        {
          kernel: rt.kernel,
          lifecycle: rt.lifecycle,
          credentials: rt.credentials,
          profiles: rt.profiles,
          migration: rt.migration,
          audit: rt.audit,
        },
        {
          requestId: "mig-fail",
          credentialId: createdDefault.id,
          targetProfileId: "remote-storage",
          actor: "owner:admin",
        }
      )
    ).rejects.toThrow();

    expect((await rt.audit.verifyChain()).valid).toBe(true);
  });
});
