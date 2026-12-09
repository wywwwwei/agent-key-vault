import type { AuditModule } from "../modules/audit";
import type { LifecycleModule } from "../modules/lifecycle";

/**
 * Atomic lock workflow: zeroes DEK state, revokes all active unconsumed ExecutionPermits,
 * and appends an audited VAULT_LOCK mutation when previously unlocked.
 */
export async function lockAuthorityWorkflow(deps: {
  lifecycle: LifecycleModule;
  audit: AuditModule;
  actor?: string;
}): Promise<{ revokedPermits: number; locked: boolean }> {
  const wasLocked = deps.lifecycle.isLocked();
  const { revokedPermits } = deps.lifecycle.lock();

  if (!wasLocked) {
    try {
      await deps.audit.append({
        executionMode: "local-vault",
        actor: deps.actor || "owner:admin",
        credentialId: "vault-lifecycle",
        credentialName: "Authority Vault",
        placeholder: "{{vault.lifecycle}}",
        method: "VAULT_LOCK",
        targetUrl: "vault://authority/lock",
        egressHost: "local",
        verdict: "VAULT_MUTATION",
        policySummary: "Explicit lock + permit revocation",
        requestPayloadForDigest: {
          action: "VAULT_LOCK",
          revokedPermits,
        },
      });
    } catch {
      // Locking must remain guaranteed even if audit sink encounters transient I/O errors
    }
  }

  return { revokedPermits, locked: true };
}
