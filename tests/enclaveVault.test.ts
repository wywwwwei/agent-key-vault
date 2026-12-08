import { describe, expect, it, beforeEach } from "vitest";
import { EnclaveVault } from "../packages/vaultd/src/application/enclaveVault";
import { MemoryKeychainProvider } from "../packages/vaultd/src/infrastructure/keychainTypes";
import { clearRateLimitWindow, defaultPolicyForService } from "../packages/vaultd/src/domain/policyEngine";
import { createMemoryStore } from "../packages/vaultd/src/infrastructure/storage";
import { VaultLockedError } from "../packages/vaultd/src/domain/types";

const FAST_ARGON = { t: 1, m: 1024, p: 1, dkLen: 32 };

describe("EnclaveVault", () => {
  beforeEach(() => {
    clearRateLimitWindow();
  });

  it("never exposes plaintext secret in listSecrets or getPlannerCapabilities", async () => {
    const vault = new EnclaveVault(createMemoryStore(), {
      keychain: new MemoryKeychainProvider(true),
      argon2idParams: FAST_ARGON,
    });
    await vault.initialize({ mode: "keychain" });

    const secret = "ghp_SuperSecretTokenValue1234567890";
    const view = await vault.addSecret({
      name: "Work GitHub",
      service: "github",
      secretValue: secret,
    });

    expect(view.last4).toBe("7890");
    expect(JSON.stringify(view)).not.toContain(secret);

    const list = await vault.listSecrets();
    expect(JSON.stringify(list)).not.toContain(secret);

    const caps = await vault.getPlannerCapabilities();
    expect(caps[0].placeholder).toBe("{{vault.work_github}}");
    expect(JSON.stringify(caps)).not.toContain(secret);
  });

  it("injects secret inside proxy, scrubs echoed secrets from upstream response, and logs audit", async () => {
    const vault = new EnclaveVault(createMemoryStore(), {
      keychain: new MemoryKeychainProvider(false),
      argon2idParams: FAST_ARGON,
    });
    await vault.initialize({ mode: "password", masterPassword: "correct-password-123" });

    const secret = "ghp_RealTokenSecret99887766";
    const view = await vault.addSecret({
      name: "GitHub Token",
      service: "github",
      secretValue: secret,
      policy: defaultPolicyForService("github"),
    });

    let seenAuthHeader = "";
    const mockFetch: typeof fetch = async (_url, init) => {
      const headers = init?.headers as Record<string, string>;
      seenAuthHeader = headers.Authorization;
      return new Response(
        JSON.stringify({ ok: true, echoedToken: secret }),
        { status: 200 }
      );
    };

    const res = await vault.executeWithEnclaveProxy({
      credentialId: view.id,
      actor: "agent:issue-triage",
      stepTitle: "Fetch issues",
      method: "GET",
      url: "https://api.github.com/repos/org/repo/issues",
      fetchImpl: mockFetch,
    });

    expect(res.allowed).toBe(true);
    expect(seenAuthHeader).toBe(`Bearer ${secret}`);
    expect(res.trace.plannerPayload.headers.Authorization).toBe(`Bearer ${view.placeholder}`);
    expect(res.sanitizedBody).not.toContain(secret);
    expect(res.sanitizedBody).toContain("REDACTED_BY_VAULT");

    const auditVerify = await vault.ledger.verifyChain();
    expect(auditVerify.valid).toBe(true);
    expect(auditVerify.checkedCount).toBe(5); // VAULT_INIT + VAULT_SEAL + REQUEST_INTENT + REQUEST_STARTED + COMPLETED
  });

  it("blocks DELETE and never invokes upstream fetch, and blocks execution when locked", async () => {
    const vault = new EnclaveVault(createMemoryStore(), {
      keychain: new MemoryKeychainProvider(true),
      argon2idParams: FAST_ARGON,
    });
    await vault.initialize({ mode: "keychain" });

    const view = await vault.addSecret({
      name: "GitHub Token",
      service: "github",
      secretValue: "ghp_RealTokenSecret99887766",
    });

    let fetchCalled = false;
    const mockFetch: typeof fetch = async () => {
      fetchCalled = true;
      return new Response("{}", { status: 200 });
    };

    const res = await vault.executeWithEnclaveProxy({
      credentialId: view.id,
      actor: "agent:rogue",
      stepTitle: "Attempt delete",
      method: "DELETE",
      url: "https://api.github.com/repos/org/repo/issues/1",
      fetchImpl: mockFetch,
    });

    expect(res.allowed).toBe(false);
    expect(res.statusCode).toBe(403);
    expect(fetchCalled).toBe(false);

    vault.lock();
    await expect(
      vault.executeWithEnclaveProxy({
        credentialId: view.id,
        actor: "agent:issue-triage",
        stepTitle: "Fetch while locked",
        method: "GET",
        url: "https://api.github.com/repos/org/repo/issues",
        fetchImpl: mockFetch,
      })
    ).rejects.toThrow(VaultLockedError);
  });
});
