import { describe, expect, it, beforeEach } from "vitest";
import { EnclaveVault } from "../src/core/enclaveVault";
import { clearRateLimitWindow, defaultPolicyForService } from "../src/core/policyEngine";
import { createMemoryStore } from "../src/core/storage";

describe("EnclaveVault", () => {
  beforeEach(() => {
    clearRateLimitWindow();
  });

  it("never exposes plaintext secret in listSecrets or getPlannerCapabilities", async () => {
    const vault = new EnclaveVault(createMemoryStore());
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

  it("injects secret inside enclave, scrubs echoed secrets from upstream response, and logs audit", async () => {
    const vault = new EnclaveVault(createMemoryStore());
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
      // Simulate a badly-behaved upstream echoing the Authorization token back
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
    // Planner trace never sees the real secret
    expect(res.trace.plannerPayload.headers.Authorization).toBe(`Bearer ${view.placeholder}`);
    // Response returned to AI has the echoed secret scrubbed
    expect(res.sanitizedBody).not.toContain(secret);
    expect(res.sanitizedBody).toContain("REDACTED_BY_VAULT");

    const auditVerify = await vault.ledger.verifyChain();
    expect(auditVerify.valid).toBe(true);
    expect(auditVerify.checkedCount).toBe(2); // 1 VAULT_SEAL + 1 ALLOWED
  });

  it("blocks DELETE and never invokes upstream fetch", async () => {
    const vault = new EnclaveVault(createMemoryStore());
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
  });
});
