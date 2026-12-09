import { describe, expect, it } from "vitest";
import { EnclaveVault } from "../packages/vaultd/src/application/enclaveVault";
import { ResponseTooLargeError } from "../packages/vaultd/src/domain/ssrfGuard";
import type { CredentialPolicy } from "../packages/vaultd/src/domain/types";
import { createMemoryStore } from "../packages/vaultd/src/infrastructure/storage";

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
  rateLimitPerMinute: 30,
};

describe("Audit Single-Terminal State Machine & Recovery (U04)", () => {
  it("links every post-intent terminal (DENIED / FAILED / UNKNOWN) via intentSeq and prevents spurious UNKNOWN on recovery", async () => {
    const store = createMemoryStore();
    const vault = new EnclaveVault(store, {
      dnsResolver: async () => [{ address: "140.82.121.6", family: 4 }],
    });
    await vault.initialize({ masterPassword: "AuditStateMachinePass#2026" });

    const cred = await vault.addSecret({
      name: "GitHub Audit",
      service: "github",
      secretValue: "ghp_audit_state_machine_1234",
      policy: POLICY,
    });

    // 1. Redirect blocked -> post-intent DENIED
    const redirectRes = await vault.executeWithEnclaveProxy({
      credentialId: cred.id,
      actor: "agent:test",
      stepTitle: "Redirect blocked",
      method: "GET",
      url: "https://api.github.com/repos/a/b",
      fetchImpl: (async () =>
        new Response("", {
          status: 302,
          headers: { location: "https://evil.example.com/" },
        })) as unknown as typeof fetch,
    });
    expect(redirectRes.allowed).toBe(false);
    expect(redirectRes.statusCode).toBe(403);
    expect(redirectRes.outcome).toBe("denied");
    expect(redirectRes.sent).toBe(true);

    // 2. Upstream timeout -> post-intent UNKNOWN (504)
    const timeoutRes = await vault.executeWithEnclaveProxy({
      credentialId: cred.id,
      actor: "agent:test",
      stepTitle: "Timeout",
      method: "GET",
      url: "https://api.github.com/repos/a/b",
      timeoutMs: 50,
      fetchImpl: (async () => {
        const err = new Error("Request timed out");
        err.name = "TimeoutError";
        throw err;
      }) as unknown as typeof fetch,
    });
    expect(timeoutRes.allowed).toBe(false);
    expect(timeoutRes.statusCode).toBe(504);
    expect(timeoutRes.outcome).toBe("unknown");

    // 3. Response too large -> post-intent FAILED (502)
    const oversizedRes = await vault.executeWithEnclaveProxy({
      credentialId: cred.id,
      actor: "agent:test",
      stepTitle: "Oversized",
      method: "GET",
      url: "https://api.github.com/repos/a/b",
      fetchImpl: (async () => {
        throw new ResponseTooLargeError("Response exceeded 1MB");
      }) as unknown as typeof fetch,
    });
    expect(oversizedRes.allowed).toBe(false);
    expect(oversizedRes.statusCode).toBe(502);
    expect(oversizedRes.outcome).toBe("failed-after-send");

    // Every REQUEST_INTENT must have exactly one terminal with matching intentSeq
    const entries = await vault.ledger.getEntries();
    const intents = entries.filter((e) => e.phase === "REQUEST_INTENT");
    expect(intents).toHaveLength(3);
    for (const intent of intents) {
      const terminals = entries.filter(
        (e) =>
          e.intentSeq === intent.seq &&
          (e.phase === "COMPLETED" || e.phase === "DENIED" || e.phase === "FAILED" || e.phase === "UNKNOWN")
      );
      expect(terminals).toHaveLength(1);
    }

    // Recovery must produce ZERO additional UNKNOWN records
    const recovered = await vault.ledger.recoverDanglingIntents();
    expect(recovered).toHaveLength(0);
    expect((await vault.ledger.verifyChain()).valid).toBe(true);
  });

  it("recovers a genuine crash-dangling intent exactly once and ignores it on subsequent runs", async () => {
    const store = createMemoryStore();
    const vault = new EnclaveVault(store);
    await vault.initialize({ masterPassword: "CrashRecoveryIdempotent#2026" });

    const intent = await vault.ledger.append({
      executionMode: "local-vault",
      actor: "agent:worker",
      credentialId: "cred-1",
      credentialName: "Demo",
      placeholder: "{{vault.demo}}",
      method: "POST",
      targetUrl: "https://api.github.com/repos/a/b/issues",
      egressHost: "api.github.com",
      verdict: "ALLOWED",
      phase: "REQUEST_INTENT",
      policySummary: "read-only",
      requestPayloadForDigest: { step: "crash" },
    });

    const first = await vault.ledger.recoverDanglingIntents();
    expect(first).toHaveLength(1);
    expect(first[0].phase).toBe("UNKNOWN");
    expect(first[0].intentSeq).toBe(intent.seq);

    const second = await vault.ledger.recoverDanglingIntents();
    expect(second).toHaveLength(0);
  });
});
