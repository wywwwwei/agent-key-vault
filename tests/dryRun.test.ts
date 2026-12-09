import { describe, expect, it, vi } from "vitest";
import type { CredentialPolicy } from "@agent-key-vault/client-vaultd-api";
import { createAuthorityRuntime } from "../packages/vaultd/src/bootstrap";
import { executeHttpProxy } from "../packages/vaultd/src/modules/execution";
import { evaluatePolicy, summarizePolicy } from "../packages/vaultd/src/modules/policy";

const STRICT_GITHUB_POLICY: CredentialPolicy = {
  flags: {
    readOnly: true,
    allowRead: true,
    allowCommentOrLabel: false,
    allowWrite: false,
    blockDelete: true,
    enforceEgressAllowlist: true,
  },
  allowedHosts: ["api.github.com"],
  allowedPathPrefixes: ["/repos/", "/user"],
  blockedPathPatterns: ["/admin"],
  rateLimitPerMinute: 10,
};

describe("Dry-Run Hard Gate (N08 / T04 / UI-P0-02)", () => {
  it("never unseals secrets, resolves DNS, or calls fetch/remoteExecutor when dryRun is true", async () => {
    const rt = createAuthorityRuntime();
    await rt.lifecycle.initialize({ masterPassword: "DryRunHardGatePassword#2026" });

    const created = await rt.credentials.addCredential({
      name: "GitHub RO",
      service: "github",
      secretValue: "ghp_real_never_unseal_on_dry_run_1234",
      policy: STRICT_GITHUB_POLICY,
    });

    const dekKey = rt.lifecycle.requireUnlockedDek();
    const record = await rt.credentials.getSealedRecordForAuthority(created.id);
    const corruptedRecord = {
      ...record,
      ciphertextB64: "!!!NOT_VALID_BASE64!!!",
      nonceB64: "!!!BAD_NONCE!!!",
    };

    const dnsSpy = vi.fn(async () => [{ address: "140.82.121.6", family: 4 as const }]);
    const fetchSpy = vi.fn(async () => new Response("upstream should not run", { status: 200 }));
    const remoteSpy = vi.fn(async () => ({ status: 200, body: "remote should not run" }));

    const result = await executeHttpProxy(
      {
        dekKey,
        record: corruptedRecord,
        audit: rt.audit,
        policy: { evaluate: evaluatePolicy, summarize: summarizePolicy },
        defaultDnsResolver: dnsSpy,
        defaultPinnedFetch: fetchSpy as unknown as typeof fetch,
      },
      {
        credentialId: created.id,
        actor: "owner:admin",
        stepTitle: "Validate Policy UI",
        method: "GET",
        url: "https://api.github.com/repos/org/repo/issues",
        dryRun: true,
        remoteExecutor: remoteSpy,
      }
    );

    expect(dnsSpy).not.toHaveBeenCalled();
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(remoteSpy).not.toHaveBeenCalled();

    expect(result.allowed).toBe(true);
    expect(result.statusCode).toBe(0);
    expect(result.outcome).toBe("validated-not-sent");
    expect(result.sent).toBe(false);
    expect(result.trace.simulatedUpstream).toBe(false);
    expect(result.trace.statusCode).toBe(0);

    const entries = (await rt.audit.queryAdminPage()).entries;
    expect(entries.length).toBeGreaterThanOrEqual(2);
    const last = entries[entries.length - 1];
    expect(last.phase).toBe("COMPLETED");
    expect(last.outcome).toBe("validated-not-sent");
    expect(last.sent).toBe(false);
    expect(last.statusCode).toBe(0);
    expect((await rt.audit.verifyChain()).valid).toBe(true);
  });

  it("still blocks disallowed host/method cleanly during dryRun without touching network", async () => {
    const rt = createAuthorityRuntime();
    await rt.lifecycle.initialize({ masterPassword: "DryRunPolicyDenyPass#2026" });

    const created = await rt.credentials.addCredential({
      name: "GitHub Deny",
      service: "github",
      secretValue: "ghp_blocked_dry_run_9999",
      policy: STRICT_GITHUB_POLICY,
    });

    const dnsSpy = vi.fn(async () => [{ address: "140.82.121.6", family: 4 as const }]);
    const fetchSpy = vi.fn(async () => new Response("nope", { status: 200 }));
    const dekKey = rt.lifecycle.requireUnlockedDek();
    const record = await rt.credentials.getSealedRecordForAuthority(created.id);

    const res = await executeHttpProxy(
      {
        dekKey,
        record,
        audit: rt.audit,
        policy: { evaluate: evaluatePolicy, summarize: summarizePolicy },
      },
      {
        credentialId: created.id,
        actor: "owner:admin",
        stepTitle: "DryRun Blocked",
        method: "DELETE",
        url: "https://api.github.com/repos/org/repo",
        dryRun: true,
        dnsResolver: dnsSpy,
        fetchImpl: fetchSpy as unknown as typeof fetch,
      }
    );

    expect(dnsSpy).not.toHaveBeenCalled();
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(res.allowed).toBe(false);
    expect(res.statusCode).toBe(403);
    expect(res.outcome).toBe("denied");
    expect(res.sent).toBe(false);
  });

  it("fails closed in T3 mode during dryRun when no remoteExecutor is present (no silent Local fallback)", async () => {
    const rt = createAuthorityRuntime();
    await rt.lifecycle.initialize({ masterPassword: "DryRunT3FailClosed#2026" });

    const created = await rt.credentials.addCredential({
      name: "T3 Key",
      service: "github",
      secretValue: "ghp_t3_fail_closed_1111",
      policy: STRICT_GITHUB_POLICY,
    });

    const fetchSpy = vi.fn(async () => new Response("local fallback forbidden", { status: 200 }));
    const dekKey = rt.lifecycle.requireUnlockedDek();
    const record = await rt.credentials.getSealedRecordForAuthority(created.id);

    const res = await executeHttpProxy(
      {
        dekKey,
        record,
        audit: rt.audit,
        policy: { evaluate: evaluatePolicy, summarize: summarizePolicy },
      },
      {
        credentialId: created.id,
        actor: "owner:admin",
        stepTitle: "T3 DryRun",
        method: "GET",
        url: "https://api.github.com/user",
        executionMode: "t3-hardware-tee",
        dryRun: true,
        fetchImpl: fetchSpy as unknown as typeof fetch,
      }
    );

    expect(fetchSpy).not.toHaveBeenCalled();
    expect(res.allowed).toBe(false);
    expect(res.statusCode).toBe(503);
    expect(res.trace.enclaveVerdict.ruleMatched).toBe("T3_SESSION_OR_EXECUTOR_MISSING");
  });
});
