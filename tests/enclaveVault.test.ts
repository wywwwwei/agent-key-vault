import { beforeEach, describe, expect, it } from "vitest";
import { createAuthorityRuntime } from "../packages/vaultd/src/bootstrap";
import { MemoryKeychainProvider, VaultLockedError } from "../packages/vaultd/src/infrastructure";
import { executeHttpProxy } from "../packages/vaultd/src/modules/execution";
import {
  clearRateLimitWindow,
  defaultPolicyForService,
  evaluatePolicy,
  summarizePolicy,
} from "../packages/vaultd/src/modules/policy";
import { executeCredentialWorkflow } from "../packages/vaultd/src/workflows";

const FAST_ARGON = { t: 1, m: 1024, p: 1, dkLen: 32 };

describe("Credentials & Execution Capabilities (C01..C07)", () => {
  beforeEach(() => {
    clearRateLimitWindow();
  });

  it("never exposes plaintext secret in listRedacted or getPlannerCapabilities", async () => {
    const rt = createAuthorityRuntime({
      keychain: new MemoryKeychainProvider(true),
      argon2idParams: FAST_ARGON,
    });
    await rt.lifecycle.initialize({ mode: "keychain" });

    const secret = "ghp_SuperSecretTokenValue1234567890";
    const view = await rt.credentials.addCredential({
      name: "Work GitHub",
      service: "github",
      secretValue: secret,
    });

    expect(view.last4).toBe("7890");
    expect(JSON.stringify(view)).not.toContain(secret);

    const list = await rt.credentials.listRedacted();
    expect(JSON.stringify(list)).not.toContain(secret);

    const caps = await rt.credentials.getPlannerCapabilities();
    expect(caps[0].placeholder).toBe("{{vault.work_github}}");
    expect(JSON.stringify(caps)).not.toContain(secret);
  });

  it("injects secret inside proxy, scrubs echoed secrets from upstream response, and logs audit", async () => {
    let seenAuthHeader = "";
    const secret = "ghp_RealTokenSecret99887766";
    const mockFetch: typeof fetch = async (_url, init) => {
      const headers = init?.headers as Record<string, string>;
      seenAuthHeader = headers.Authorization;
      return new Response(
        JSON.stringify({ ok: true, echoedToken: secret }),
        { status: 200 }
      );
    };

    const rt = createAuthorityRuntime({
      keychain: new MemoryKeychainProvider(false),
      argon2idParams: FAST_ARGON,
      dnsResolver: async () => [{ address: "140.82.121.6", family: 4 }],
      pinnedFetch: mockFetch,
    });
    await rt.lifecycle.initialize({ mode: "password", masterPassword: "correct-password-123" });

    const view = await rt.credentials.addCredential({
      name: "GitHub Token",
      service: "github",
      secretValue: secret,
      policy: defaultPolicyForService("github"),
    });

    const record = await rt.credentials.getSealedRecordForAuthority(view.id);
    const res = await executeHttpProxy(
      {
        dekKey: rt.lifecycle.requireUnlockedDek(),
        record,
        audit: rt.audit,
        policy: { evaluate: evaluatePolicy, summarize: summarizePolicy },
        defaultDnsResolver: async () => [{ address: "140.82.121.6", family: 4 }],
        defaultPinnedFetch: mockFetch,
      },
      {
        credentialId: view.id,
        actor: "agent:issue-triage",
        stepTitle: "Fetch issues",
        method: "GET",
        url: "https://api.github.com/repos/org/repo/issues",
      }
    );

    expect(res.allowed).toBe(true);
    expect(seenAuthHeader).toBe(`Bearer ${secret}`);
    expect(res.trace.plannerPayload.headers.Authorization).toBe(`Bearer ${view.placeholder}`);
    expect(res.sanitizedBody).not.toContain(secret);
    expect(res.sanitizedBody).toContain("REDACTED_BY_VAULT");

    const auditVerify = await rt.audit.verifyChain();
    expect(auditVerify.valid).toBe(true);
    expect(auditVerify.checkedCount).toBe(5);
  });

  it("blocks DELETE and never invokes upstream fetch, and blocks execution when locked", async () => {
    let fetchCalled = false;
    const mockFetch: typeof fetch = async () => {
      fetchCalled = true;
      return new Response("{}", { status: 200 });
    };

    const rt = createAuthorityRuntime({
      keychain: new MemoryKeychainProvider(true),
      argon2idParams: FAST_ARGON,
      pinnedFetch: mockFetch,
    });
    await rt.lifecycle.initialize({ mode: "keychain" });

    const view = await rt.credentials.addCredential({
      name: "GitHub Token",
      service: "github",
      secretValue: "ghp_RealTokenSecret99887766",
    });

    const res = await executeCredentialWorkflow(
      {
        kernel: rt.kernel,
        lifecycle: rt.lifecycle,
        credentials: rt.credentials,
        profiles: rt.profiles,
        execution: rt.execution,
      },
      {
        requestId: "req-del-1",
        credentialId: view.id,
        method: "DELETE",
        url: "https://api.github.com/repos/org/repo/issues/1",
      }
    );

    expect(res.headers?.["x-akv-allowed"]).toBe("false");
    expect(res.status).toBe(403);
    expect(fetchCalled).toBe(false);

    rt.lifecycle.lock();
    await expect(
      executeCredentialWorkflow(
        {
          kernel: rt.kernel,
          lifecycle: rt.lifecycle,
          credentials: rt.credentials,
          profiles: rt.profiles,
          execution: rt.execution,
        },
        {
          requestId: "req-locked-1",
          credentialId: view.id,
          method: "GET",
          url: "https://api.github.com/repos/org/repo/issues",
        }
      )
    ).rejects.toThrow(VaultLockedError);
  });
});
