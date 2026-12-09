import * as http from "node:http";
import type { CredentialPolicy, EnclaveHttpRequest } from "@agent-key-vault/client-vaultd-api";
import { beforeEach, describe, expect, it } from "vitest";
import { createAuthorityRuntime } from "../packages/vaultd/src/bootstrap";
import {
  createNodePinnedFetch,
  type DnsResolver,
  MemoryKeychainProvider,
} from "../packages/vaultd/src/infrastructure";
import {
  checkHostnameSsrf,
  checkIpAddressSsrf,
  executeHttpProxy,
  type HttpProxyRequest,
} from "../packages/vaultd/src/modules/execution";
import {
  clearRateLimitWindow,
  evaluatePolicy,
  summarizePolicy,
} from "../packages/vaultd/src/modules/policy";

const FAST_ARGON = { t: 1, m: 1024, p: 1, dkLen: 32 };

function permissivePublicPolicy(allowedHosts: string[]): CredentialPolicy {
  return {
    flags: {
      readOnly: false,
      allowRead: true,
      allowCommentOrLabel: true,
      allowWrite: true,
      blockDelete: true,
      enforceEgressAllowlist: true,
    },
    allowedHosts,
    allowedPathPrefixes: ["/"],
    blockedPathPatterns: ["/delete"],
    rateLimitPerMinute: 100,
  };
}

async function createTestVault(dnsResolver?: DnsResolver) {
  const rt = createAuthorityRuntime({
    keychain: new MemoryKeychainProvider(true),
    argon2idParams: FAST_ARGON,
    dnsResolver,
  });
  await rt.lifecycle.initialize({ mode: "keychain" });
  return {
    ledger: rt.audit.underlyingLedger,
    addSecret: (input: Parameters<typeof rt.credentials.addCredential>[0]) =>
      rt.credentials.addCredential(input),
    executeWithEnclaveProxy: async (
      req: EnclaveHttpRequest & Partial<HttpProxyRequest>
    ) => {
      const record = await rt.credentials.getSealedRecordForAuthority(req.credentialId);
      return executeHttpProxy(
        {
          dekKey: rt.lifecycle.requireUnlockedDek(),
          record,
          audit: rt.audit,
          policy: { evaluate: evaluatePolicy, summarize: summarizePolicy },
          defaultDnsResolver: dnsResolver,
        },
        req
      );
    },
  };
}

describe("P0-03 SSRF, DNS & Redirect Protection", () => {
  beforeEach(() => {
    clearRateLimitWindow();
  });

  it("blocks IPv4 loopback, IPv6 loopback, RFC1918, link-local, ULA, CGNAT, and Cloud Metadata", () => {
    const blockedCases: Array<[string, string]> = [
      ["https://127.0.0.1/admin", "SSRF_LOOPBACK_IPV4"],
      ["http://127.0.0.1:8080/admin", "SSRF_LOOPBACK_IPV4"],
      ["https://localhost/admin", "SSRF_LOCALHOST_HOSTNAME"],
      ["https://[::1]/admin", "SSRF_LOOPBACK_IPV6"],
      ["https://[::ffff:127.0.0.1]/admin", "SSRF_LOOPBACK_IPV4"],
      ["https://[::ffff:7f00:1]/admin", "SSRF_LOOPBACK_IPV4"],
      ["https://10.0.0.1/internal", "SSRF_RFC1918_PRIVATE"],
      ["https://172.16.0.1/internal", "SSRF_RFC1918_PRIVATE"],
      ["https://172.31.255.254/internal", "SSRF_RFC1918_PRIVATE"],
      ["https://192.168.1.10/internal", "SSRF_RFC1918_PRIVATE"],
      ["https://169.254.1.1/link", "SSRF_LINK_LOCAL_IPV4"],
      ["https://[fe80::1]/link", "SSRF_LINK_LOCAL_IPV6"],
      ["https://[fc00::1]/ula", "SSRF_ULA_IPV6"],
      ["https://[fd12:3456:789a::1]/ula", "SSRF_ULA_IPV6"],
      ["https://100.64.0.1/cgnat", "SSRF_CGNAT_IPV4"],
      ["https://100.127.255.254/cgnat", "SSRF_CGNAT_IPV4"],
      ["http://169.254.169.254/latest/meta-data/", "SSRF_CLOUD_METADATA"],
      ["https://169.254.169.254/latest/meta-data/", "SSRF_CLOUD_METADATA"],
      ["https://[::ffff:169.254.169.254]/latest/meta-data/", "SSRF_CLOUD_METADATA"],
      ["https://[fd00:ec2::254]/latest/meta-data/", "SSRF_CLOUD_METADATA"],
      ["https://metadata.google.internal/computeMetadata/v1/", "SSRF_CLOUD_METADATA"],
      ["https://100.100.100.200/latest/meta-data/", "SSRF_CLOUD_METADATA"],
    ];

    for (const [url, expectedRule] of blockedCases) {
      const parsedHost = new URL(url).hostname;
      const policy = permissivePublicPolicy([parsedHost.replace(/^\[|\]$/g, ""), parsedHost]);
      const res = evaluatePolicy("cred_ssrf", policy, "GET", url);
      expect(res.allowed, `Expected ${url} to be blocked`).toBe(false);
      expect(res.ruleMatched, `Expected ${url} rule ${expectedRule}`).toBe(expectedRule);
    }

    // Cloud metadata remains unconditionally blocked even if allowPrivateNetwork=true
    const metaPolicy = permissivePublicPolicy(["169.254.169.254", "metadata.google.internal"]);
    expect(
      evaluatePolicy("cred_meta", metaPolicy, "GET", "https://169.254.169.254/latest/", Date.now(), {
        allowPrivateNetwork: true,
      }).allowed
    ).toBe(false);
    expect(
      evaluatePolicy(
        "cred_meta2",
        metaPolicy,
        "GET",
        "https://metadata.google.internal/computeMetadata/v1/",
        Date.now(),
        { allowPrivateNetwork: true }
      ).allowed
    ).toBe(false);

    // Public IPs remain allowed by IP check
    expect(checkIpAddressSsrf("93.184.216.34").allowed).toBe(true);
    expect(checkHostnameSsrf("api.github.com").allowed).toBe(true);
  });

  it("checks DNS-resolved IPs, fails closed on DNS errors, and logs DENIED audit entries", async () => {
    const privateDns: DnsResolver = async () => [{ address: "10.20.30.40", family: 4 }];
    const vault = await createTestVault(privateDns);
    const view = await vault.addSecret({
      name: "Public API",
      service: "custom",
      secretValue: "sk_live_secret_1234",
      policy: permissivePublicPolicy(["api.example.com"]),
    });

    let fetchCalled = false;
    const mockFetch: typeof fetch = async () => {
      fetchCalled = true;
      return new Response("ok");
    };

    const privateRes = await vault.executeWithEnclaveProxy({
      credentialId: view.id,
      actor: "agent:ssrf",
      stepTitle: "DNS resolves to RFC1918",
      method: "GET",
      url: "https://api.example.com/v1/data",
      fetchImpl: mockFetch,
    });

    expect(privateRes.allowed).toBe(false);
    expect(privateRes.statusCode).toBe(403);
    expect(privateRes.denyReason).toContain("10.20.30.40");
    expect(fetchCalled).toBe(false);

    // Fail closed when DNS throws or returns empty
    const failingDns: DnsResolver = async () => {
      throw new Error("ENOTFOUND");
    };
    const failRes = await vault.executeWithEnclaveProxy({
      credentialId: view.id,
      actor: "agent:ssrf",
      stepTitle: "DNS fail closed",
      method: "GET",
      url: "https://api.example.com/v1/data",
      dnsResolver: failingDns,
      fetchImpl: mockFetch,
    });

    expect(failRes.allowed).toBe(false);
    expect(failRes.statusCode).toBe(403);
    expect(failRes.denyReason).toContain("DNS Fail-Closed");
    expect(fetchCalled).toBe(false);

    const entries = await vault.ledger.getEntries();
    const deniedEntries = entries.filter((e) => e.verdict === "DENIED");
    expect(deniedEntries.length).toBe(2);
    expect((await vault.ledger.verifyChain()).valid).toBe(true);
  });

  it("prevents DNS Rebinding by resolving once and pinning the validated IP", async () => {
    let dnsCalls = 0;
    const rebindingDns: DnsResolver = async () => {
      dnsCalls += 1;
      if (dnsCalls === 1) {
        return [{ address: "93.184.216.34", family: 4 }];
      }
      // Second lookup would return loopback if re-queried!
      return [{ address: "127.0.0.1", family: 4 }];
    };

    const vault = await createTestVault(rebindingDns);
    const view = await vault.addSecret({
      name: "Rebind Target",
      service: "custom",
      secretValue: "tok_rebind_9999",
      policy: permissivePublicPolicy(["rebind.example.com"]),
    });

    let seenPinnedIp = "";
    let seenRedirectMode: RequestRedirect | undefined;
    const mockPinnedFetch: typeof fetch = async (_url, init) => {
      const pInit = init as RequestInit & { pinnedAddress?: { address: string } };
      seenPinnedIp = pInit.pinnedAddress?.address ?? "";
      seenRedirectMode = init?.redirect;
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    const res = await vault.executeWithEnclaveProxy({
      credentialId: view.id,
      actor: "agent:rebind",
      stepTitle: "Single-lookup IP pinned request",
      method: "GET",
      url: "https://rebind.example.com/v1/check",
      fetchImpl: mockPinnedFetch,
    });

    expect(res.allowed).toBe(true);
    expect(dnsCalls).toBe(1);
    expect(seenPinnedIp).toBe("93.184.216.34");
    expect(seenRedirectMode).toBe("manual");
  });

  it("disables automatic redirects by default and blocks open redirect, HTTPS downgrade, and max redirects", async () => {
    const publicDns: DnsResolver = async () => [{ address: "93.184.216.34", family: 4 }];
    const vault = await createTestVault(publicDns);
    const view = await vault.addSecret({
      name: "Redirect Target",
      service: "custom",
      secretValue: "tok_redir_secret_4455",
      policy: permissivePublicPolicy(["api.example.com", "cdn.example.com"]),
    });

    // 1. Default followRedirects=false blocks 302
    const redirect302Fetch: typeof fetch = async () =>
      new Response(null, {
        status: 302,
        headers: { Location: "https://cdn.example.com/v1/blob" },
      });

    const defaultRedirRes = await vault.executeWithEnclaveProxy({
      credentialId: view.id,
      actor: "agent:redir",
      stepTitle: "Default redirect disabled",
      method: "GET",
      url: "https://api.example.com/v1/start",
      fetchImpl: redirect302Fetch,
    });
    expect(defaultRedirRes.allowed).toBe(false);
    expect(defaultRedirRes.statusCode).toBe(403);
    expect(defaultRedirRes.denyReason).toContain("Automatic redirects are disabled");

    // 2. Open redirect to unauthorized host is blocked
    let secondHopCalled = false;
    const openRedirectFetch: typeof fetch = async (url) => {
      if (String(url).startsWith("https://api.example.com")) {
        return new Response(null, {
          status: 302,
          headers: { Location: "https://evil.attacker.dev/steal" },
        });
      }
      secondHopCalled = true;
      return new Response("stolen", { status: 200 });
    };

    const openRedirRes = await vault.executeWithEnclaveProxy({
      credentialId: view.id,
      actor: "agent:redir",
      stepTitle: "Open redirect blocked",
      method: "GET",
      url: "https://api.example.com/v1/start",
      followRedirects: true,
      fetchImpl: openRedirectFetch,
    });
    expect(openRedirRes.allowed).toBe(false);
    expect(openRedirRes.statusCode).toBe(403);
    expect(secondHopCalled).toBe(false);

    // 3. HTTPS -> HTTP downgrade is blocked
    const downgradeFetch: typeof fetch = async () =>
      new Response(null, {
        status: 301,
        headers: { Location: "http://api.example.com/v1/downgraded" },
      });

    const downgradeRes = await vault.executeWithEnclaveProxy({
      credentialId: view.id,
      actor: "agent:redir",
      stepTitle: "HTTPS downgrade blocked",
      method: "GET",
      url: "https://api.example.com/v1/start",
      followRedirects: true,
      fetchImpl: downgradeFetch,
    });
    expect(downgradeRes.allowed).toBe(false);
    expect(downgradeRes.statusCode).toBe(403);
    expect(downgradeRes.denyReason).toContain("HTTPS downgrade blocked");

    // 4. Max redirects exceeded is blocked
    const loopFetch: typeof fetch = async () =>
      new Response(null, {
        status: 302,
        headers: { Location: "https://api.example.com/v1/loop" },
      });

    const maxRedirRes = await vault.executeWithEnclaveProxy({
      credentialId: view.id,
      actor: "agent:redir",
      stepTitle: "Max redirects exceeded",
      method: "GET",
      url: "https://api.example.com/v1/start",
      followRedirects: true,
      maxRedirects: 2,
      fetchImpl: loopFetch,
    });
    expect(maxRedirRes.allowed).toBe(false);
    expect(maxRedirRes.statusCode).toBe(403);
    expect(maxRedirRes.denyReason).toContain("Redirect limit exceeded");
  });

  it("strips authentication headers on cross-origin redirects", async () => {
    const publicDns: DnsResolver = async () => [{ address: "93.184.216.34", family: 4 }];
    const vault = await createTestVault(publicDns);
    const secretValue = "ghp_CrossOriginSecret8877";
    const view = await vault.addSecret({
      name: "Cross Origin API",
      service: "custom",
      secretValue,
      policy: permissivePublicPolicy(["api.example.com", "cdn.example.com"]),
    });

    const hopHeaders: Array<Record<string, string>> = [];
    const crossOriginFetch: typeof fetch = async (url, init) => {
      const headersObj = { ...((init?.headers as Record<string, string>) ?? {}) };
      hopHeaders.push(headersObj);
      if (String(url).startsWith("https://api.example.com")) {
        return new Response(null, {
          status: 302,
          headers: { Location: "https://cdn.example.com/v1/artifact" },
        });
      }
      return new Response(JSON.stringify({ downloaded: true }), { status: 200 });
    };

    const res = await vault.executeWithEnclaveProxy({
      credentialId: view.id,
      actor: "agent:cross-origin",
      stepTitle: "Cross-origin redirect strips auth headers",
      method: "GET",
      url: "https://api.example.com/v1/download",
      headers: { Cookie: "session=secret", "X-Custom": "keep-me" },
      followRedirects: true,
      fetchImpl: crossOriginFetch,
    });

    expect(res.allowed).toBe(true);
    expect(hopHeaders.length).toBe(2);
    expect(hopHeaders[0].Authorization).toBe(`Bearer ${secretValue}`);
    expect(hopHeaders[0].Cookie).toBe("session=secret");
    // Second hop (cdn.example.com) must NOT receive Authorization or Cookie
    expect(hopHeaders[1].Authorization).toBeUndefined();
    expect(hopHeaders[1].Cookie).toBeUndefined();
    expect(hopHeaders[1]["X-Custom"]).toBe("keep-me");
  });

  it("enforces max request body, max response body, and request timeout with audit logs", async () => {
    const publicDns: DnsResolver = async () => [{ address: "93.184.216.34", family: 4 }];
    const vault = await createTestVault(publicDns);
    const view = await vault.addSecret({
      name: "Limits API",
      service: "custom",
      secretValue: "sk_limits_1122",
      policy: permissivePublicPolicy(["api.example.com"]),
    });

    // 1. Oversized request body rejected before fetch
    let fetchCalled = false;
    const reqTooLarge = await vault.executeWithEnclaveProxy({
      credentialId: view.id,
      actor: "agent:limits",
      stepTitle: "Oversized request body",
      method: "POST",
      url: "https://api.example.com/v1/upload",
      body: "a".repeat(200),
      maxRequestBodyBytes: 100,
      fetchImpl: async () => {
        fetchCalled = true;
        return new Response("ok");
      },
    });
    expect(reqTooLarge.allowed).toBe(false);
    expect(reqTooLarge.statusCode).toBe(413);
    expect(fetchCalled).toBe(false);

    // 2. Oversized streaming response body rejected
    const hugeStreamFetch: typeof fetch = async () => {
      const stream = new ReadableStream({
        start(controller) {
          controller.enqueue(new TextEncoder().encode("x".repeat(300)));
          controller.close();
        },
      });
      return new Response(stream, { status: 200 });
    };

    const respTooLarge = await vault.executeWithEnclaveProxy({
      credentialId: view.id,
      actor: "agent:limits",
      stepTitle: "Oversized response body",
      method: "GET",
      url: "https://api.example.com/v1/big",
      maxResponseBodyBytes: 100,
      fetchImpl: hugeStreamFetch,
    });
    expect(respTooLarge.allowed).toBe(false);
    expect(respTooLarge.statusCode).toBe(502);
    expect(respTooLarge.denyReason).toContain("exceeded maximum allowed");

    // 3. Request timeout rejected (504)
    const slowFetch: typeof fetch = async (_url, init) =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          const err = new Error("Aborted");
          err.name = "AbortError";
          reject(err);
        });
      });

    const timeoutRes = await vault.executeWithEnclaveProxy({
      credentialId: view.id,
      actor: "agent:limits",
      stepTitle: "Slow upstream timeout",
      method: "GET",
      url: "https://api.example.com/v1/slow",
      timeoutMs: 30,
      fetchImpl: slowFetch,
    });
    expect(timeoutRes.allowed).toBe(false);
    expect(timeoutRes.statusCode).toBe(504);
    expect(timeoutRes.denyReason).toContain("timed out");

    const entries = await vault.ledger.getEntries();
    const denied = entries.filter((e) => e.verdict === "DENIED");
    expect(denied.length).toBe(3);
    expect((await vault.ledger.verifyChain()).valid).toBe(true);
  });

  it("Node pinned transport enforces size limits and timeout on real sockets", async () => {
    const server = http.createServer((req, res) => {
      if (req.url === "/big") {
        res.writeHead(200, { "Content-Type": "text/plain" });
        res.end("Z".repeat(500));
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ host: req.headers.host, ok: true }));
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    if (!addr || typeof addr === "string") {
      server.close();
      throw new Error("Expected numeric port");
    }

    try {
      const pinnedFetch = createNodePinnedFetch();
      const okResp = await pinnedFetch(`http://example.test:${addr.port}/ok`, {
        pinnedAddress: { address: "127.0.0.1", family: 4 },
        timeoutMs: 2000,
        maxResponseBodyBytes: 1024,
      });
      expect(okResp.status).toBe(200);
      const data = (await okResp.json()) as { host: string; ok: boolean };
      expect(data.ok).toBe(true);
      expect(data.host).toBe(`example.test:${addr.port}`);

      await expect(
        pinnedFetch(`http://example.test:${addr.port}/big`, {
          pinnedAddress: { address: "127.0.0.1", family: 4 },
          timeoutMs: 2000,
          maxResponseBodyBytes: 100,
        })
      ).rejects.toThrow(/exceeds maximum allowed|exceeded maximum allowed/);
    } finally {
      server.close();
    }
  });
});
