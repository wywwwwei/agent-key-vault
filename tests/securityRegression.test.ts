import { describe, expect, it, beforeEach } from "vitest";
import { EnclaveVault } from "../packages/vaultd/src/application/enclaveVault";
import { MemoryKeychainProvider } from "../packages/vaultd/src/infrastructure/keychainTypes";
import { clearRateLimitWindow, defaultPolicyForService, evaluatePolicy } from "../packages/vaultd/src/domain/policyEngine";
import { createMemoryStore } from "../packages/vaultd/src/infrastructure/storage";
import { scrubResponseForAgent } from "../packages/vaultd/src/profiles/t3nAdapter";
import { CredentialPolicy } from "../packages/vaultd/src/domain/types";

const FAST_ARGON = { t: 1, m: 1024, p: 1, dkLen: 32 };

function makePolicy(allowedHosts: string[], allowedPathPrefixes: string[] = ["/"]): CredentialPolicy {
  return {
    flags: {
      readOnly: true,
      allowRead: true,
      allowCommentOrLabel: false,
      allowWrite: false,
      blockDelete: true,
      enforceEgressAllowlist: true,
    },
    allowedHosts,
    allowedPathPrefixes,
    blockedPathPatterns: ["/settings", "/keys", "/delete", "/admin"],
    rateLimitPerMinute: 100,
  };
}

describe("P0-06 Security Regression Suite", () => {
  beforeEach(() => {
    clearRateLimitWindow();
  });

  it("handles host case normalization and rejects spoofed/trailing-dot domains", () => {
    const policy = defaultPolicyForService("github");

    // Normal: uppercase host matches lowercase allowlist
    const ok = evaluatePolicy(
      "cred_case",
      policy,
      "GET",
      "https://API.GITHUB.COM/repos/org/repo/issues"
    );
    expect(ok.allowed).toBe(true);
    expect(ok.host).toBe("api.github.com");

    // Bypass: trailing dot FQDN on allowed host and on localhost
    const trailingDot = evaluatePolicy(
      "cred_case",
      policy,
      "GET",
      "https://api.github.com./repos/org/repo/issues"
    );
    expect(trailingDot.allowed).toBe(false);
    expect(trailingDot.ruleMatched).toBe("HOST_TRAILING_DOT_BLOCKED");

    const localhostTrailing = evaluatePolicy(
      "cred_case",
      makePolicy(["localhost", "localhost."]),
      "GET",
      "https://localhost./admin"
    );
    expect(localhostTrailing.allowed).toBe(false);
    expect(localhostTrailing.ruleMatched).toBe("SSRF_LOCALHOST_HOSTNAME");
  });

  it("normalizes Unicode/Punycode domains and blocks IDN homograph attacks", () => {
    // Normal: Unicode domain in allowlist matches Punycode request
    const idnPolicy = makePolicy(["münchen.de"], ["/v1/"]);
    const okIdn = evaluatePolicy("cred_idn", idnPolicy, "GET", "https://xn--mnchen-3ya.de/v1/info");
    expect(okIdn.allowed).toBe(true);

    // Bypass: Cyrillic 'а' (U+0430) in "аpi.github.com" -> xn--pi-8kc.github.com
    const ghPolicy = defaultPolicyForService("github");
    const homograph = evaluatePolicy(
      "cred_idn",
      ghPolicy,
      "GET",
      "https://аpi.github.com/repos/org/repo/issues"
    );
    expect(homograph.allowed).toBe(false);
    expect(homograph.ruleMatched).toBe("EGRESS_ALLOWLIST");
  });

  it("blocks URL encoding, double encoding, and path traversal normalization bypasses", () => {
    const ghPolicy = defaultPolicyForService("github");

    // Normal path
    expect(
      evaluatePolicy("cred_path", ghPolicy, "GET", "https://api.github.com/repos/org/repo/issues")
        .allowed
    ).toBe(true);

    // Bypass 1: raw dot-segment traversal into /settings
    const dotTraversal = evaluatePolicy(
      "cred_path",
      ghPolicy,
      "GET",
      "https://api.github.com/repos/org/repo/../../settings"
    );
    expect(dotTraversal.allowed).toBe(false);

    // Bypass 2: URL-encoded traversal %2e%2e (normalized by WHATWG URL into /settings)
    const singleEncoded = evaluatePolicy(
      "cred_path",
      ghPolicy,
      "GET",
      "https://api.github.com/repos/org/repo/%2e%2e/settings"
    );
    expect(singleEncoded.allowed).toBe(false);

    // Bypass 2b: URL-encoded slash %2f
    const encodedSlash = evaluatePolicy(
      "cred_path",
      ghPolicy,
      "GET",
      "https://api.github.com/repos/org/repo%2f..%2fsettings"
    );
    expect(encodedSlash.allowed).toBe(false);
    expect(encodedSlash.ruleMatched).toBe("PATH_ENCODING_BYPASS_BLOCKED");

    // Bypass 3: double-encoded traversal %252e%252e and encoded slash %252f
    const doubleEncoded = evaluatePolicy(
      "cred_path",
      ghPolicy,
      "GET",
      "https://api.github.com/repos/org/repo/%252e%252e%252fsettings"
    );
    expect(doubleEncoded.allowed).toBe(false);
    expect(doubleEncoded.ruleMatched).toBe("PATH_ENCODING_BYPASS_BLOCKED");

    // Bypass 4: null byte injection %00
    const nullByte = evaluatePolicy(
      "cred_path",
      ghPolicy,
      "GET",
      "https://api.github.com/repos/org/repo/issues%00.json"
    );
    expect(nullByte.allowed).toBe(false);
    expect(nullByte.ruleMatched).toBe("PATH_ENCODING_BYPASS_BLOCKED");
  });

  it("scrubs raw, JSON-escaped, URL-encoded, Base64, and chunked secrets as defense-in-depth", async () => {
    const secret = 'tok_slash/quote"amp&123456';
    const jsonEscaped = JSON.stringify(secret).slice(1, -1);
    const urlEncoded = encodeURIComponent(secret);
    const b64 = Buffer.from(secret, "utf8").toString("base64");

    // Direct scrubber checks
    const payload = JSON.stringify({
      raw: secret,
      escaped: jsonEscaped,
      url: urlEncoded,
      b64,
      safe: "hello-world",
    });
    const scrubbed = scrubResponseForAgent(payload, [secret]);
    expect(scrubbed).not.toContain(secret);
    expect(scrubbed).not.toContain(jsonEscaped);
    expect(scrubbed).not.toContain(urlEncoded);
    expect(scrubbed).not.toContain(b64);
    expect(scrubbed).toContain("hello-world");
    expect(scrubbed).toContain("REDACTED_BY_VAULT");

    // Chunked streaming response splitting the secret across two chunks
    const vault = new EnclaveVault(createMemoryStore(), {
      keychain: new MemoryKeychainProvider(true),
      argon2idParams: FAST_ARGON,
    });
    await vault.initialize({ mode: "keychain" });
    const view = await vault.addSecret({
      name: "Chunked Secret",
      service: "custom",
      secretValue: secret,
      policy: makePolicy(["api.example.com"], ["/v1/"]),
    });

    const half = Math.floor(secret.length / 2);
    const chunkedFetch: typeof fetch = async () => {
      const stream = new ReadableStream({
        start(controller) {
          controller.enqueue(new TextEncoder().encode(`prefix:${secret.slice(0, half)}`));
          controller.enqueue(new TextEncoder().encode(`${secret.slice(half)}:suffix`));
          controller.close();
        },
      });
      return new Response(stream, { status: 200 });
    };

    const res = await vault.executeWithEnclaveProxy({
      credentialId: view.id,
      actor: "agent:chunk-test",
      stepTitle: "Chunked response scrubbing",
      method: "GET",
      url: "https://api.example.com/v1/data",
      fetchImpl: chunkedFetch,
    });

    expect(res.allowed).toBe(true);
    expect(res.sanitizedBody).not.toContain(secret);
    expect(res.sanitizedBody).toContain("REDACTED_BY_VAULT");
  });
});
