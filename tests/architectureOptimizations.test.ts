import { describe, expect, it, beforeEach } from "vitest";
import { AuditLedger } from "../packages/vaultd/src/domain/auditLedger";
import { EnclaveVault } from "../packages/vaultd/src/application/enclaveVault";
import { MemoryKeychainProvider } from "../packages/vaultd/src/infrastructure/keychainTypes";
import {
  createNodeKeychainProvider,
  LinuxSecretServiceProvider,
  MacOsKeychainProvider,
  WindowsCredentialManagerProvider,
} from "../packages/vaultd/src/infrastructure/nodeKeychain";
import { clearRateLimitWindow, PersistentRateLimitStore } from "../packages/vaultd/src/domain/policyEngine";
import { createMemoryStore, KeyValueStore } from "../packages/vaultd/src/infrastructure/storage";
import { VaultVersionConflictError } from "../packages/vaultd/src/domain/types";
import { T3CloudEnclaveBackend } from "../packages/vaultd/src/profiles/vaultBackend";

const FAST_ARGON = { t: 1, m: 1024, p: 1, dkLen: 32 };

describe("Architecture Optimizations & Platform Abstractions", () => {
  beforeEach(() => {
    clearRateLimitWindow();
  });

  it("executes T3CloudEnclaveBackend proxy calls through remoteExecutor without local unsealing", async () => {
    const store = createMemoryStore();
    const vault = new EnclaveVault(store, {
      keychain: new MemoryKeychainProvider(true),
      argon2idParams: FAST_ARGON,
    });
    await vault.initialize({ mode: "keychain" });
    const secretValue = "ghp_RemoteTeeOnlySecret9988";
    const secret = await vault.addSecret({
      name: "Remote GitHub",
      service: "github",
      secretValue,
    });

    let remoteCalledWithPlaceholder = "";
    const backend = new T3CloudEnclaveBackend(
      vault,
      {
        connected: true,
        environment: "testnet",
        nodeUrl: "https://testnet.t3n.network",
        did: "did:t3n:tee-node",
        attestationVerified: true,
      },
      {
        remoteExecutor: async (input) => {
          remoteCalledWithPlaceholder = input.headers.Authorization;
          return {
            status: 200,
            body: JSON.stringify({ ok: true, remoteTee: true }),
            remoteAttested: true,
          };
        },
      }
    );

    const res = await backend.executeProxy({
      credentialId: secret.id,
      actor: "agent:remote-tee",
      stepTitle: "Remote TEE proxy execution",
      method: "GET",
      url: "https://api.github.com/repos/org/repo/issues",
    });

    expect(res.allowed).toBe(true);
    expect(res.statusCode).toBe(200);
    // Remote TEE receives ONLY placeholder, never locally unsealed secret
    expect(remoteCalledWithPlaceholder).toBe(`Bearer ${secret.placeholder}`);
    expect(remoteCalledWithPlaceholder).not.toContain(secretValue);
    expect(JSON.parse(res.sanitizedBody)).toEqual({ ok: true, remoteTee: true });
  });

  it("persists rate-limit windows across vault restarts via PersistentRateLimitStore", async () => {
    const vaultStore = createMemoryStore();
    const rateStore = createMemoryStore();
    const keychain = new MemoryKeychainProvider(true);

    const vault1 = new EnclaveVault(vaultStore, {
      keychain,
      argon2idParams: FAST_ARGON,
      rateLimitStore: new PersistentRateLimitStore(rateStore),
    });
    await vault1.initialize({ mode: "keychain" });
    const cred = await vault1.addSecret({
      name: "Rate Limited API",
      service: "custom",
      secretValue: "sk_rate_1234",
      policy: {
        flags: {
          readOnly: true,
          allowRead: true,
          allowCommentOrLabel: false,
          allowWrite: false,
          blockDelete: true,
          enforceEgressAllowlist: true,
        },
        allowedHosts: ["api.example.com"],
        allowedPathPrefixes: ["/v1/"],
        blockedPathPatterns: [],
        rateLimitPerMinute: 1,
      },
    });

    const okFetch: typeof fetch = async () => new Response("ok", { status: 200 });
    const first = await vault1.executeWithEnclaveProxy({
      credentialId: cred.id,
      actor: "agent:1",
      stepTitle: "Call 1",
      method: "GET",
      url: "https://api.example.com/v1/ping",
      fetchImpl: okFetch,
    });
    expect(first.allowed).toBe(true);

    // Simulate process restart with a brand new EnclaveVault sharing the same PersistentRateLimitStore
    const vault2 = new EnclaveVault(vaultStore, {
      keychain,
      argon2idParams: FAST_ARGON,
      rateLimitStore: new PersistentRateLimitStore(rateStore),
    });
    await vault2.unlock();
    const second = await vault2.executeWithEnclaveProxy({
      credentialId: cred.id,
      actor: "agent:2",
      stepTitle: "Call 2 after restart",
      method: "GET",
      url: "https://api.example.com/v1/ping",
      fetchImpl: okFetch,
    });
    expect(second.allowed).toBe(false);
    expect(second.statusCode).toBe(403);
    expect(second.denyReason).toContain("Rate Limit Exceeded");
  });

  it("retries AuditLedger.append on VaultVersionConflictError and preserves valid hash chain", async () => {
    const backing = createMemoryStore();
    let failFirstAppend = true;

    const conflictingStore: KeyValueStore = {
      getItem: (k) => backing.getItem(k),
      setItem: (k, v) => backing.setItem(k, v),
      removeItem: (k) => backing.removeItem(k),
    };

    const ledger = new AuditLedger(conflictingStore, {
      getEntries: async () => {
        const raw = await backing.getItem("entries");
        return raw ? JSON.parse(raw) : [];
      },
      appendEntry: async (entry) => {
        if (failFirstAppend) {
          failFirstAppend = false;
          throw new VaultVersionConflictError("Simulated concurrent revision conflict");
        }
        const raw = await backing.getItem("entries");
        const list = raw ? JSON.parse(raw) : [];
        list.push(entry);
        await backing.setItem("entries", JSON.stringify(list));
      },
      getSignerIdentity: async () => {
        const { generateEnclaveSigningIdentity } = await import("../packages/vaultd/src/domain/crypto");
        return generateEnclaveSigningIdentity();
      },
      clearEntries: async () => {
        await backing.removeItem("entries");
      },
    });

    const appended = await ledger.append({
      executionMode: "local-vault",
      actor: "agent:retry",
      credentialId: "c1",
      credentialName: "Test",
      placeholder: "{{vault.test}}",
      method: "GET",
      targetUrl: "https://api.example.com/v1/test",
      egressHost: "api.example.com",
      verdict: "ALLOWED",
      statusCode: 200,
      policySummary: "Read-Only",
      requestPayloadForDigest: { ok: true },
    });

    expect(appended.seq).toBe(1);
    const verified = await ledger.verifyChain();
    expect(verified.valid).toBe(true);
    expect(verified.checkedCount).toBe(1);
  });

  it("selects OS-specific KeychainProvider implementations across darwin, win32, and linux", async () => {
    expect(createNodeKeychainProvider("darwin")).toBeInstanceOf(MacOsKeychainProvider);
    expect(createNodeKeychainProvider("win32")).toBeInstanceOf(WindowsCredentialManagerProvider);
    expect(createNodeKeychainProvider("linux")).toBeInstanceOf(LinuxSecretServiceProvider);

    if (process.platform === "darwin") {
      expect((await new WindowsCredentialManagerProvider().checkAvailability()).available).toBe(false);
      expect((await new LinuxSecretServiceProvider().checkAvailability()).available).toBe(false);
    }
  });
});
