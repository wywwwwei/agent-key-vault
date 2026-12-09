import { beforeEach, describe, expect, it } from "vitest";
import { createAuthorityRuntime } from "../packages/vaultd/src/bootstrap";
import {
  createNodeKeychainProvider,
  generateEnclaveSigningIdentity,
  type KeyValueStore,
  LinuxSecretServiceProvider,
  MacOsKeychainProvider,
  MemoryKeychainProvider,
  VaultVersionConflictError,
  WindowsCredentialManagerProvider,
} from "../packages/vaultd/src/infrastructure";
import { createMemoryAuthorityDatabase } from "../packages/vaultd/src/infrastructure/authorityDatabase";
import { createMemoryStore } from "../packages/vaultd/src/infrastructure/storage";
import { AuditLedger } from "../packages/vaultd/src/modules/audit";
import { executeHttpProxy } from "../packages/vaultd/src/modules/execution";
import {
  clearRateLimitWindow,
  evaluatePolicy,
  PersistentRateLimitStore,
  summarizePolicy,
} from "../packages/vaultd/src/modules/policy";

const FAST_ARGON = { t: 1, m: 1024, p: 1, dkLen: 32 };

describe("Architecture Optimizations & Platform Abstractions", () => {
  beforeEach(() => {
    clearRateLimitWindow();
  });

  it("executes remote TEE proxy calls through remoteExecutor without local unsealing", async () => {
    const rt = createAuthorityRuntime({
      keychain: new MemoryKeychainProvider(true),
      argon2idParams: FAST_ARGON,
    });
    await rt.lifecycle.initialize({ mode: "keychain" });
    const secretValue = "ghp_RemoteTeeOnlySecret9988";
    const secret = await rt.credentials.addCredential({
      name: "Remote GitHub",
      service: "github",
      secretValue,
    });

    const record = await rt.credentials.getSealedRecordForAuthority(secret.id);
    let remoteCalledWithPlaceholder = "";

    const res = await executeHttpProxy(
      {
        dekKey: rt.lifecycle.requireUnlockedDek(),
        record,
        audit: rt.audit,
        policy: { evaluate: evaluatePolicy, summarize: summarizePolicy },
      },
      {
        credentialId: secret.id,
        actor: "agent:remote-tee",
        stepTitle: "Remote TEE proxy execution",
        method: "GET",
        url: "https://api.github.com/repos/org/repo/issues",
        executionMode: "t3-hardware-tee",
        remoteExecutor: async (input) => {
          remoteCalledWithPlaceholder = input.headers.Authorization;
          return {
            status: 200,
            body: JSON.stringify({ ok: true, remoteTee: true }),
          };
        },
      }
    );

    expect(res.allowed).toBe(true);
    expect(res.statusCode).toBe(200);
    expect(remoteCalledWithPlaceholder).toBe(`Bearer ${secret.placeholder}`);
    expect(remoteCalledWithPlaceholder).not.toContain(secretValue);
    expect(JSON.parse(res.sanitizedBody)).toEqual({ ok: true, remoteTee: true });
  });

  it("persists rate-limit windows across vault restarts via PersistentRateLimitStore", async () => {
    const sharedStore = createMemoryStore();
    const keychain = new MemoryKeychainProvider(true);

    const rt1 = createAuthorityRuntime({
      database: createMemoryAuthorityDatabase(sharedStore),
      keychain,
      argon2idParams: FAST_ARGON,
      dnsResolver: async () => [{ address: "93.184.216.34", family: 4 }],
      pinnedFetch: async () => new Response("ok", { status: 200 }),
    });
    await rt1.lifecycle.initialize({ mode: "keychain" });
    const cred = await rt1.credentials.addCredential({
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

    const record1 = await rt1.credentials.getSealedRecordForAuthority(cred.id);
    const first = await executeHttpProxy(
      {
        dekKey: rt1.lifecycle.requireUnlockedDek(),
        record: record1,
        audit: rt1.audit,
        policy: {
          evaluate: evaluatePolicy,
          summarize: summarizePolicy,
          consumeRateLimit: (id, limit, nowMs) =>
            rt1.policy.rateLimitStore.consume(id, limit, nowMs),
        },
        defaultDnsResolver: async () => [{ address: "93.184.216.34", family: 4 }],
        defaultPinnedFetch: async () => new Response("ok", { status: 200 }),
      },
      {
        credentialId: cred.id,
        actor: "agent:1",
        stepTitle: "Call 1",
        method: "GET",
        url: "https://api.example.com/v1/ping",
      }
    );
    expect(first.allowed).toBe(true);

    const rt2 = createAuthorityRuntime({
      database: createMemoryAuthorityDatabase(sharedStore),
      keychain,
      argon2idParams: FAST_ARGON,
      dnsResolver: async () => [{ address: "93.184.216.34", family: 4 }],
      pinnedFetch: async () => new Response("ok", { status: 200 }),
    });
    await rt2.lifecycle.unlock();
    const record2 = await rt2.credentials.getSealedRecordForAuthority(cred.id);
    const second = await executeHttpProxy(
      {
        dekKey: rt2.lifecycle.requireUnlockedDek(),
        record: record2,
        audit: rt2.audit,
        policy: {
          evaluate: evaluatePolicy,
          summarize: summarizePolicy,
          consumeRateLimit: (id, limit, nowMs) =>
            rt2.policy.rateLimitStore.consume(id, limit, nowMs),
        },
        defaultDnsResolver: async () => [{ address: "93.184.216.34", family: 4 }],
        defaultPinnedFetch: async () => new Response("ok", { status: 200 }),
      },
      {
        credentialId: cred.id,
        actor: "agent:2",
        stepTitle: "Call 2 after restart",
        method: "GET",
        url: "https://api.example.com/v1/ping",
      }
    );
    expect(second.allowed).toBe(false);
    expect(second.statusCode).toBe(403);
    expect(second.denyReason).toContain("Rate Limit Exceeded");
    expect(PersistentRateLimitStore).toBeDefined();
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
      getSignerIdentity: async () => generateEnclaveSigningIdentity(),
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
      expect((await new WindowsCredentialManagerProvider().checkAvailability()).available).toBe(
        false
      );
      expect((await new LinuxSecretServiceProvider().checkAvailability()).available).toBe(false);
    }
  });
});
