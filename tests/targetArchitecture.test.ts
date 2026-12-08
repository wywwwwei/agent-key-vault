import * as http from "node:http";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { EnclaveVault } from "../packages/vaultd/src/application/enclaveVault";
import { ProviderUnavailableError } from "../packages/vaultd/src/application/executionProvider";
import { FileKeyValueStore } from "../packages/vaultd/src/infrastructure/fileStore";
import { MemoryKeychainProvider } from "../packages/vaultd/src/infrastructure/keychainTypes";
import { clearRateLimitWindow, PersistentRateLimitStore } from "../packages/vaultd/src/domain/policyEngine";
import {
  probeRemoteIsolatedProxy,
  RemoteIsolatedProxyBackend,
} from "../packages/clients/shared/remoteProxyBackend";
import { createMemoryStore } from "../packages/vaultd/src/infrastructure/storage";
import { VaultCorruptedError } from "../packages/vaultd/src/domain/types";
import { T3CloudEnclaveBackend, VaultBackendRegistry } from "../packages/vaultd/src/profiles/vaultBackend";
import {
  createIsolatedDaemonHandler,
  resolveDaemonServerTransport,
} from "../packages/vaultd/src/api/server";

const FAST_ARGON = { t: 1, m: 1024, p: 1, dkLen: 32 };

describe("Target Architecture & P0-R1..R5 Security Guarantees", () => {
  let tempDir: string;

  beforeEach(() => {
    clearRateLimitWindow();
    tempDir = mkdtempSync(join(tmpdir(), "agent-vault-arch-"));
  });

  afterEach(() => {
    rmSync(tempDir, { recursive: true, force: true });
  });

  it("P0-R1: probeT3n does not switch active backend, and T3 fails closed without session/attestation/executor", async () => {
    const registry = new VaultBackendRegistry(createMemoryStore(), {
      keychain: new MemoryKeychainProvider(true),
      argon2idParams: FAST_ARGON,
    });

    // Probing unreachable/unattested T3 leaves activeBackend on local-vault
    await registry.probeT3n("testnet", "http://127.0.0.1:1");
    expect(registry.getBackend().getStatus().kind).toBe("local-vault");

    // T3CloudEnclaveBackend without attestation/session/executor MUST fail closed, never fall back locally
    const vault = new EnclaveVault(createMemoryStore(), {
      keychain: new MemoryKeychainProvider(true),
      argon2idParams: FAST_ARGON,
    });
    await vault.initialize({ mode: "keychain" });
    const cred = await vault.addSecret({
      name: "T3 Secret",
      service: "github",
      secretValue: "ghp_T3NeverFallbackLocal1234",
    });

    const unattestedT3 = new T3CloudEnclaveBackend(vault, {
      connected: true,
      environment: "testnet",
      nodeUrl: "https://testnet.t3n.network",
      attestationVerified: false,
    });
    await expect(
      unattestedT3.executeProxy({
        credentialId: cred.id,
        actor: "agent:test",
        stepTitle: "Must not fall back to local",
        method: "GET",
        url: "https://api.github.com/repos/a/b/issues",
      })
    ).rejects.toThrow(ProviderUnavailableError);

    const noExecutorT3 = new T3CloudEnclaveBackend(vault, {
      connected: true,
      environment: "testnet",
      nodeUrl: "https://testnet.t3n.network",
      attestationVerified: true,
    });
    await expect(
      noExecutorT3.executeProxy({
        credentialId: cred.id,
        actor: "agent:test",
        stepTitle: "Missing executor must fail closed",
        method: "GET",
        url: "https://api.github.com/repos/a/b/issues",
      })
    ).rejects.toThrow(ProviderUnavailableError);
  });

  it("P0-R2: rejects plaintext http:// on non-loopback remote proxy and non-loopback daemon startup", async () => {
    const lanProbe = await probeRemoteIsolatedProxy({
      baseUrl: "http://192.168.1.50:8787",
      token: "tok_1234",
    });
    expect(lanProbe.connected).toBe(false);
    expect(lanProbe.error).toContain("https://");

    expect(
      () =>
        new RemoteIsolatedProxyBackend({
          baseUrl: "http://vault.aliyun-example.com:8787",
          token: "tok_1234",
        })
    ).toThrow(/https:\/\//);

    // Loopback HTTP remains allowed for local vaultd IPC
    expect(
      () =>
        new RemoteIsolatedProxyBackend({
          baseUrl: "http://127.0.0.1:8787",
          token: "tok_1234",
        })
    ).not.toThrow();

    // Non-loopback daemon bind without TLS fails closed
    expect(() => resolveDaemonServerTransport("0.0.0.0", {})).toThrow(/Refusing to start plaintext HTTP/);
    expect(() => resolveDaemonServerTransport("192.168.1.10", {})).toThrow(/Refusing to start plaintext HTTP/);
    expect(resolveDaemonServerTransport("127.0.0.1", {}).protocol).toBe("http");
  });

  it("P0-R5: daemon binds authoritative actor from verified token (ignores forged body.actor)", async () => {
    const vault = new EnclaveVault(createMemoryStore(), {
      keychain: new MemoryKeychainProvider(true),
      argon2idParams: FAST_ARGON,
    });
    await vault.initialize({ mode: "keychain" });
    const cred = await vault.addSecret({
      name: "Actor Test",
      service: "github",
      secretValue: "ghp_ActorTestSecret12345",
    });

    const handler = createIsolatedDaemonHandler({
      vault,
      adminToken: "adm_tok_123",
      agentToken: "agt_tok_456",
      agentId: "agent:ci-runner",
    });
    const server = http.createServer((req, res) => {
      void handler(req, res);
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    const baseUrl = `http://127.0.0.1:${typeof addr === "object" && addr ? addr.port : 0}`;

    try {
      // Agent attempts to forge actor="owner:admin" in request body
      const res = await fetch(`${baseUrl}/v1/proxy/execute`, {
        method: "POST",
        headers: {
          Authorization: "Bearer agt_tok_456",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          credentialId: cred.id,
          actor: "owner:admin",
          method: "DELETE",
          url: "https://api.github.com/repos/a/b/issues/1",
        }),
      });
      expect(res.status).toBe(200);

      const entries = await vault.ledger.getEntries();
      const last = entries[entries.length - 1];
      expect(last.actor).toBe("agent:ci-runner");
      expect(last.callerMetadata).toBe("owner:admin");
    } finally {
      server.close();
    }
  });

  it("P0-R5: PersistentRateLimitStore serializes concurrent consume() calls and fails closed on corruption", async () => {
    const rateFile = join(tempDir, "ratelimits.json");
    const store = new FileKeyValueStore(rateFile);
    const limiter = new PersistentRateLimitStore(store);

    const results = await Promise.all(
      Array.from({ length: 25 }, () => limiter.consume("cred_1", 5, 1_000_000))
    );
    const allowedCount = results.filter(Boolean).length;
    expect(allowedCount).toBe(5);

    // Corrupted rate-limit file must fail closed (VaultCorruptedError)
    writeFileSync(rateFile, "{ corrupted_json", "utf8");
    await expect(limiter.consume("cred_1", 5, 1_000_000)).rejects.toThrow(VaultCorruptedError);
  });

  it("Structural #4: separates AuditJournal into vault.json.audit.json and logs REQUEST_INTENT + COMPLETED", async () => {
    const vaultPath = join(tempDir, "vault.json");
    const store = new FileKeyValueStore(vaultPath);
    const vault = new EnclaveVault(store, {
      keychain: new MemoryKeychainProvider(true),
      argon2idParams: FAST_ARGON,
    });
    await vault.initialize({ mode: "keychain" });
    const cred = await vault.addSecret({
      name: "Journal Test",
      service: "custom",
      secretValue: "sk_journal_123456",
    });

    const revBefore = JSON.parse(readFileSync(vaultPath, "utf8")).revision;

    const okFetch: typeof fetch = async () => new Response(JSON.stringify({ ok: true }), { status: 200 });
    const res = await vault.executeWithEnclaveProxy({
      credentialId: cred.id,
      actor: "agent:journal",
      stepTitle: "Journal separation test",
      method: "GET",
      url: "https://api.example.com/v1/items",
      fetchImpl: okFetch,
    });
    expect(res.allowed).toBe(true);

    // Main vault.json revision MUST NOT have changed during proxy execution!
    const vaultJsonAfter = JSON.parse(readFileSync(vaultPath, "utf8"));
    expect(vaultJsonAfter.revision).toBe(revBefore);

    // Audit entries live in vault.json.audit.json and contain REQUEST_INTENT + COMPLETED
    const auditJournal = JSON.parse(readFileSync(`${vaultPath}.audit.json`, "utf8"));
    const phases = auditJournal.entries.map((e: { phase?: string }) => e.phase);
    expect(phases).toContain("REQUEST_INTENT");
    expect(phases).toContain("COMPLETED");
    expect((await vault.ledger.verifyChain()).valid).toBe(true);
  });

  it("P0-R3: locking authoritative vaultd immediately blocks subsequent Agent/CLI requests", async () => {
    const vault = new EnclaveVault(createMemoryStore(), {
      keychain: new MemoryKeychainProvider(true),
      argon2idParams: FAST_ARGON,
    });
    await vault.initialize({ mode: "keychain" });
    const cred = await vault.addSecret({
      name: "Shared Authority",
      service: "github",
      secretValue: "ghp_SharedAuthoritySecret123",
    });

    const handler = createIsolatedDaemonHandler({
      vault,
      adminToken: "adm_auth_123",
      agentToken: "agt_auth_456",
    });
    const server = http.createServer((req, res) => {
      void handler(req, res);
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    const baseUrl = `http://127.0.0.1:${typeof addr === "object" && addr ? addr.port : 0}`;

    try {
      const cliAdmin = new RemoteIsolatedProxyBackend({ baseUrl, token: "adm_auth_123" });
      const mcpAgent = new RemoteIsolatedProxyBackend(
        { baseUrl, token: "agt_auth_456" },
        { connected: true, baseUrl, role: "agent" }
      );

      expect((await cliAdmin.getLockStatus()).locked).toBe(false);
      // Lock from Admin CLI client
      await fetch(`${baseUrl}/v1/lock`, {
        method: "POST",
        headers: { Authorization: "Bearer adm_auth_123", "Content-Type": "application/json" },
        body: "{}",
      });
      expect((await cliAdmin.getLockStatus()).locked).toBe(true);

      // Next Agent request immediately fails with VAULT_LOCKED
      await expect(
        mcpAgent.executeProxy({
          credentialId: cred.id,
          actor: "mcp:agent",
          stepTitle: "Blocked after lock",
          method: "GET",
          url: "https://api.github.com/repos/a/b/issues",
        })
      ).rejects.toThrow(/locked/i);
    } finally {
      server.close();
    }
  });

  it("Thin Web UI: vaultd serves dist/index.html, injects adminToken only on loopback, and blocks traversal", async () => {
    const dir = mkdtempSync(join(tmpdir(), "akv-web-dist-"));
    mkdirSync(join(dir, "assets"), { recursive: true });
    writeFileSync(join(dir, "index.html"), "<html><head></head><body>UI</body></html>", "utf8");
    writeFileSync(join(dir, "assets", "app.js"), "console.log('ok');", "utf8");

    const vault = new EnclaveVault(createMemoryStore(), {
      keychain: new MemoryKeychainProvider(true),
      argon2idParams: FAST_ARGON,
    });

    const loopbackHandler = createIsolatedDaemonHandler({
      vault,
      adminToken: "adm_loopback_secret",
      agentToken: "agt_1",
      webDistDir: dir,
      injectLoopbackAdminToken: true,
    });
    const remoteHandler = createIsolatedDaemonHandler({
      vault,
      adminToken: "adm_remote_secret",
      agentToken: "agt_1",
      webDistDir: dir,
      injectLoopbackAdminToken: false,
    });

    const s1 = http.createServer((req, res) => void loopbackHandler(req, res));
    const s2 = http.createServer((req, res) => void remoteHandler(req, res));
    await new Promise<void>((resolve) => s1.listen(0, "127.0.0.1", resolve));
    await new Promise<void>((resolve) => s2.listen(0, "127.0.0.1", resolve));
    const p1 = (s1.address() as { port: number }).port;
    const p2 = (s2.address() as { port: number }).port;

    try {
      const html1 = await (await fetch(`http://127.0.0.1:${p1}/`)).text();
      expect(html1).toContain('name="x-vaultd-admin-token" content="adm_loopback_secret"');

      const html2 = await (await fetch(`http://127.0.0.1:${p2}/`)).text();
      expect(html2).not.toContain("adm_remote_secret");

      const assetRes = await fetch(`http://127.0.0.1:${p1}/assets/app.js`);
      expect(assetRes.status).toBe(200);
      expect(await assetRes.text()).toContain("console.log");

      // Path traversal must not bypass /v1 auth or read parent files
      const travRes = await fetch(`http://127.0.0.1:${p1}/../package.json`);
      expect(travRes.status).toBe(401);

      // Daemon backend status & local switch endpoints
      const adminBackend = new RemoteIsolatedProxyBackend({
        baseUrl: `http://127.0.0.1:${p1}`,
        token: "adm_loopback_secret",
      });
      const bStatus = await adminBackend.getDaemonBackendStatus();
      expect(bStatus.status.kind).toBe("local-vault");
      const switched = await adminBackend.switchDaemonToLocal();
      expect(switched.status.kind).toBe("local-vault");

      // AR-P0-02: lockVaultConfirmed returns authoritative locked status
      const lockedState = await adminBackend.lockVaultConfirmed();
      expect(lockedState.locked).toBe(true);
    } finally {
      s1.close();
      s2.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("AR-P0-01: serializes 60 concurrent AuditLedger appends with unique seq and valid hash chain", async () => {
    const { AuditLedger } = await import("../packages/vaultd/src/domain/auditLedger");
    const ledger = new AuditLedger(createMemoryStore());
    await Promise.all(
      Array.from({ length: 60 }, (_, idx) =>
        ledger.append({
          executionMode: "local-vault",
          actor: `worker:${idx}`,
          credentialId: "cred-1",
          credentialName: "Concurrent Test",
          placeholder: "{{vault.test}}",
          method: "GET",
          targetUrl: "https://api.github.com/user",
          egressHost: "api.github.com",
          verdict: "ALLOWED",
          phase: "COMPLETED",
          policySummary: "read-only",
          requestPayloadForDigest: { idx },
        })
      )
    );
    const entries = await ledger.getEntries();
    expect(entries).toHaveLength(60);
    expect(entries.map((e) => e.seq)).toEqual(Array.from({ length: 60 }, (_, i) => i + 1));
    const verification = await ledger.verifyChain();
    expect(verification.valid).toBe(true);
    expect(verification.checkedCount).toBe(60);
  });

  it("AR-P0-06..08 & AR-P1-04: Profile SPI contract testkit, per-credential routing, fail-closed missing profile, and delegation loop protection", async () => {
    const { runProfileContractTests } = await import("../packages/profile-spi/src/testkit/contractSuite");
    const { LocalProfileProvider } = await import("../packages/profiles/local/src/index");
    const { RemoteVaultdProfileProvider } = await import("../packages/profiles/remote-vaultd/src/index");
    const { T3ProfileProvider } = await import("../packages/profiles/t3/src/index");
    const { ProfileRouter } = await import("../packages/vaultd/src/profiles/profileRouter");

    const local = new LocalProfileProvider({
      isUnlocked: () => true,
      executeLocal: async () => ({ status: 200, body: "local-ok" }),
    });
    const remote = new RemoteVaultdProfileProvider({
      authorityId: "auth-a",
      baseUrl: "http://127.0.0.1:8787",
      token: "agt_1",
    });
    const t3 = new T3ProfileProvider({
      isConnected: () => false,
      isAttested: () => false,
      getAttestationIdentity: () => undefined,
      executeRemoteTee: async () => ({ status: 200, body: "tee-ok" }),
    });

    for (const p of [local, remote, t3]) {
      const report = await runProfileContractTests(p);
      expect(report.passed).toBe(true);
    }

    const router = new ProfileRouter();
    router.register(local);
    router.register(t3);

    // Changing defaultProfileId does NOT alter existing credential binding
    router.setDefaultProfileId("t3-cloud");
    const existingCred = {
      id: "cred_existing",
      credentialBinding: { profileId: "local-vault", boundAtMs: Date.now() },
    };
    const res = await router.executeForCredential(existingCred, {
      requestId: "req-1",
      credential: {
        credentialId: existingCred.id,
        placeholder: "{{vault.gh}}",
        headerName: "Authorization",
        headerPrefix: "Bearer ",
      },
      method: "GET",
      url: "https://api.github.com/user",
    });
    expect(res.evidence.effectiveProfileId).toBe("local-vault");

    // Bound T3 profile fails closed when unattested (never falls back to Local)
    await expect(
      router.executeForCredential(
        { id: "cred_t3", credentialBinding: { profileId: "t3-cloud", boundAtMs: Date.now() } },
        {
          requestId: "req-2",
          credential: {
            credentialId: "cred_t3",
            placeholder: "{{vault.t3}}",
            headerName: "Authorization",
            headerPrefix: "Bearer ",
          },
          method: "GET",
          url: "https://api.openai.com/v1/models",
        }
      )
    ).rejects.toThrow(/not connected & attested/i);

    // Unregistered bound profile fails closed with PROFILE_UNAVAILABLE
    await expect(
      router.executeForCredential(
        { id: "cred_missing", credentialBinding: { profileId: "nonexistent", boundAtMs: Date.now() } },
        {
          requestId: "req-3",
          credential: {
            credentialId: "cred_missing",
            placeholder: "{{vault.x}}",
            headerName: "Authorization",
            headerPrefix: "Bearer ",
          },
          method: "GET",
          url: "https://api.github.com/user",
        }
      )
    ).rejects.toThrow(/refusing fallback/i);

    // AR-P1-04: Remote delegation loop detection
    await expect(
      remote.execute({
        requestId: "req-loop",
        credential: {
          credentialId: "cred_rem",
          placeholder: "{{vault.rem}}",
          headerName: "Authorization",
          headerPrefix: "Bearer ",
        },
        method: "GET",
        url: "https://api.github.com/user",
        delegation: {
          requestId: "req-loop",
          originAuthorityId: "auth-a",
          authorityChain: ["auth-a"],
          hopCount: 1,
          maxHops: 3,
        },
      })
    ).rejects.toThrow(/Delegation loop detected/i);
  });
});
