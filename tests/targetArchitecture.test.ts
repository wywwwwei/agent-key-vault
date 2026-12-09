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
  VaultdClientTransport as RemoteIsolatedProxyBackend,
} from "../packages/clients/shared/vaultdClientTransport";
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

      // Daemon authority status & authoritative profiles list (no global active backend switching)
      const adminBackend = new RemoteIsolatedProxyBackend({
        baseUrl: `http://127.0.0.1:${p1}`,
        token: "adm_loopback_secret",
      });
      const bStatus = await adminBackend.getDaemonBackendStatus();
      expect(bStatus.status.kind).toBe("local-vault");
      const profilesSnap = await adminBackend.listProfiles();
      expect(profilesSnap.defaultProfileId).toBe("local-vault");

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
    const {
      MemoryCiphertextCasStore,
      RemoteCiphertextStoreProvider,
    } = await import("../packages/profiles/remote-storage/src/index");
    const { T3ProfileProvider } = await import("../packages/profiles/t3/src/index");
    const { ProfileRouter } = await import("../packages/vaultd/src/profiles/profileRouter");

    const local = new LocalProfileProvider({
      isUnlocked: () => true,
      executeLocal: async () => ({ status: 200, body: "local-ok" }),
    });
    const remote = new RemoteCiphertextStoreProvider({
      profileId: "remote-storage",
      storePort: new MemoryCiphertextCasStore(),
      executeWithLocalAuthority: async () => ({
        status: 200,
        body: "remote-cas-ok",
        evidence: {
          effectiveProfileId: "remote-storage",
          executionMode: "local-vault",
          attested: false,
        },
      }),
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

    // P03: RemoteCiphertextStoreProvider fails closed when ciphertext CAS is missing
    await expect(
      remote.execute({
        requestId: "req-missing-cas",
        credential: {
          credentialId: "cred_rem",
          placeholder: "{{vault.rem}}",
          headerName: "Authorization",
          headerPrefix: "Bearer ",
        },
        method: "GET",
        url: "https://api.github.com/user",
      })
    ).rejects.toThrow(/Sealed ciphertext missing/i);

    // AR-P1-04: ProfileRouter delegation hop limit guard
    await expect(
      router.executeForCredential(existingCred, {
        requestId: "req-hop-limit",
        credential: {
          credentialId: "cred_existing",
          placeholder: "{{vault.ex}}",
          headerName: "Authorization",
          headerPrefix: "Bearer ",
        },
        method: "GET",
        url: "https://api.github.com/user",
        delegation: {
          requestId: "req-hop-limit",
          originAuthorityId: "auth-a",
          authorityChain: ["auth-a"],
          hopCount: 4,
          maxHops: 3,
        },
      })
    ).rejects.toThrow(/hop limit exceeded/i);
  });

  it("AR-P0-02, AR-P0-04, AR-P0-05, AR-P0-07..09: live vaultd ProfileRouter routing, ClientResponseMeta, REQUEST_STARTED/UNKNOWN recovery, and exclusive offline lock", async () => {
    const { createDefaultProfileRouter } = await import("../packages/vaultd/src/bootstrap/daemonMain");
    const { acquireExclusiveOfflineLock, isOfflineLockActive } = await import(
      "../packages/vaultd/src/infrastructure/fileStore"
    );
    const { AuditLedger } = await import("../packages/vaultd/src/domain/auditLedger");

    const vault = new EnclaveVault(createMemoryStore(), {
      keychain: new MemoryKeychainProvider(true),
      argon2idParams: FAST_ARGON,
    });
    await vault.initialize({ mode: "keychain" });
    const localCred = await vault.addSecret({
      name: "Local Bound",
      service: "github",
      secretValue: "demo_local_spi_secret",
      profileId: "local-vault",
    });
    const t3Cred = await vault.addSecret({
      name: "T3 Bound",
      service: "llm",
      secretValue: "demo_t3_spi_secret",
      profileId: "t3-cloud",
    });

    const registry = new VaultBackendRegistry(createMemoryStore());
    const profileRouter = createDefaultProfileRouter(vault, registry);
    const handler = createIsolatedDaemonHandler({
      vault,
      registry,
      profileRouter,
      authorityId: "auth-live-test",
      adminToken: "adm_live",
      agentToken: "agt_live",
    });

    const server = http.createServer((req, res) => void handler(req, res));
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as { port: number }).port;
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
      // AR-P0-02 & AR-P0-05: ClientResponseMeta + authoritativeState
      const healthRes = (await (
        await fetch(`${baseUrl}/v1/health`, {
          headers: { Authorization: "Bearer adm_live" },
        })
      ).json()) as {
        requestId: string;
        authorityId: string;
        sessionId: string;
        authoritativeState: { locked: boolean };
      };
      expect(healthRes.requestId).toBeTruthy();
      expect(healthRes.authorityId).toBe("auth-live-test");
      expect(healthRes.sessionId).toContain("sess_admin_");
      expect(healthRes.authoritativeState.locked).toBe(false);

      // AR-P0-07 & AR-P0-08: Local-bound credential executes via ProfileRouter -> LocalProfileProvider
      const execLocal = (await (
        await fetch(`${baseUrl}/v1/proxy/execute`, {
          method: "POST",
          headers: {
            Authorization: "Bearer agt_live",
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            credentialId: localCred.id,
            method: "GET",
            url: "https://api.github.com/repos/a/b/issues",
            dryRun: true,
          }),
        })
      ).json()) as { allowed: boolean; evidence: { effectiveProfileId: string } };
      expect(execLocal.allowed).toBe(true);
      expect(execLocal.evidence.effectiveProfileId).toBe("local-vault");

      // AR-P0-08: T3-bound credential fails closed (503 PROFILE_NOT_ATTESTED), never falls back to Local
      const t3Resp = await fetch(`${baseUrl}/v1/proxy/execute`, {
        method: "POST",
        headers: {
          Authorization: "Bearer agt_live",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          credentialId: t3Cred.id,
          method: "GET",
          url: "https://api.openai.com/v1/models",
          dryRun: true,
        }),
      });
      expect(t3Resp.status).toBe(503);
      const t3Err = (await t3Resp.json()) as { code: string };
      expect(t3Err.code).toBe("PROFILE_NOT_ATTESTED");

      // AR-P0-09: REQUEST_STARTED emitted + dangling intent recovery produces UNKNOWN
      const danglingLedger = new AuditLedger(createMemoryStore());
      await danglingLedger.append({
        executionMode: "local-vault",
        actor: "agent:crash",
        credentialId: localCred.id,
        credentialName: "Crashed",
        placeholder: "{{vault.crashed}}",
        method: "GET",
        targetUrl: "https://api.github.com/user",
        egressHost: "api.github.com",
        verdict: "ALLOWED",
        phase: "REQUEST_INTENT",
        policySummary: "read-only",
        requestPayloadForDigest: { crashed: true },
      });
      const recovered = await danglingLedger.recoverDanglingIntents();
      expect(recovered).toHaveLength(1);
      expect(recovered[0].phase).toBe("UNKNOWN");
      expect(recovered[0].intentSeq).toBe(1);
      expect((await danglingLedger.verifyChain()).valid).toBe(true);

      // AR-P0-04: Exclusive offline lock blocks second concurrent offline process
      const dir = mkdtempSync(join(tmpdir(), "akv-offline-lock-"));
      const vaultFile = join(dir, "vault.json");
      const release = acquireExclusiveOfflineLock(vaultFile);
      try {
        expect(isOfflineLockActive(vaultFile)).toBe(true);
        expect(() => acquireExclusiveOfflineLock(vaultFile)).toThrow(/exclusive lock/i);
      } finally {
        release();
        expect(isOfflineLockActive(vaultFile)).toBe(false);
        rmSync(dir, { recursive: true, force: true });
      }
    } finally {
      server.close();
    }
  });

  it("AR-P1-01..05: Token TTL/revoke/rotate & Agent audit restriction, Profile lifecycle, Delegation anti-replay, and Credential Migration rollback", async () => {
    const { createDefaultProfileRouter } = await import("../packages/vaultd/src/bootstrap/daemonMain");
    const vault = new EnclaveVault(createMemoryStore(), {
      keychain: new MemoryKeychainProvider(true),
      argon2idParams: FAST_ARGON,
    });
    await vault.initialize({ mode: "keychain" });
    const cred = await vault.addSecret({
      name: "Migrating Key",
      service: "github",
      secretValue: "demo_migrate_secret",
      profileId: "local-vault",
    });

    const registry = new VaultBackendRegistry(createMemoryStore());
    const profileRouter = createDefaultProfileRouter(vault, registry);
    const handler = createIsolatedDaemonHandler({
      vault,
      registry,
      profileRouter,
      authorityId: "auth-p1",
      adminToken: "adm_p1",
      agentToken: "agt_p1",
    });

    const server = http.createServer((req, res) => void handler(req, res));
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as { port: number }).port;
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
      // AR-P1-02: Agent cannot read full audit log
      const agentAudit = await fetch(`${baseUrl}/v1/audit`, {
        headers: { Authorization: "Bearer agt_p1" },
      });
      expect(agentAudit.status).toBe(403);

      // AR-P1-02: Issue, revoke, and rotate scoped agent token
      const issued = (await (
        await fetch(`${baseUrl}/v1/tokens`, {
          method: "POST",
          headers: { Authorization: "Bearer adm_p1", "Content-Type": "application/json" },
          body: JSON.stringify({ scope: "agent", label: "ci-worker", ttlMs: 60_000 }),
        })
      ).json()) as { token: string; session: { sessionId: string } };
      expect(issued.token).toContain("agt_");

      const okHealth = await fetch(`${baseUrl}/v1/health`, {
        headers: { Authorization: `Bearer ${issued.token}` },
      });
      expect(okHealth.status).toBe(200);

      const rotated = (await (
        await fetch(`${baseUrl}/v1/tokens/${issued.session.sessionId}/rotate`, {
          method: "POST",
          headers: { Authorization: "Bearer adm_p1", "Content-Type": "application/json" },
          body: "{}",
        })
      ).json()) as { token: string; session: { sessionId: string } };
      expect(rotated.token).not.toBe(issued.token);

      // Old rotated token is immediately rejected
      const oldRejected = await fetch(`${baseUrl}/v1/health`, {
        headers: { Authorization: `Bearer ${issued.token}` },
      });
      expect(oldRejected.status).toBe(401);

      // Revoke new token -> 401
      await fetch(`${baseUrl}/v1/tokens/${rotated.session.sessionId}/revoke`, {
        method: "POST",
        headers: { Authorization: "Bearer adm_p1" },
      });
      const revokedRejected = await fetch(`${baseUrl}/v1/health`, {
        headers: { Authorization: `Bearer ${rotated.token}` },
      });
      expect(revokedRejected.status).toBe(401);

      // AR-P1-03: Profile lifecycle states exposed cleanly
      const profilesRes = (await (
        await fetch(`${baseUrl}/v1/profiles`, {
          headers: { Authorization: "Bearer adm_p1" },
        })
      ).json()) as {
        defaultProfileId: string;
        profiles: Array<{ manifest: { profileId: string }; health: { lifecycleState: string; ready: boolean } }>;
      };
      expect(profilesRes.defaultProfileId).toBe("local-vault");
      expect(profilesRes.profiles.find((p) => p.manifest.profileId === "local-vault")?.health.lifecycleState).toBe("ACTIVATED");
      expect(profilesRes.profiles.find((p) => p.manifest.profileId === "t3-cloud")?.health.ready).toBe(false);

      // AR-P1-04: Server-side delegation anti-replay & hop limit
      const replayReq = {
        credentialId: cred.id,
        method: "GET",
        url: "https://api.github.com/repos/a/b/issues",
        dryRun: true,
        delegation: {
          requestId: "req-del-1",
          originAuthorityId: "auth-origin",
          authorityChain: ["auth-origin"],
          hopCount: 1,
          maxHops: 3,
          delegationToken: "del_tok_single_use_1",
        },
      };
      const firstDel = await fetch(`${baseUrl}/v1/proxy/execute`, {
        method: "POST",
        headers: { Authorization: "Bearer agt_p1", "Content-Type": "application/json" },
        body: JSON.stringify(replayReq),
      });
      expect(firstDel.status).toBe(200);

      const replayedDel = await fetch(`${baseUrl}/v1/proxy/execute`, {
        method: "POST",
        headers: { Authorization: "Bearer agt_p1", "Content-Type": "application/json" },
        body: JSON.stringify(replayReq),
      });
      expect(replayedDel.status).toBe(400);
      expect(((await replayedDel.json()) as { code: string }).code).toBe("DELEGATION_TOKEN_REPLAYED");

      // AR-P1-05: Credential migration rolls back when target T3 profile is unready
      const migFail = await fetch(`${baseUrl}/v1/credentials/${cred.id}/migrate`, {
        method: "POST",
        headers: { Authorization: "Bearer adm_p1", "Content-Type": "application/json" },
        body: JSON.stringify({ targetProfileId: "t3-cloud" }),
      });
      expect(migFail.status).toBe(503);
      const descAfterRollback = await vault.getCredentialExecutionDescriptor(cred.id);
      expect(descAfterRollback.credentialBinding?.profileId).toBe("local-vault");

      const entries = await vault.ledger.getEntries();
      expect(entries.some((e) => e.method === "MIGRATION_PLAN")).toBe(true);
      expect(entries.some((e) => e.method === "MIGRATION_ROLLED_BACK")).toBe(true);
      expect((await vault.ledger.verifyChain()).valid).toBe(true);
    } finally {
      server.close();
    }
  });
});
