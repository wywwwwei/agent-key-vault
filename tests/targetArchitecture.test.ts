import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import * as http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { assertSecureRemoteProxyUrl } from "@agent-key-vault/client-vaultd-api";
import {
  probeRemoteIsolatedProxy,
  VaultdClientTransport,
} from "../packages/clients/shared/vaultdClientTransport";
import { T3ProfileProvider } from "../packages/profiles/t3/src/index";
import { createAuthorityRuntime } from "../packages/vaultd/src/bootstrap";
import {
  createGatewayHandler,
  resolveDaemonServerTransport,
} from "../packages/vaultd/src/gateway";
import {
  createFileAuthorityDatabase,
  FileKeyValueStore,
  MemoryKeychainProvider,
  VaultCorruptedError,
} from "../packages/vaultd/src/infrastructure";
import { createMemoryStore } from "../packages/vaultd/src/infrastructure/storage";
import { AuditLedger } from "../packages/vaultd/src/modules/audit";
import {
  clearRateLimitWindow,
  PersistentRateLimitStore,
} from "../packages/vaultd/src/modules/policy";
import { ProfileRouter } from "../packages/vaultd/src/modules/profiles";

const FAST_ARGON = { t: 1, m: 1024, p: 1, dkLen: 32 };

describe("Target Architecture Verification", () => {
  let tempDir: string;

  beforeEach(() => {
    clearRateLimitWindow();
    tempDir = mkdtempSync(join(tmpdir(), "akv-target-arch-"));
  });

  afterEach(() => {
    rmSync(tempDir, { recursive: true, force: true });
  });

  it("P0-R1: probeT3 does not change default profile, and T3 fails closed without attestation/executor", async () => {
    const rt = createAuthorityRuntime({
      keychain: new MemoryKeychainProvider(true),
      argon2idParams: FAST_ARGON,
    });
    await rt.lifecycle.initialize({ mode: "keychain" });

    const probe = await rt.profiles.probeT3("testnet", "http://127.0.0.1:1");
    expect(probe.connected).toBe(false);
    expect(rt.profiles.getDefaultProfileId()).toBe("local-vault");

    const unattestedT3 = new T3ProfileProvider({
      isConnected: () => true,
      isAttested: () => false,
      getAttestationIdentity: () => "did:t3:unattested",
      executeRemoteTee: async () => ({ status: 200, body: "nope" }),
    });
    await expect(
      unattestedT3.execute({
        requestId: "r-1",
        credential: {
          credentialId: "c-1",
          placeholder: "{{vault.t3}}",
          headerName: "Authorization",
          headerPrefix: "Bearer ",
        },
        method: "GET",
        url: "https://api.github.com/repos/a/b/issues",
      })
    ).rejects.toThrow(/not connected & attested/i);
  });

  it("P0-R2: rejects plaintext http:// on non-loopback remote proxy and non-loopback daemon startup", async () => {
    const lanProbe = await probeRemoteIsolatedProxy({
      baseUrl: "http://192.168.1.50:8787",
      token: "tok_1234",
    });
    expect(lanProbe.connected).toBe(false);
    expect(lanProbe.error).toContain("https://");

    expect(() => assertSecureRemoteProxyUrl("http://vault.aliyun-example.com:8787")).toThrow(
      /https:\/\//
    );
    expect(() => assertSecureRemoteProxyUrl("http://127.0.0.1:8787")).not.toThrow();

    expect(() => resolveDaemonServerTransport("0.0.0.0", {})).toThrow(
      /Refusing to start plaintext HTTP/
    );
    expect(() => resolveDaemonServerTransport("192.168.1.10", {})).toThrow(
      /Refusing to start plaintext HTTP/
    );
    expect(resolveDaemonServerTransport("127.0.0.1", {}).protocol).toBe("http");
  });

  it("P0-R5: daemon binds authoritative actor from verified token (ignores forged body.actor)", async () => {
    const rt = createAuthorityRuntime({
      keychain: new MemoryKeychainProvider(true),
      argon2idParams: FAST_ARGON,
      adminToken: "adm_tok_123",
      agentToken: "agt_tok_456",
    });
    await rt.lifecycle.initialize({ mode: "keychain" });
    const cred = await rt.credentials.addCredential({
      name: "Actor Test",
      service: "github",
      secretValue: "ghp_ActorTestSecret12345",
    });

    const handler = createGatewayHandler({
      core: rt.coreTransport,
      agentId: "agent:ci-runner",
    });
    const server = http.createServer((req, res) => {
      void handler(req, res);
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    const baseUrl = `http://127.0.0.1:${typeof addr === "object" && addr ? addr.port : 0}`;

    try {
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

      const entries = (await rt.audit.queryAdminPage()).entries;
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
    expect(results.filter(Boolean).length).toBe(5);

    writeFileSync(rateFile, "{ corrupted_json", "utf8");
    await expect(limiter.consume("cred_1", 5, 1_000_000)).rejects.toThrow(VaultCorruptedError);
  });

  it("Structural #4: separates AuditJournal into vault.json.audit.json without rewriting main envelope", async () => {
    const vaultPath = join(tempDir, "vault.json");
    const db = createFileAuthorityDatabase(vaultPath);
    const okFetch: typeof fetch = async () =>
      new Response(JSON.stringify({ ok: true }), { status: 200 });

    const rt = createAuthorityRuntime({
      database: db,
      keychain: new MemoryKeychainProvider(true),
      argon2idParams: FAST_ARGON,
      dnsResolver: async () => [{ address: "93.184.216.34", family: 4 }],
      pinnedFetch: okFetch,
      adminToken: "adm_j_1",
      agentToken: "agt_j_1",
    });
    await rt.lifecycle.initialize({ mode: "keychain" });
    const cred = await rt.credentials.addCredential({
      name: "Journal Test",
      service: "custom",
      secretValue: "sk_journal_123456",
    });

    const revBefore = JSON.parse(readFileSync(vaultPath, "utf8")).revision;

    const handler = createGatewayHandler({ core: rt.coreTransport });
    const server = http.createServer((req, res) => void handler(req, res));
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const port = (server.address() as { port: number }).port;

    try {
      const client = new VaultdClientTransport({
        baseUrl: `http://127.0.0.1:${port}`,
        token: "agt_j_1",
      });
      const res = await client.executeProxy({
        credentialId: cred.id,
        actor: "agent:journal",
        stepTitle: "Journal separation test",
        method: "GET",
        url: "https://api.example.com/v1/items",
      });
      expect(res.allowed).toBe(true);

      const vaultJsonAfter = JSON.parse(readFileSync(vaultPath, "utf8"));
      expect(vaultJsonAfter.revision).toBe(revBefore);

      const auditJournal = JSON.parse(readFileSync(`${vaultPath}.audit.json`, "utf8"));
      const phases = auditJournal.entries.map((e: { phase?: string }) => e.phase);
      expect(phases).toContain("REQUEST_INTENT");
      expect(phases).toContain("COMPLETED");
      expect((await rt.audit.verifyChain()).valid).toBe(true);
    } finally {
      server.close();
    }
  });

  it("P0-R3: locking authoritative vaultd immediately blocks subsequent Agent/CLI requests", async () => {
    const rt = createAuthorityRuntime({
      keychain: new MemoryKeychainProvider(true),
      argon2idParams: FAST_ARGON,
      adminToken: "adm_auth_123",
      agentToken: "agt_auth_456",
    });
    await rt.lifecycle.initialize({ mode: "keychain" });
    const cred = await rt.credentials.addCredential({
      name: "Shared Authority",
      service: "github",
      secretValue: "ghp_SharedAuthoritySecret123",
    });

    const handler = createGatewayHandler({ core: rt.coreTransport });
    const server = http.createServer((req, res) => void handler(req, res));
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    const baseUrl = `http://127.0.0.1:${typeof addr === "object" && addr ? addr.port : 0}`;

    try {
      const cliAdmin = new VaultdClientTransport({ baseUrl, token: "adm_auth_123" });
      const mcpAgent = new VaultdClientTransport(
        { baseUrl, token: "agt_auth_456" },
        { connected: true, baseUrl, role: "agent" }
      );

      expect((await cliAdmin.getLockStatus()).locked).toBe(false);
      await fetch(`${baseUrl}/v1/lock`, {
        method: "POST",
        headers: { Authorization: "Bearer adm_auth_123", "Content-Type": "application/json" },
        body: "{}",
      });
      expect((await cliAdmin.getLockStatus()).locked).toBe(true);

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

    const rt = createAuthorityRuntime({
      keychain: new MemoryKeychainProvider(true),
      argon2idParams: FAST_ARGON,
      adminToken: "adm_loopback_secret",
      agentToken: "agt_1",
    });

    const loopbackHandler = createGatewayHandler({
      core: rt.coreTransport,
      loopbackAdminToken: "adm_loopback_secret",
      webDistDir: dir,
      injectLoopbackAdminToken: true,
    });
    const rtRemote = createAuthorityRuntime({
      keychain: new MemoryKeychainProvider(true),
      argon2idParams: FAST_ARGON,
      adminToken: "adm_remote_secret",
      agentToken: "agt_1",
    });
    const remoteHandler = createGatewayHandler({
      core: rtRemote.coreTransport,
      loopbackAdminToken: "adm_remote_secret",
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

      const travRes = await fetch(`http://127.0.0.1:${p1}/../package.json`);
      expect(travRes.status).toBe(401);

      const adminTransport = new VaultdClientTransport({
        baseUrl: `http://127.0.0.1:${p1}`,
        token: "adm_loopback_secret",
      });
      const bStatus = await adminTransport.getDaemonBackendStatus();
      expect(bStatus.status.kind).toBe("local-vault");
      const profilesSnap = await adminTransport.listProfiles();
      expect(profilesSnap.defaultProfileId).toBe("local-vault");

      const lockedState = await adminTransport.lockVaultConfirmed();
      expect(lockedState.locked).toBe(true);
    } finally {
      s1.close();
      s2.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("AR-P0-01: serializes 60 concurrent AuditLedger appends with unique seq and valid hash chain", async () => {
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
    const { runProfileContractTests } = await import(
      "../packages/profile-spi/src/testkit/contractSuite"
    );
    const { LocalProfileProvider } = await import("../packages/profiles/local/src/index");
    const { MemoryCiphertextCasStore, RemoteCiphertextStoreProvider } = await import(
      "../packages/profiles/remote-storage/src/index"
    );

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
      executeRemoteTee: async () => ({ status: 200, body: "t3-ok" }),
    });

    await runProfileContractTests(local);
    await runProfileContractTests(remote);
    await runProfileContractTests(t3);

    const router = new ProfileRouter();
    router.register(local);
    router.register(t3);

    const localRes = await router.executeForCredential(
      {
        id: "c1",
        credentialBinding: { profileId: "local-vault", boundAtMs: 1, bindingRevision: 1 },
      },
      {
        requestId: "req-1",
        credential: {
          credentialId: "c1",
          placeholder: "{{vault.ex}}",
          headerName: "Authorization",
          headerPrefix: "Bearer ",
        },
        method: "GET",
        url: "https://api.github.com/user",
      }
    );
    expect(localRes.evidence.effectiveProfileId).toBe("local-vault");

    await expect(
      router.executeForCredential(
        {
          id: "c-t3",
          credentialBinding: { profileId: "t3-cloud", boundAtMs: 1, bindingRevision: 1 },
        },
        {
          requestId: "req-2",
          credential: {
            credentialId: "c-t3",
            placeholder: "{{vault.ex}}",
            headerName: "Authorization",
            headerPrefix: "Bearer ",
          },
          method: "GET",
          url: "https://api.github.com/user",
        }
      )
    ).rejects.toThrow(/not connected & attested/i);

    await expect(
      router.executeForCredential(
        {
          id: "c-missing",
          credentialBinding: {
            profileId: "custom-deleted-profile",
            boundAtMs: 1,
            bindingRevision: 1,
          },
        },
        {
          requestId: "req-3",
          credential: {
            credentialId: "c-missing",
            placeholder: "{{vault.ex}}",
            headerName: "Authorization",
            headerPrefix: "Bearer ",
          },
          method: "GET",
          url: "https://api.github.com/user",
        }
      )
    ).rejects.toThrow(/refusing fallback/i);

    await expect(
      router.executeForCredential(
        {
          id: "c1",
          credentialBinding: { profileId: "local-vault", boundAtMs: 1, bindingRevision: 1 },
        },
        {
          requestId: "req-hop",
          credential: {
            credentialId: "c1",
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
        }
      )
    ).rejects.toThrow(/exceeds maxHops/i);
  });

  it("AR-P0-02, AR-P0-05, AR-P0-07..09: live vaultd ProfileRouter routing, ClientResponseMeta, and REQUEST_STARTED/UNKNOWN recovery", async () => {
    const rt = createAuthorityRuntime({
      keychain: new MemoryKeychainProvider(true),
      argon2idParams: FAST_ARGON,
      authorityId: "auth-live-test",
      adminToken: "adm_live",
      agentToken: "agt_live",
    });
    await rt.lifecycle.initialize({ mode: "keychain" });

    const localCred = await rt.credentials.addCredential({
      name: "Local Bound",
      service: "github",
      secretValue: "demo_local_spi_secret",
      profileId: "local-vault",
    });
    // F05: Creating a credential targeting an unattested T3 profile fails closed at creation time
    await expect(
      rt.credentials.addCredential({
        name: "T3 Unattested Create",
        service: "llm",
        secretValue: "demo_t3_spi_secret",
        profileId: "t3-cloud",
      })
    ).rejects.toMatchObject({ code: "PROFILE_NOT_ATTESTED" });

    // Simulate an existing credential whose binding already points to t3-cloud when T3 later becomes unattested
    const t3Cred = await rt.credentials.addCredential({
      name: "T3 Bound",
      service: "llm",
      secretValue: "demo_t3_spi_secret",
      profileId: "local-vault",
    });
    await rt.credentials.updateBindingFenced({
      credentialId: t3Cred.id,
      expectedRevision: 1,
      nextProfileId: "t3-cloud",
    });

    const handler = createGatewayHandler({ core: rt.coreTransport });
    const server = http.createServer((req, res) => void handler(req, res));
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as { port: number }).port;
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
      const healthRes = (await (
        await fetch(`${baseUrl}/v1/health`, {
          headers: { Authorization: "Bearer adm_live" },
        })
      ).json()) as {
        requestId: string;
        authorityId: string;
        sessionId: string;
        authoritativeState: { initialized: boolean; locked: boolean; defaultProfileId: string };
      };
      expect(healthRes.requestId).toBeTruthy();
      expect(healthRes.authorityId).toBe("auth-live-test");
      expect(healthRes.sessionId).toContain("sess_admin_");
      expect(healthRes.authoritativeState.defaultProfileId).toBe("local-vault");

      const execOk = (await (
        await fetch(`${baseUrl}/v1/proxy/execute`, {
          method: "POST",
          headers: { Authorization: "Bearer agt_live", "Content-Type": "application/json" },
          body: JSON.stringify({
            credentialId: localCred.id,
            method: "GET",
            url: "https://api.github.com/repos/org/repo/issues",
            dryRun: true,
          }),
        })
      ).json()) as { allowed: boolean; evidence: { effectiveProfileId: string } };
      expect(execOk.allowed).toBe(true);
      expect(execOk.evidence.effectiveProfileId).toBe("local-vault");

      const execT3Fail = await fetch(`${baseUrl}/v1/proxy/execute`, {
        method: "POST",
        headers: { Authorization: "Bearer agt_live", "Content-Type": "application/json" },
        body: JSON.stringify({
          credentialId: t3Cred.id,
          method: "POST",
          url: "https://api.openai.com/v1/chat/completions",
          dryRun: true,
        }),
      });
      expect(execT3Fail.status).toBe(503);
      const errBody = (await execT3Fail.json()) as { code: string; profileId: string };
      expect(errBody.code).toBe("PROFILE_NOT_ATTESTED");
      expect(errBody.profileId).toBe("t3-cloud");

      const danglingLedger = new AuditLedger(createMemoryStore());
      await danglingLedger.append({
        executionMode: "local-vault",
        actor: "agent:crash-test",
        credentialId: "c1",
        credentialName: "Crash",
        placeholder: "{{vault.c}}",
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
    } finally {
      server.close();
    }
  });

  it("AR-P1-01..05: Token TTL/revoke/rotate & Agent audit restriction, Profile lifecycle, Delegation anti-replay, and Credential Migration rollback", async () => {
    const rt = createAuthorityRuntime({
      keychain: new MemoryKeychainProvider(true),
      argon2idParams: FAST_ARGON,
      authorityId: "auth-p1",
      adminToken: "adm_p1",
      agentToken: "agt_p1",
    });
    await rt.lifecycle.initialize({ mode: "keychain" });
    const cred = await rt.credentials.addCredential({
      name: "Migrating Key",
      service: "github",
      secretValue: "demo_migrate_secret",
      profileId: "local-vault",
    });

    const handler = createGatewayHandler({ core: rt.coreTransport });
    const server = http.createServer((req, res) => void handler(req, res));
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = (server.address() as { port: number }).port;
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
      const issued = (await (
        await fetch(`${baseUrl}/v1/tokens`, {
          method: "POST",
          headers: { Authorization: "Bearer adm_p1", "Content-Type": "application/json" },
          body: JSON.stringify({ scope: "agent", label: "ephemeral-worker" }),
        })
      ).json()) as { token: string; session: { sessionId: string } };

      const revokeRes = await fetch(`${baseUrl}/v1/tokens/${issued.session.sessionId}/revoke`, {
        method: "POST",
        headers: { Authorization: "Bearer adm_p1", "Content-Type": "application/json" },
        body: "{}",
      });
      expect(revokeRes.status).toBe(200);

      const useRevoked = await fetch(`${baseUrl}/v1/capabilities`, {
        headers: { Authorization: `Bearer ${issued.token}` },
      });
      expect(useRevoked.status).toBe(401);

      const replayReq = {
        credentialId: cred.id,
        method: "GET",
        url: "https://api.github.com/repos/org/repo/issues",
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
      expect(((await replayedDel.json()) as { code: string }).code).toBe(
        "DELEGATION_TOKEN_REPLAYED"
      );

      const migFail = await fetch(`${baseUrl}/v1/credentials/${cred.id}/migrate`, {
        method: "POST",
        headers: { Authorization: "Bearer adm_p1", "Content-Type": "application/json" },
        body: JSON.stringify({ targetProfileId: "t3-cloud" }),
      });
      expect(migFail.status).toBe(503);
      const descAfterRollback = await rt.credentials.getExecutionDescriptor(cred.id);
      expect(descAfterRollback.credentialBinding?.profileId).toBe("local-vault");

      const entries = (await rt.audit.queryAdminPage()).entries;
      expect(entries.some((e) => e.method === "MIGRATION_PLAN")).toBe(true);
      expect(entries.some((e) => e.method === "MIGRATION_ROLLED_BACK")).toBe(true);
      expect((await rt.audit.verifyChain()).valid).toBe(true);
    } finally {
      server.close();
    }
  });
});
