import { createHash, randomBytes } from "node:crypto";
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import type * as http from "node:http";
import * as path from "node:path";
import { describe, expect, it } from "vitest";
import type { RemoteEnvelopeV1, VaultStorePort } from "@agent-key-vault/profile-spi";
import { startIsolatedDaemon } from "../packages/vaultd/src/bootstrap/daemonMain";
import type { DnsResolver, PinnedFetch } from "../packages/vaultd/src/infrastructure";

interface UpstreamObservation {
  caseId: string;
  hitCount: number;
  method: string;
  path: string;
  authorizationPresent: boolean;
  authorizationSha256: string | null;
}

class FileBackedRemoteCasStore implements VaultStorePort {
  private readonly storePath: string;
  public failWrites = false;

  constructor(storePath: string) {
    this.storePath = storePath;
  }

  private loadAll(): Record<string, RemoteEnvelopeV1> {
    if (!existsSync(this.storePath)) return {};
    return JSON.parse(readFileSync(this.storePath, "utf8")) as Record<string, RemoteEnvelopeV1>;
  }

  private saveAll(data: Record<string, RemoteEnvelopeV1>): void {
    writeFileSync(this.storePath, JSON.stringify(data, null, 2), { mode: 0o600 });
  }

  async putRemoteEnvelope(envelope: RemoteEnvelopeV1): Promise<RemoteEnvelopeV1> {
    if (this.failWrites) {
      throw new Error("Simulated CAS storage outage before VERIFY/COMMIT");
    }
    const all = this.loadAll();
    all[envelope.objectId] = envelope;
    this.saveAll(all);
    return envelope;
  }

  async getRemoteEnvelope(objectId: string): Promise<RemoteEnvelopeV1 | null> {
    const all = this.loadAll();
    return all[objectId] ?? null;
  }

  async deleteRemoteEnvelope(objectId: string): Promise<void> {
    const all = this.loadAll();
    delete all[objectId];
    this.saveAll(all);
  }

  async getEnvelope(credentialId: string): Promise<import("@agent-key-vault/profile-spi").SealedCiphertextRecord | null> {
    const raw = this.loadAll()[credentialId] as unknown as import("@agent-key-vault/profile-spi").SealedCiphertextRecord | undefined;
    return raw ?? null;
  }

  async putEnvelope(record: import("@agent-key-vault/profile-spi").SealedCiphertextRecord): Promise<import("@agent-key-vault/profile-spi").SealedCiphertextRecord> {
    if (this.failWrites) {
      throw new Error("Simulated CAS storage outage before VERIFY/COMMIT");
    }
    const all = this.loadAll();
    all[record.credentialId] = record as unknown as RemoteEnvelopeV1;
    this.saveAll(all);
    return record;
  }

  async deleteEnvelope(credentialId: string): Promise<void> {
    const all = this.loadAll();
    delete all[credentialId];
    this.saveAll(all);
  }

  async ping(): Promise<{ ok: boolean; latencyMs: number; reason?: string }> {
    return { ok: !this.failWrites, latencyMs: 1 };
  }
}

class ControlledUpstreamFixture {
  private readonly observations = new Map<string, UpstreamObservation>();
  private readonly secret: string;

  constructor(secret: string) {
    this.secret = secret;
  }

  getObservation(caseId: string): UpstreamObservation {
    return (
      this.observations.get(caseId) ?? {
        caseId,
        hitCount: 0,
        method: "",
        path: "",
        authorizationPresent: false,
        authorizationSha256: null,
      }
    );
  }

  private recordHit(caseId: string, method: string, reqPath: string, authHeader: string | undefined): void {
    const prev = this.getObservation(caseId);
    const authDigest = authHeader
      ? createHash("sha256").update(authHeader, "utf8").digest("hex")
      : null;
    this.observations.set(caseId, {
      caseId,
      hitCount: prev.hitCount + 1,
      method,
      path: reqPath,
      authorizationPresent: Boolean(authHeader),
      authorizationSha256: authDigest,
    });
  }

  createPinnedFetch(): PinnedFetch {
    return async (url, init) => {
      const parsed = new URL(url);
      const headers = new Headers(init?.headers);
      const caseId = headers.get("x-akv-test-id") || `auto_${parsed.pathname}`;
      const authHeader = headers.get("authorization") ?? undefined;
      const method = (init?.method || "GET").toUpperCase();

      if (parsed.pathname === "/__test__/observations" && method === "GET") {
        const targetCase = parsed.searchParams.get("caseId") || "";
        return new Response(JSON.stringify(this.getObservation(targetCase)), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }

      this.recordHit(caseId, method, parsed.pathname, authHeader);

      if (parsed.pathname === "/v1/allowed/inspect" && method === "GET") {
        const obs = this.getObservation(caseId);
        return new Response(
          JSON.stringify({
            caseId,
            method,
            path: parsed.pathname,
            authorizationPresent: obs.authorizationPresent,
            authorizationSha256: obs.authorizationSha256,
            hitCount: obs.hitCount,
          }),
          { status: 200, headers: { "content-type": "application/json" } }
        );
      }

      if (parsed.pathname === "/v1/allowed/echo-secret" && method === "GET") {
        const raw = this.secret;
        const urlEncoded = encodeURIComponent(raw);
        const b64 = Buffer.from(raw, "utf8").toString("base64");
        const b64url = Buffer.from(raw, "utf8").toString("base64url");
        return new Response(
          JSON.stringify({
            raw,
            jsonEscaped: JSON.stringify(raw),
            urlEncoded,
            b64,
            b64url,
            wrapped: `token=${raw};end`,
          }),
          { status: 200, headers: { "content-type": "application/json" } }
        );
      }

      if (parsed.pathname === "/v1/allowed/slow" && method === "GET") {
        await new Promise<void>((resolve, reject) => {
          const timer = setTimeout(resolve, 400);
          if (init?.signal) {
            if (init.signal.aborted) {
              clearTimeout(timer);
              reject(new DOMException("The operation was aborted.", "AbortError"));
              return;
            }
            init.signal.addEventListener(
              "abort",
              () => {
                clearTimeout(timer);
                reject(new DOMException("The operation was aborted.", "AbortError"));
              },
              { once: true }
            );
          }
        });
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }

      if (parsed.pathname === "/v1/allowed/large" && method === "GET") {
        return new Response("X".repeat(2_500_000), {
          status: 200,
          headers: { "content-type": "text/plain" },
        });
      }

      if (parsed.pathname === "/v1/redirect/same" && method === "GET") {
        return new Response("", {
          status: 302,
          headers: { location: "https://uat-api.example.test/v1/allowed/inspect" },
        });
      }

      if (parsed.pathname === "/v1/redirect/cross" && method === "GET") {
        return new Response("", {
          status: 302,
          headers: { location: "https://uat-cross.example.test/v1/allowed/inspect" },
        });
      }

      return new Response(JSON.stringify({ method, path: parsed.pathname }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    };
  }
}

class McpStdioClient {
  private readonly proc: ChildProcessWithoutNullStreams;
  private nextId = 1;
  private buffer = "";
  private readonly pending = new Map<
    number,
    { resolve: (value: unknown) => void; reject: (err: Error) => void }
  >();

  constructor(mcpEntry: string, env: NodeJS.ProcessEnv) {
    this.proc = spawn("node", [mcpEntry], {
      env,
      stdio: ["pipe", "pipe", "pipe"],
    });
    this.proc.stdout.on("data", (chunk: Buffer) => {
      this.buffer += chunk.toString("utf8");
      while (true) {
        const idx = this.buffer.indexOf("\n");
        if (idx === -1) break;
        const line = this.buffer.slice(0, idx).trim();
        this.buffer = this.buffer.slice(idx + 1);
        if (!line) continue;
        try {
          const msg = JSON.parse(line) as { id?: number; result?: unknown; error?: { message?: string } };
          if (typeof msg.id === "number" && this.pending.has(msg.id)) {
            const waiter = this.pending.get(msg.id)!;
            this.pending.delete(msg.id);
            if (msg.error) {
              waiter.reject(new Error(msg.error.message || "MCP RPC error"));
            } else {
              waiter.resolve(msg.result);
            }
          }
        } catch {
          // ignore non-JSON stderr/debug lines
        }
      }
    });
  }

  async request(method: string, params: Record<string, unknown> = {}): Promise<unknown> {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`MCP request ${method} timed out`));
      }, 10000);
      this.pending.set(id, {
        resolve: (val) => {
          clearTimeout(timer);
          resolve(val);
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(new Error(`${method}(${JSON.stringify(params).slice(0, 120)}): ${err.message}`));
        },
      });
      this.proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
    });
  }

  async callTool(name: string, args: Record<string, unknown> = {}): Promise<{
    isError?: boolean;
    text: string;
    json: Record<string, unknown>;
  }> {
    const res = (await this.request("tools/call", { name, arguments: args })) as {
      isError?: boolean;
      content?: Array<{ type: string; text?: string }>;
    };
    const text = res.content?.[0]?.text || "{}";
    let json: Record<string, unknown> = {};
    try {
      json = JSON.parse(text) as Record<string, unknown>;
    } catch {
      json = { rawText: text };
    }
    return { isError: res.isError, text, json };
  }

  close(): void {
    this.proc.kill("SIGTERM");
  }
}

async function closeHttpServer(
  server: (http.Server & { shutdown?: () => Promise<void> }) | undefined
): Promise<void> {
  if (!server) return;
  if (typeof server.shutdown === "function") {
    await server.shutdown();
    return;
  }
  server.closeAllConnections?.();
  await new Promise<void>((resolve) => server.close(() => resolve()));
}

async function runCli(
  cliEntry: string,
  args: string[],
  env: NodeJS.ProcessEnv,
  input?: string
): Promise<string> {
  return new Promise((resolve, reject) => {
    const proc = spawn("node", [cliEntry, ...args], {
      env,
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      proc.kill("SIGTERM");
      reject(new Error(`CLI ${args.join(" ")} timed out. stderr=${stderr}`));
    }, 20000);
    proc.stdout.on("data", (d: Buffer) => {
      stdout += d.toString("utf8");
    });
    proc.stderr.on("data", (d: Buffer) => {
      stderr += d.toString("utf8");
    });
    proc.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
    proc.on("close", (code) => {
      clearTimeout(timer);
      if (code === 0) {
        resolve(stdout);
      } else {
        reject(new Error(`CLI ${args.join(" ")} exited ${code}: ${stderr || stdout}`));
      }
    });
    if (input !== undefined) {
      proc.stdin.write(input);
    }
    proc.stdin.end();
  });
}

describe("User-Perspective Multi-Client Closed-Loop UAT (Section 4)", () => {
  it("executes Web, MCP, CLI, Audit, Token, and Restart closed-loop end-to-end", async () => {
    const tmpRoot = mkdtempSync("/tmp/akv-uat-");
    mkdirSync(tmpRoot, { mode: 0o700, recursive: true });
    const vaultFile = path.join(tmpRoot, "vault.json");
    const casPath = path.join(tmpRoot, "remote-cas.json");

    // Ensure MCP & CLI entrypoints work even in CI where `npm test` runs before `npm run build:all`
    const esbuild = await import("esbuild");
    let mcpEntry = path.resolve("dist/mcp/server.mjs");
    if (!existsSync(mcpEntry)) {
      mcpEntry = path.join(tmpRoot, "mcp-server.mjs");
      await esbuild.build({
        entryPoints: ["packages/clients/mcp/server.ts"],
        bundle: true,
        platform: "node",
        format: "esm",
        outfile: mcpEntry,
        external: ["@terminal3/t3n-sdk"],
      });
    }
    let cliEntry = path.resolve("dist/cli/vault.mjs");
    if (!existsSync(cliEntry)) {
      cliEntry = path.join(tmpRoot, "vault-cli.mjs");
      await esbuild.build({
        entryPoints: ["packages/clients/cli/vaultCli.ts"],
        bundle: true,
        platform: "node",
        format: "esm",
        outfile: cliEntry,
        external: ["@terminal3/t3n-sdk"],
      });
    }
    const masterPass = "UatMasterPassw0rd!2026";
    const syntheticSecret = `akv_uat_${randomBytes(18).toString("hex")}`;
    const expectedAuthDigest = createHash("sha256")
      .update(`Bearer ${syntheticSecret}`, "utf8")
      .digest("hex");

    const fixture = new ControlledUpstreamFixture(syntheticSecret);
    const casStore = new FileBackedRemoteCasStore(casPath);
    const dnsResolver: DnsResolver = async (hostname) => {
      if (hostname === "uat-api.example.test") return [{ address: "93.184.216.34", family: 4 }];
      if (hostname === "uat-cross.example.test") return [{ address: "93.184.216.35", family: 4 }];
      if (hostname === "example.com") return [{ address: "93.184.216.34", family: 4 }];
      return [];
    };

    const adminToken = `adm_${randomBytes(24).toString("base64url")}`;
    const bootstrapAgentToken = `agt_${randomBytes(24).toString("base64url")}`;
    process.env.AGENT_VAULT_PORT = "0";
    process.env.AGENT_VAULT_HOST = "127.0.0.1";
    process.env.AGENT_VAULT_ADMIN_TOKEN = adminToken;
    process.env.AGENT_VAULT_AGENT_TOKEN = bootstrapAgentToken;
    process.env.AGENT_VAULT_DISABLE_UDS = "0";

    let daemon = await startIsolatedDaemon({
      vaultFilePath: vaultFile,
      remoteStorePort: casStore,
      dnsResolver,
      pinnedFetch: fixture.createPinnedFetch(),
    });

    let mcpClient: McpStdioClient | null = null;
    try {
      const addr = daemon.address();
      if (!addr || typeof addr === "string") throw new Error("Expected TCP address");
      const baseUrl = `http://127.0.0.1:${addr.port}`;

      // Verify 0600 UDS socket created by default
      expect(statSync(`${vaultFile}.core.sock`).mode & 0o777).toBe(0o600);

      const adminFetch = async (urlPath: string, init: RequestInit = {}) => {
        const headers = new Headers(init.headers);
        headers.set("Authorization", `Bearer ${adminToken}`);
        if (init.body && !headers.has("Content-Type")) {
          headers.set("Content-Type", "application/json");
        }
        return fetch(`${baseUrl}${urlPath}`, { ...init, headers });
      };

      // =======================================================================
      // PHASE A: Web Control Plane Setup & Dry-Run (WEB-UAT-01..04)
      // =======================================================================
      const webHtmlRes = await fetch(`${baseUrl}/`);
      const webHtml = await webHtmlRes.text();
      if (existsSync(path.resolve("dist/web/index.html"))) {
        expect(webHtmlRes.status).toBe(200);
        expect(webHtml).toContain("x-vaultd-admin-token");
      } else {
        expect(webHtmlRes.status).toBe(401);
      }
      expect(webHtml).not.toContain(bootstrapAgentToken);
      expect(webHtml).not.toContain(syntheticSecret);

      const initRes = await adminFetch("/v1/init", {
        method: "POST",
        body: JSON.stringify({
          masterPassword: masterPass,
          kdfAlgorithm: "argon2id",
        }),
      });
      expect(initRes.status).toBe(200);
      const initStatus = (await initRes.json()) as { initialized: boolean; locked: boolean };
      expect(initStatus.initialized).toBe(true);
      expect(initStatus.locked).toBe(false);

      const policyPayload = {
        flags: {
          readOnly: true,
          allowRead: true,
          allowCommentOrLabel: false,
          allowWrite: false,
          blockDelete: true,
          enforceEgressAllowlist: true,
        },
        allowedHosts: ["uat-api.example.test"],
        allowedPathPrefixes: ["/v1/allowed/", "/v1/redirect/"],
        blockedPathPatterns: ["/v1/admin", "/v1/delete", "/v1/keys", "/v1/hooks", "/v1/transfer"],
        rateLimitPerMinute: 20,
      };

      const addRes = await adminFetch("/v1/secrets", {
        method: "POST",
        body: JSON.stringify({
          name: "AKV E2E Main Credential",
          service: "custom",
          secretValue: syntheticSecret,
          headerName: "Authorization",
          headerPrefix: "Bearer ",
          policy: policyPayload,
        }),
      });
      expect(addRes.status).toBe(201);
      const addPayload = (await addRes.json()) as {
        secret?: {
          id: string;
          placeholder: string;
          credentialBinding?: {
            bindingRevision: number;
            storageRef: { providerId: string };
          };
        };
        id?: string;
        placeholder?: string;
        credentialBinding?: {
          bindingRevision: number;
          storageRef: { providerId: string };
        };
      };
      const created = addPayload.secret ?? (addPayload as {
        id: string;
        placeholder: string;
        credentialBinding?: {
          bindingRevision: number;
          storageRef: { providerId: string };
        };
      });
      const credId = created.id;
      expect(created.credentialBinding?.storageRef.providerId).toBe("local-vault");

      // Secret listing must NEVER contain plaintext secret
      const listRes = await adminFetch("/v1/secrets");
      const listText = await listRes.text();
      expect(listText).not.toContain(syntheticSecret);

      // WEB-UAT-01: Allowed Dry-Run
      const dryAllowedRes = await adminFetch("/v1/proxy/execute", {
        method: "POST",
        body: JSON.stringify({
          credentialId: credId,
          method: "GET",
          url: "https://uat-api.example.test/v1/allowed/inspect",
          headers: { "x-akv-test-id": "web-dryrun-allowed-001" },
          dryRun: true,
        }),
      });
      const dryAllowed = (await dryAllowedRes.json()) as { outcome: string; sent: boolean };
      expect(dryAllowed.outcome).toBe("validated-not-sent");
      expect(dryAllowed.sent).toBe(false);
      expect(fixture.getObservation("web-dryrun-allowed-001").hitCount).toBe(0);

      // WEB-UAT-02: Invalid Host Dry-Run
      const dryHostRes = await adminFetch("/v1/proxy/execute", {
        method: "POST",
        body: JSON.stringify({
          credentialId: credId,
          method: "GET",
          url: "https://example.com/v1/allowed/inspect",
          headers: { "x-akv-test-id": "web-dryrun-host-002" },
          dryRun: true,
        }),
      });
      const dryHost = (await dryHostRes.json()) as { outcome: string; sent: boolean };
      expect(dryHost.outcome).toBe("denied");
      expect(dryHost.sent).toBe(false);
      expect(fixture.getObservation("web-dryrun-host-002").hitCount).toBe(0);

      // WEB-UAT-03: Blocked Path Dry-Run
      const dryPathRes = await adminFetch("/v1/proxy/execute", {
        method: "POST",
        body: JSON.stringify({
          credentialId: credId,
          method: "GET",
          url: "https://uat-api.example.test/v1/admin/inspect",
          headers: { "x-akv-test-id": "web-dryrun-path-003" },
          dryRun: true,
        }),
      });
      const dryPath = (await dryPathRes.json()) as { outcome: string; sent: boolean };
      expect(dryPath.outcome).toBe("denied");
      expect(dryPath.sent).toBe(false);
      expect(fixture.getObservation("web-dryrun-path-003").hitCount).toBe(0);

      // WEB-UAT-04: DELETE Dry-Run
      const dryDelRes = await adminFetch("/v1/proxy/execute", {
        method: "POST",
        body: JSON.stringify({
          credentialId: credId,
          method: "DELETE",
          url: "https://uat-api.example.test/v1/allowed/resource",
          headers: { "x-akv-test-id": "web-dryrun-del-004" },
          dryRun: true,
        }),
      });
      const dryDel = (await dryDelRes.json()) as { outcome: string; sent: boolean };
      expect(dryDel.outcome).toBe("denied");
      expect(dryDel.sent).toBe(false);
      expect(fixture.getObservation("web-dryrun-del-004").hitCount).toBe(0);

      // Issue short-lived E2E Agent Token
      const tokRes = await adminFetch("/v1/tokens", {
        method: "POST",
        body: JSON.stringify({
          label: "e2e-mcp-agent",
          scope: "agent",
          ttlMs: 3600_000,
        }),
      });
      expect(tokRes.status).toBe(201);
      const tokData = (await tokRes.json()) as {
        token: string;
        session: { sessionId: string };
      };
      const e2eAgentToken = tokData.token;
      const e2eTokenId = tokData.session.sessionId;

      // =======================================================================
      // PHASE B: MCP Client Real Execution (MCP-UAT-01..10)
      // =======================================================================
      const mcpEnv: NodeJS.ProcessEnv = {
        ...process.env,
        HOME: tmpRoot,
        AGENT_VAULT_PATH: vaultFile,
        AGENT_VAULT_REMOTE_URL: baseUrl,
        AGENT_VAULT_REMOTE_TOKEN: e2eAgentToken,
      };
      delete mcpEnv.AGENT_VAULT_ADMIN_TOKEN;

      mcpClient = new McpStdioClient(mcpEntry, mcpEnv);
      await mcpClient.request("initialize", {
        protocolVersion: "2024-11-05",
        capabilities: {},
        clientInfo: { name: "uat-runner", version: "1.0.0" },
      });

      const caps = await mcpClient.callTool("vault_list_capabilities");
      expect(caps.text).toContain(credId);
      expect(caps.text).toContain(created.placeholder);
      expect(caps.text).not.toContain(syntheticSecret);
      expect(caps.text).not.toContain(adminToken);

      // MCP-UAT-01: Real Allowed Request + SHA-256 Auth Digest Verification
      const mcpAllowed = await mcpClient.callTool("vault_http_request", {
        credentialId: credId,
        method: "GET",
        url: "https://uat-api.example.test/v1/allowed/inspect",
        headers: { "x-akv-test-id": "mcp-allowed-001" },
      });
      expect(mcpAllowed.json.allowed).toBe(true);
      expect(mcpAllowed.json.outcome).toBe("succeeded");
      expect(mcpAllowed.json.sent).toBe(true);
      expect(mcpAllowed.text).not.toContain(syntheticSecret);
      const obs01 = fixture.getObservation("mcp-allowed-001");
      expect(obs01.hitCount).toBe(1);
      expect(obs01.authorizationSha256).toBe(expectedAuthDigest);

      // MCP-UAT-02: Protected Header Override Denied
      const mcpOverride = await mcpClient.callTool("vault_http_request", {
        credentialId: credId,
        method: "GET",
        url: "https://uat-api.example.test/v1/allowed/inspect",
        headers: {
          Authorization: "Bearer attacker-controlled-value",
          "x-akv-test-id": "mcp-header-override-001",
        },
      });
      expect(mcpOverride.json.outcome).toBe("denied");
      expect(mcpOverride.json.sent).toBe(false);
      expect(mcpOverride.text).toContain("PROTECTED_HEADER_OVERRIDE");
      expect(fixture.getObservation("mcp-header-override-001").hitCount).toBe(0);

      // MCP-UAT-03: Invalid Host Denied
      const mcpBadHost = await mcpClient.callTool("vault_http_request", {
        credentialId: credId,
        method: "GET",
        url: "https://example.com/v1/allowed/inspect",
        headers: { "x-akv-test-id": "mcp-bad-host-003" },
      });
      expect(mcpBadHost.json.outcome).toBe("denied");
      expect(mcpBadHost.json.sent).toBe(false);
      expect(fixture.getObservation("mcp-bad-host-003").hitCount).toBe(0);

      // MCP-UAT-04: Blocked Path Denied
      const mcpBadPath = await mcpClient.callTool("vault_http_request", {
        credentialId: credId,
        method: "GET",
        url: "https://uat-api.example.test/v1/admin/inspect",
        headers: { "x-akv-test-id": "mcp-bad-path-004" },
      });
      expect(mcpBadPath.json.outcome).toBe("denied");
      expect(mcpBadPath.json.sent).toBe(false);
      expect(fixture.getObservation("mcp-bad-path-004").hitCount).toBe(0);

      // MCP-UAT-05: Read-Only POST & Hard-Blocked DELETE
      const mcpPost = await mcpClient.callTool("vault_http_request", {
        credentialId: credId,
        method: "POST",
        url: "https://uat-api.example.test/v1/allowed/inspect",
        headers: { "x-akv-test-id": "mcp-post-005" },
      });
      expect(mcpPost.json.outcome).toBe("denied");
      expect(mcpPost.json.sent).toBe(false);
      expect(fixture.getObservation("mcp-post-005").hitCount).toBe(0);

      const mcpDelete = await mcpClient.callTool("vault_http_request", {
        credentialId: credId,
        method: "DELETE",
        url: "https://uat-api.example.test/v1/allowed/resource",
        headers: { "x-akv-test-id": "mcp-delete-005" },
      });
      expect(mcpDelete.json.outcome).toBe("denied");
      expect(mcpDelete.json.sent).toBe(false);
      expect(fixture.getObservation("mcp-delete-005").hitCount).toBe(0);

      // MCP-UAT-06: SSRF Block
      for (const ssrfUrl of [
        "https://127.0.0.1/",
        "https://[::1]/",
        "https://169.254.169.254/latest/meta-data/",
        "https://100.64.0.1/",
      ]) {
        const ssrfRes = await mcpClient.callTool("vault_http_request", {
          credentialId: credId,
          method: "GET",
          url: ssrfUrl,
        });
        expect(ssrfRes.json.outcome).toBe("denied");
        expect(ssrfRes.json.sent).toBe(false);
      }

      // MCP-UAT-07: Response Scrubber (raw, JSON-escaped, URL-encoded, Base64, Base64url)
      const mcpScrub = await mcpClient.callTool("vault_http_request", {
        credentialId: credId,
        method: "GET",
        url: "https://uat-api.example.test/v1/allowed/echo-secret",
        headers: { "x-akv-test-id": "mcp-scrub-001" },
      });
      expect(mcpScrub.json.outcome).toBe("succeeded");
      expect(mcpScrub.json.sent).toBe(true);
      expect(fixture.getObservation("mcp-scrub-001").hitCount).toBe(1);
      expect(mcpScrub.text).not.toContain(syntheticSecret);
      expect(mcpScrub.text).not.toContain(encodeURIComponent(syntheticSecret));
      expect(mcpScrub.text).not.toContain(Buffer.from(syntheticSecret, "utf8").toString("base64"));
      expect(mcpScrub.text).not.toContain(Buffer.from(syntheticSecret, "utf8").toString("base64url"));

      // MCP-UAT-09: Timeout & Oversized Response -> failed-after-send
      const mcpSlow = await mcpClient.callTool("vault_http_request", {
        credentialId: credId,
        method: "GET",
        url: "https://uat-api.example.test/v1/allowed/slow",
        headers: { "x-akv-test-id": "mcp-slow-009" },
        timeoutMs: 80,
      });
      expect(mcpSlow.json.sent).toBe(true);
      expect(["failed-after-send", "unknown"]).toContain(mcpSlow.json.outcome);
      expect(fixture.getObservation("mcp-slow-009").hitCount).toBe(1);

      const mcpLarge = await mcpClient.callTool("vault_http_request", {
        credentialId: credId,
        method: "GET",
        url: "https://uat-api.example.test/v1/allowed/large",
        headers: { "x-akv-test-id": "mcp-large-009" },
      });
      expect(mcpLarge.json.sent).toBe(true);
      expect(["failed-after-send", "unknown"]).toContain(mcpLarge.json.outcome);
      expect(fixture.getObservation("mcp-large-009").hitCount).toBe(1);

      // MCP-UAT-10: Redirect Disabled by Default (first hop hit, redirect target NOT hit)
      const mcpRedir = await mcpClient.callTool("vault_http_request", {
        credentialId: credId,
        method: "GET",
        url: "https://uat-api.example.test/v1/redirect/same",
        headers: { "x-akv-test-id": "mcp-redirect-010" },
      });
      expect(mcpRedir.json.sent).toBe(true);
      expect(mcpRedir.json.allowed).toBe(false);
      expect(fixture.getObservation("mcp-redirect-010").hitCount).toBe(1);

      // =======================================================================
      // PHASE C: Audit Reconciliation (AUDIT-UAT-01..02)
      // =======================================================================
      const callerAudit = await mcpClient.callTool("vault_audit_recent", { limit: 50 });
      expect(callerAudit.text).toContain("caller-self");
      expect(callerAudit.text).toContain("agent:e2e-mcp-agent");
      expect(callerAudit.text).toContain("https://uat-api.example.test/v1/allowed/inspect");
      // Caller-scoped audit must NOT expose Web Admin init/dry-run/token operations
      expect(callerAudit.text).not.toContain("VALIDATED_NOT_SENT");
      expect(callerAudit.text).not.toContain("attacker-controlled-value");
      expect(callerAudit.text).not.toContain(syntheticSecret);

      const fullAuditRes = await adminFetch("/v1/audit?limit=100");
      const fullAuditText = await fullAuditRes.text();
      expect(fullAuditText).not.toContain(syntheticSecret);
      expect(fullAuditText).not.toContain("attacker-controlled-value");
      const fullAudit = JSON.parse(fullAuditText) as {
        entries: Array<{ intentSeq?: number; phase?: string; outcome?: string; targetUrl?: string }>;
      };
      // Verify single terminal per intentSeq
      const terminalsByIntent = new Map<number, number>();
      for (const e of fullAudit.entries) {
        if (
          typeof e.intentSeq === "number" &&
          (e.phase === "COMPLETED" ||
            e.phase === "FAILED" ||
            e.phase === "DENIED" ||
            e.phase === "UNKNOWN" ||
            e.phase === "VALIDATED_NOT_SENT")
        ) {
          terminalsByIntent.set(e.intentSeq, (terminalsByIntent.get(e.intentSeq) ?? 0) + 1);
        }
      }
      for (const count of terminalsByIntent.values()) {
        expect(count).toBe(1);
      }

      // =======================================================================
      // PHASE D: CLI Authority Control (CLI-UAT-01..03)
      // =======================================================================
      const cliEnv: NodeJS.ProcessEnv = {
        ...process.env,
        HOME: tmpRoot,
        AGENT_VAULT_PATH: vaultFile,
        AGENT_VAULT_DAEMON_URL: baseUrl,
        AGENT_VAULT_ADMIN_TOKEN: adminToken,
        AGENT_VAULT_TOKEN: e2eAgentToken,
      };
      const cliStatus = JSON.parse(await runCli(cliEntry, ["status"], cliEnv)) as {
        initialized: boolean;
        locked: boolean;
        secretCount: number;
      };
      expect(cliStatus.initialized).toBe(true);
      expect(cliStatus.locked).toBe(false);
      expect(cliStatus.secretCount).toBe(1);

      const cliDoctor = JSON.parse(await runCli(cliEntry, ["doctor"], cliEnv)) as {
        ok: boolean;
        secretCount: number;
      };
      expect(cliDoctor.ok).toBe(true);
      expect(cliDoctor.secretCount).toBe(1);

      // CLI-UAT-02: Lock via CLI -> MCP immediately denied before upstream
      await runCli(cliEntry, ["lock"], cliEnv);
      await expect(
        mcpClient.callTool("vault_http_request", {
          credentialId: credId,
          method: "GET",
          url: "https://uat-api.example.test/v1/allowed/inspect",
          headers: { "x-akv-test-id": "mcp-locked-002" },
        })
      ).rejects.toThrow(/locked|denied/i);
      expect(fixture.getObservation("mcp-locked-002").hitCount).toBe(0);

      // CLI-UAT-03: Unlock via CLI -> MCP recovers with new Intent
      await runCli(cliEntry, ["unlock"], { ...cliEnv, AGENT_VAULT_PASSWORD: masterPass });
      const mcpAfterUnlock = await mcpClient.callTool("vault_http_request", {
        credentialId: credId,
        method: "GET",
        url: "https://uat-api.example.test/v1/allowed/inspect",
        headers: { "x-akv-test-id": "mcp-unlocked-003" },
      });
      expect(mcpAfterUnlock.json.outcome).toBe("succeeded");
      expect(mcpAfterUnlock.json.sent).toBe(true);
      expect(fixture.getObservation("mcp-unlocked-003").hitCount).toBe(1);
      expect(fixture.getObservation("mcp-unlocked-003").authorizationSha256).toBe(expectedAuthDigest);

      // =======================================================================
      // PHASE E: Default Profile, Migration & Failure Rollback (CLI-UAT-04..06)
      // =======================================================================
      await runCli(cliEntry, ["profile-default", "remote-storage"], cliEnv);

      // Existing credential keeps local-vault
      const existingCheck = await adminFetch("/v1/secrets");
      const existingList = (await existingCheck.json()) as {
        secrets: Array<{ id: string; credentialBinding?: { storageRef: { providerId: string } } }>;
      };
      expect(existingList.secrets.find((s) => s.id === credId)?.credentialBinding?.storageRef.providerId).toBe(
        "local-vault"
      );

      // New credential uses new default remote-storage
      const addNewRes = await adminFetch("/v1/secrets", {
        method: "POST",
        body: JSON.stringify({
          name: "AKV E2E New Default Credential",
          service: "custom",
          secretValue: `akv_new_${randomBytes(10).toString("hex")}`,
          headerName: "Authorization",
          headerPrefix: "Bearer ",
          policy: policyPayload,
        }),
      });
      expect(addNewRes.status).toBe(201);
      const newCredPayload = (await addNewRes.json()) as {
        secret?: { credentialBinding?: { storageRef: { providerId: string } } };
        credentialBinding?: { storageRef: { providerId: string } };
      };
      const newCred = newCredPayload.secret ?? newCredPayload;
      expect(newCred.credentialBinding?.storageRef.providerId).toBe("remote-storage");

      // CLI-UAT-06: Migration fails when CAS errors -> old local-vault binding remains active
      casStore.failWrites = true;
      let migrateFailed = false;
      try {
        await runCli(cliEntry, ["migrate", credId, "remote-storage"], cliEnv);
      } catch {
        migrateFailed = true;
      }
      expect(migrateFailed).toBe(true);
      casStore.failWrites = false;

      const mcpAfterFailedMig = await mcpClient.callTool("vault_http_request", {
        credentialId: credId,
        method: "GET",
        url: "https://uat-api.example.test/v1/allowed/inspect",
        headers: { "x-akv-test-id": "mcp-post-fail-mig" },
      });
      expect(mcpAfterFailedMig.json.outcome).toBe("succeeded");
      expect(fixture.getObservation("mcp-post-fail-mig").authorizationSha256).toBe(expectedAuthDigest);

      // CLI-UAT-05: Explicit migration succeeds -> BindingV3 + RemoteEnvelopeV1 on disk CAS
      await runCli(cliEntry, ["migrate", credId, "remote-storage"], cliEnv);
      const casRaw = readFileSync(casPath, "utf8");
      expect(casRaw).not.toContain(syntheticSecret);
      expect(casRaw).toContain("ciphertext");

      const mcpAfterMig = await mcpClient.callTool("vault_http_request", {
        credentialId: credId,
        method: "GET",
        url: "https://uat-api.example.test/v1/allowed/inspect",
        headers: { "x-akv-test-id": "mcp-post-mig-ok" },
      });
      expect(mcpAfterMig.json.outcome).toBe("succeeded");
      expect(fixture.getObservation("mcp-post-mig-ok").authorizationSha256).toBe(expectedAuthDigest);

      // =======================================================================
      // MCP-UAT-08 + CLI-UAT-07: Rate Limit & Daemon Restart Persistence
      // =======================================================================
      const ratePatchRes = await adminFetch(`/v1/secrets/${credId}/policy`, {
        method: "PUT",
        body: JSON.stringify({
          policy: { ...policyPayload, rateLimitPerMinute: 3 },
        }),
      });
      expect(ratePatchRes.status).toBe(200);

      // Send 3 allowed requests in current rate window (note: earlier requests before patch count in current minute window if same key; wait or test exact boundary)
      // Let's restart daemon cleanly (CLI-UAT-07) and verify persistent state + rate window!
      mcpClient.close();
      mcpClient = null;
      await closeHttpServer(daemon);

      daemon = await startIsolatedDaemon({
        vaultFilePath: vaultFile,
        remoteStorePort: casStore,
        dnsResolver,
        pinnedFetch: fixture.createPinnedFetch(),
      });
      const addr2 = daemon.address();
      if (!addr2 || typeof addr2 === "string") throw new Error("Expected TCP address after restart");
      const baseUrl2 = `http://127.0.0.1:${addr2.port}`;

      const adminFetch2 = async (urlPath: string, init: RequestInit = {}) => {
        const headers = new Headers(init.headers);
        headers.set("Authorization", `Bearer ${adminToken}`);
        if (init.body && !headers.has("Content-Type")) {
          headers.set("Content-Type", "application/json");
        }
        return fetch(`${baseUrl2}${urlPath}`, { ...init, headers });
      };

      const cliEnv2 = { ...cliEnv, AGENT_VAULT_DAEMON_URL: baseUrl2 };
      const mcpEnv2 = { ...mcpEnv, AGENT_VAULT_REMOTE_URL: baseUrl2 };

      // Unlock restarted daemon
      await runCli(cliEntry, ["unlock"], { ...cliEnv2, AGENT_VAULT_PASSWORD: masterPass });
      const statusAfterRestart = JSON.parse(await runCli(cliEntry, ["status"], cliEnv2)) as {
        initialized: boolean;
        locked: boolean;
        secretCount: number;
      };
      expect(statusAfterRestart.initialized).toBe(true);
      expect(statusAfterRestart.locked).toBe(false);
      expect(statusAfterRestart.secretCount).toBe(2);

      // Reconnect MCP and verify Rate Limit preserved across restart (already > 3 calls in minute -> denied!)
      mcpClient = new McpStdioClient(mcpEntry, mcpEnv2);
      await mcpClient.request("initialize", {
        protocolVersion: "2024-11-05",
        capabilities: {},
        clientInfo: { name: "uat-runner-restarted", version: "1.0.0" },
      });

      const mcpRateLimited = await mcpClient.callTool("vault_http_request", {
        credentialId: credId,
        method: "GET",
        url: "https://uat-api.example.test/v1/allowed/inspect",
        headers: { "x-akv-test-id": "mcp-rate-limit-restart" },
      });
      expect(mcpRateLimited.json.outcome).toBe("denied");
      expect(mcpRateLimited.json.sent).toBe(false);
      expect(fixture.getObservation("mcp-rate-limit-restart").hitCount).toBe(0);

      // =======================================================================
      // TOKEN-UAT-01..02: Token Revocation & New Token Recovery
      // =======================================================================
      const revokeRes = await adminFetch2(`/v1/tokens/${e2eTokenId}/revoke`, { method: "POST", body: "{}" });
      expect(revokeRes.status).toBe(200);

      await expect(
        mcpClient.callTool("vault_http_request", {
          credentialId: credId,
          method: "GET",
          url: "https://uat-api.example.test/v1/allowed/inspect",
          headers: { "x-akv-test-id": "mcp-revoked-token" },
        })
      ).rejects.toThrow(/401|unauthorized|revoked|expired|denied/i);
      expect(fixture.getObservation("mcp-revoked-token").hitCount).toBe(0);

      // Issue fresh Agent Token and recover
      const tokRes2 = await adminFetch2("/v1/tokens", {
        method: "POST",
        body: JSON.stringify({ label: "e2e-mcp-agent-2", scope: "agent", ttlSeconds: 3600 }),
      });
      expect(tokRes2.status).toBe(201);
      const tokData2 = (await tokRes2.json()) as { token: string };

      mcpClient.close();
      mcpClient = new McpStdioClient(mcpEntry, {
        ...mcpEnv2,
        AGENT_VAULT_REMOTE_TOKEN: tokData2.token,
      });
      await mcpClient.request("initialize", {
        protocolVersion: "2024-11-05",
        capabilities: {},
        clientInfo: { name: "uat-runner-token2", version: "1.0.0" },
      });
      const caps2 = await mcpClient.callTool("vault_list_capabilities");
      expect(caps2.text).toContain(credId);
    } finally {
      if (mcpClient) mcpClient.close();
      await closeHttpServer(daemon);
      rmSync(tmpRoot, { recursive: true, force: true });
    }
  }, 60000);
});
