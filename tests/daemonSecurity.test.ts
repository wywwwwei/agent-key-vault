import { spawn } from "node:child_process";
import * as http from "node:http";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { EnclaveVault } from "../packages/vaultd/src/application/enclaveVault";
import { expandTildePath } from "../packages/vaultd/src/infrastructure/fileStore";
import { MemoryKeychainProvider } from "../packages/vaultd/src/infrastructure/keychainTypes";
import { createMemoryStore } from "../packages/vaultd/src/infrastructure/storage";
import { createIsolatedDaemonHandler } from "../packages/vaultd/src/api/server";

const FAST_ARGON = { t: 1, m: 1024, p: 1, dkLen: 32 };

describe("UI-P0-01, A06, N09 & UI-P0-08: Daemon Lifecycle & HTTP Security Boundaries", () => {
  let tempDir: string;

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), "akv-daemon-sec-"));
  });

  afterEach(() => {
    rmSync(tempDir, { recursive: true, force: true });
  });

  it("A06 & N09: enforces loopback Host, Origin, Cross-Site, Preflight, and Bearer Auth on daemon HTTP boundary", async () => {
    const vault = new EnclaveVault(createMemoryStore(), {
      keychain: new MemoryKeychainProvider(true),
      argon2idParams: FAST_ARGON,
    });
    const handler = createIsolatedDaemonHandler({
      vault,
      adminToken: "adm_sec_test_1234567890",
      agentToken: "agt_sec_test_1234567890",
      injectLoopbackAdminToken: true,
    });
    const server = http.createServer((req, res) => void handler(req, res));
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const port = (server.address() as { port: number }).port;
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
      // 1. Unauthenticated protected route rejected with 401
      const unauth = await fetch(`${baseUrl}/v1/status`);
      expect(unauth.status).toBe(401);

      // 2. Foreign Origin rejected with 403 and no CORS allow header
      const badOrigin = await fetch(`${baseUrl}/v1/status`, {
        headers: {
          Authorization: "Bearer adm_sec_test_1234567890",
          Origin: "https://evil.attacker.dev",
        },
      });
      expect(badOrigin.status).toBe(403);
      expect(badOrigin.headers.get("access-control-allow-origin")).toBeNull();

      // 3. Cross-site Sec-Fetch-Site rejected with 403
      const crossSite = await fetch(`${baseUrl}/v1/status`, {
        headers: {
          Authorization: "Bearer adm_sec_test_1234567890",
          "Sec-Fetch-Site": "cross-site",
        },
      });
      expect(crossSite.status).toBe(403);

      // 4. OPTIONS preflight from untrusted Origin rejected with 403 and no CORS allow header
      const badPreflight = await fetch(`${baseUrl}/v1/status`, {
        method: "OPTIONS",
        headers: { Origin: "https://evil.attacker.dev" },
      });
      expect(badPreflight.status).toBe(403);
      expect(badPreflight.headers.get("access-control-allow-origin")).toBeNull();

      // 5. Foreign Host header rejected with 403 (DNS rebinding host header attack)
      const badHostStatus = await new Promise<number>((resolveStatus, reject) => {
        const req = http.request(
          {
            hostname: "127.0.0.1",
            port,
            path: "/v1/status",
            method: "GET",
            headers: {
              Host: "evil.attacker.dev:8787",
              Authorization: "Bearer adm_sec_test_1234567890",
            },
          },
          (res) => resolveStatus(res.statusCode || 0)
        );
        req.on("error", reject);
        req.end();
      });
      expect(badHostStatus).toBe(403);

      // 6. UI-P0-08: ~ path expansion & /v1/setup/mcp returns absolute paths without Admin Token
      expect(expandTildePath("~/.agent-key-vault/vault.json")).toBe(
        join(homedir(), ".agent-key-vault", "vault.json")
      );
      const setupRes = await fetch(`${baseUrl}/v1/setup/mcp`, {
        headers: { Authorization: "Bearer adm_sec_test_1234567890" },
      });
      expect(setupRes.status).toBe(200);
      const setupJson = (await setupRes.json()) as {
        mcpEntryPath: string;
        configJson: string;
      };
      expect(setupJson.mcpEntryPath).toContain("dist/mcp/server.mjs");
      expect(setupJson.configJson).not.toContain("adm_sec_test_1234567890");
    } finally {
      server.close();
    }
  });

  it("UI-P0-01: built dist/daemon/server.mjs starts a single listener and survives without EADDRINUSE", async () => {
    const bundlePath = resolve(process.cwd(), "dist/daemon/server.mjs");
    if (!existsSync(bundlePath)) {
      return;
    }

    // Reserve an ephemeral free port cleanly, then close it before spawning daemon
    const probe = http.createServer();
    await new Promise<void>((r) => probe.listen(0, "127.0.0.1", r));
    const port = (probe.address() as { port: number }).port;
    await new Promise<void>((r) => probe.close(() => r()));

    const child = spawn("node", [bundlePath], {
      env: {
        ...process.env,
        AGENT_VAULT_PORT: String(port),
        AGENT_VAULT_PATH: join(tempDir, "daemon-smoke.json"),
        AGENT_VAULT_DISABLE_KEYCHAIN: "1",
        AGENT_VAULT_ADMIN_TOKEN: "adm_smoke_token_123",
        AGENT_VAULT_AGENT_TOKEN: "agt_smoke_token_123",
      },
      stdio: ["ignore", "pipe", "pipe"],
    });

    let stderr = "";
    child.stderr.on("data", (d) => {
      stderr += String(d);
    });

    try {
      const deadline = Date.now() + 5000;
      let listening = false;
      while (Date.now() < deadline) {
        const matches = stderr.match(/Listening on http:\/\/127\.0\.0\.1:/g) ?? [];
        if (matches.length >= 1) {
          listening = true;
          break;
        }
        await new Promise((r) => setTimeout(r, 50));
      }
      expect(listening).toBe(true);
      await new Promise((r) => setTimeout(r, 200));
      const listenMatches = stderr.match(/Listening on /g) ?? [];
      expect(listenMatches).toHaveLength(1);
      expect(stderr).not.toContain("EADDRINUSE");

      const health = await fetch(`http://127.0.0.1:${port}/v1/health`, {
        headers: { Authorization: "Bearer adm_smoke_token_123" },
      });
      expect(health.status).toBe(200);
    } finally {
      child.kill("SIGTERM");
      await new Promise((r) => child.once("exit", r));
    }
  });
});
