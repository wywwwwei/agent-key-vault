import { describe, expect, it } from "vitest";
import * as http from "node:http";
import { VaultdClientTransport as RemoteIsolatedProxyBackend } from "../packages/clients/shared/vaultdClientTransport";
import { handleMcpMessage } from "../packages/clients/mcp/handler";
import { createIsolatedDaemonHandler } from "../packages/vaultd/src/api/server";
import { EnclaveVault } from "../packages/vaultd/src/application/enclaveVault";
import { createDefaultProfileRouter } from "../packages/vaultd/src/bootstrap/daemonMain";
import { TokenSessionManager } from "../packages/vaultd/src/domain/tokenSessions";
import type { CredentialPolicy } from "../packages/vaultd/src/domain/types";
import { createMemoryStore } from "../packages/vaultd/src/infrastructure/storage";
import { VaultBackendRegistry } from "../packages/vaultd/src/profiles/vaultBackend";

const POLICY: CredentialPolicy = {
  flags: {
    readOnly: true,
    allowRead: true,
    allowCommentOrLabel: false,
    allowWrite: false,
    blockDelete: true,
    enforceEgressAllowlist: true,
  },
  allowedHosts: ["api.github.com"],
  allowedPathPrefixes: ["/repos/"],
  blockedPathPatterns: [],
  rateLimitPerMinute: 50,
};

describe("Caller-Scoped Audit & Cursor Pagination (U06 / M03)", () => {
  it("restricts /v1/audit to Admin with cursor pagination while /v1/audit/self isolates each Agent caller and powers MCP", async () => {
    const vault = new EnclaveVault(createMemoryStore());
    await vault.initialize({ masterPassword: "ScopedAuditTestPassword#2026" });

    const registry = new VaultBackendRegistry(vault);
    const profileRouter = createDefaultProfileRouter(vault, registry);
    const tokenManager = new TokenSessionManager();

    const handler = createIsolatedDaemonHandler({
      vault,
      registry,
      profileRouter,
      tokenManager,
      authorityId: "auth-scoped-audit",
      adminToken: "adm_scoped_001",
      agentToken: "agt_default_001",
    });

    const server = http.createServer((req, res) => void handler(req, res));
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const port = (server.address() as { port: number }).port;
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
      const cred = await vault.addSecret({
        name: "GitHub Scoped",
        service: "github",
        secretValue: "ghp_scoped_audit_secret_1234",
        policy: POLICY,
      });

      const tokA = (await (
        await fetch(`${baseUrl}/v1/tokens`, {
          method: "POST",
          headers: { Authorization: "Bearer adm_scoped_001", "Content-Type": "application/json" },
          body: JSON.stringify({ scope: "agent", label: "agent-alpha" }),
        })
      ).json()) as { token: string; session: { sessionId: string } };

      const tokB = (await (
        await fetch(`${baseUrl}/v1/tokens`, {
          method: "POST",
          headers: { Authorization: "Bearer adm_scoped_001", "Content-Type": "application/json" },
          body: JSON.stringify({ scope: "agent", label: "agent-beta" }),
        })
      ).json()) as { token: string; session: { sessionId: string } };

      // Agent Alpha executes twice, Agent Beta executes once
      for (const target of [
        { token: tokA.token, url: "https://api.github.com/repos/alpha/1" },
        { token: tokA.token, url: "https://api.github.com/repos/alpha/2" },
        { token: tokB.token, url: "https://api.github.com/repos/beta/1" },
      ]) {
        const res = await fetch(`${baseUrl}/v1/proxy/execute`, {
          method: "POST",
          headers: { Authorization: `Bearer ${target.token}`, "Content-Type": "application/json" },
          body: JSON.stringify({
            credentialId: cred.id,
            method: "GET",
            url: target.url,
            dryRun: true,
          }),
        });
        expect(res.status).toBe(200);
      }

      // Agent token STILL cannot read full Admin /v1/audit
      const forbiddenFull = await fetch(`${baseUrl}/v1/audit`, {
        headers: { Authorization: `Bearer ${tokA.token}` },
      });
      expect(forbiddenFull.status).toBe(403);

      // Agent Alpha /v1/audit/self returns ONLY Alpha's entries (never Beta or VAULT_SEAL)
      const alphaSelf = (await (
        await fetch(`${baseUrl}/v1/audit/self`, {
          headers: { Authorization: `Bearer ${tokA.token}` },
        })
      ).json()) as { entries: Array<{ actor: string; sessionId?: string }> };
      expect(alphaSelf.entries.length).toBeGreaterThanOrEqual(4);
      expect(alphaSelf.entries.every((e) => e.actor === "agent:agent-alpha")).toBe(true);
      expect(alphaSelf.entries.some((e) => e.actor === "agent:agent-beta")).toBe(false);

      // MCP vault_audit_recent works with Agent token cleanly via /v1/audit/self
      const mcpRemote = new RemoteIsolatedProxyBackend({ baseUrl, token: tokB.token });
      const mcpResp = await handleMcpMessage(
        {
          jsonrpc: "2.0",
          id: 99,
          method: "tools/call",
          params: { name: "vault_audit_recent", arguments: { limit: 10 } },
        },
        mcpRemote
      );
      const mcpPayload = JSON.parse(
        ((mcpResp?.result as { content: Array<{ text: string }> }).content[0]).text
      ) as { scope: string; recentEntries: Array<{ actor: string }> };
      expect(mcpPayload.scope).toBe("agent");
      expect(mcpPayload.recentEntries.length).toBeGreaterThanOrEqual(2);
      expect(mcpPayload.recentEntries.every((e) => e.actor === "agent:agent-beta")).toBe(true);

      // Admin cursor pagination returns distinct slices across pages
      const page1 = (await (
        await fetch(`${baseUrl}/v1/audit?limit=3`, {
          headers: { Authorization: "Bearer adm_scoped_001" },
        })
      ).json()) as { entries: Array<{ seq: number }>; nextCursor: string | null; hasMore: boolean };
      expect(page1.entries).toHaveLength(3);
      expect(page1.hasMore).toBe(true);
      expect(page1.nextCursor).toBe(String(page1.entries[0].seq));

      const page2 = (await (
        await fetch(`${baseUrl}/v1/audit?limit=3&cursor=${page1.nextCursor}`, {
          headers: { Authorization: "Bearer adm_scoped_001" },
        })
      ).json()) as { entries: Array<{ seq: number }> };
      expect(page2.entries.length).toBeGreaterThan(0);
      expect(page2.entries.every((e) => e.seq < page1.entries[0].seq)).toBe(true);
    } finally {
      server.close();
    }
  });
});
