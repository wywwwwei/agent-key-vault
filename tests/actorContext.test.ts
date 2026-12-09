import { describe, expect, it } from "vitest";
import * as http from "node:http";
import { createIsolatedDaemonHandler } from "../packages/vaultd/src/api/server";
import { EnclaveVault } from "../packages/vaultd/src/application/enclaveVault";
import { createDefaultProfileRouter } from "../packages/vaultd/src/bootstrap/daemonMain";
import { TokenSessionManager } from "../packages/vaultd/src/domain/tokenSessions";
import type { AuditEntry, CredentialPolicy } from "../packages/vaultd/src/domain/types";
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
  rateLimitPerMinute: 20,
};

describe("ActorContext End-to-End Propagation (C06 / U05)", () => {
  it("propagates authenticated actorId, sessionId, tokenId, and scope through ProfileRouter into Audit without adapter overwrite", async () => {
    const store = createMemoryStore();
    const vault = new EnclaveVault(store);
    await vault.initialize({ masterPassword: "ActorContextPropPass#2026" });

    const registry = new VaultBackendRegistry(vault);
    const profileRouter = createDefaultProfileRouter(vault, registry);
    const tokenManager = new TokenSessionManager();

    const handler = createIsolatedDaemonHandler({
      vault,
      registry,
      profileRouter,
      tokenManager,
      authorityId: "auth-actor-prop",
      adminToken: "adm_actor_test_001",
      agentToken: "agt_actor_default_001",
    });

    const server = http.createServer((req, res) => void handler(req, res));
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const addr = server.address() as { port: number };
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      // Issue a dedicated scoped agent token with label "planner-alpha"
      const tokenResp = await fetch(`${baseUrl}/v1/tokens`, {
        method: "POST",
        headers: {
          Authorization: "Bearer adm_actor_test_001",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ scope: "agent", label: "planner-alpha" }),
      });
      expect(tokenResp.status).toBe(201);
      const issued = (await tokenResp.json()) as {
        token: string;
        session: { sessionId: string; label: string; scope: "agent" };
      };

      const cred = await vault.addSecret({
        name: "GitHub Actor Prop",
        service: "github",
        secretValue: "ghp_actor_prop_secret_9876",
        policy: POLICY,
      });

      const execResp = await fetch(`${baseUrl}/v1/proxy/execute`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${issued.token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          credentialId: cred.id,
          actor: "forged-spoof-actor",
          method: "GET",
          url: "https://api.github.com/repos/org/repo/issues",
          dryRun: true,
        }),
      });
      expect(execResp.status).toBe(200);
      const execBody = (await execResp.json()) as {
        sessionId: string;
        outcome: string;
        sent: boolean;
      };
      expect(execBody.sessionId).toBe(issued.session.sessionId);
      expect(execBody.outcome).toBe("validated-not-sent");
      expect(execBody.sent).toBe(false);

      const auditResp = await fetch(`${baseUrl}/v1/audit`, {
        headers: { Authorization: "Bearer adm_actor_test_001" },
      });
      expect(auditResp.status).toBe(200);
      const { entries } = (await auditResp.json()) as { entries: AuditEntry[] };
      const execEntries = entries.filter((e) => e.credentialId === cred.id && e.method === "GET");
      expect(execEntries.length).toBeGreaterThanOrEqual(2);
      for (const entry of execEntries) {
        expect(entry.actor).toBe("agent:planner-alpha");
        expect(entry.actor).not.toBe("vaultd:profile-local");
        expect(entry.sessionId).toBe(issued.session.sessionId);
        expect(entry.tokenId).toBe(issued.session.sessionId);
        expect(entry.actorScope).toBe("agent");
        expect(entry.callerMetadata).toBe("forged-spoof-actor");
      }
    } finally {
      server.close();
    }
  });
});
