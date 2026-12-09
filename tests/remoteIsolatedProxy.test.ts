import * as http from "node:http";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { handleMcpMessage } from "../packages/clients/mcp/handler";
import { VaultdClientTransport } from "../packages/clients/shared/vaultdClientTransport";
import { createAuthorityRuntime } from "../packages/vaultd/src/bootstrap";
import { createGatewayHandler } from "../packages/vaultd/src/gateway";
import { MemoryKeychainProvider } from "../packages/vaultd/src/infrastructure";
import { clearRateLimitWindow } from "../packages/vaultd/src/modules/policy";

const FAST_ARGON = { t: 1, m: 1024, p: 1, dkLen: 32 };

describe("Self-Hosted Isolated Proxy & Client Transport", () => {
  let server: http.Server;
  let baseUrl: string;
  const adminToken = "adm_test_token_1234567890abcdef";
  const agentToken = "agt_test_token_fedcba0987654321";

  beforeEach(async () => {
    clearRateLimitWindow();

    const rt = createAuthorityRuntime({
      keychain: new MemoryKeychainProvider(false),
      argon2idParams: FAST_ARGON,
      adminToken,
      agentToken,
    });
    await rt.lifecycle.initialize({ mode: "password", masterPassword: "daemon-master-pw-123" });

    const handler = createGatewayHandler({
      core: rt.coreTransport,
    });

    server = http.createServer((req, res) => {
      void handler(req, res);
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    if (!addr || typeof addr === "string") {
      throw new Error("Expected numeric port");
    }
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  afterEach(() => {
    server.close();
  });

  it("enforces Admin vs Agent role separation and proxies MCP requests over HTTP", async () => {
    const unauth = await fetch(`${baseUrl}/v1/health`);
    expect(unauth.status).toBe(401);

    const adminTransport = new VaultdClientTransport(
      { baseUrl, token: adminToken, label: "Aliyun-ECS" },
      { connected: true, baseUrl, role: "admin", label: "Aliyun-ECS" }
    );
    expect(adminTransport.getStatus().executionMode).toBe("remote-isolated-proxy");
    expect(adminTransport.getStatus().label).toBe("Aliyun-ECS");

    const secret = await adminTransport.addSecret({
      name: "Daemon GitHub",
      service: "github",
      secretValue: "ghp_DaemonSecretValue1234567",
    });
    expect(secret.last4).toBe("4567");

    const agentTransport = new VaultdClientTransport(
      { baseUrl, token: agentToken, label: "Docker-Agent" },
      { connected: true, baseUrl, role: "agent", label: "Docker-Agent" }
    );

    const caps = await agentTransport.getCapabilities();
    expect(caps.length).toBe(1);
    expect(caps[0].placeholder).toBe("{{vault.daemon_github}}");

    await expect(
      agentTransport.addSecret({
        name: "Rogue Key",
        service: "custom",
        secretValue: "sk_rogue_9999",
      })
    ).rejects.toThrow(/Admin token required/i);

    await expect(agentTransport.deleteSecret(secret.id)).rejects.toThrow(/Admin token required/i);

    const mcpCaps = await handleMcpMessage(
      {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "vault_list_capabilities", arguments: {} },
      },
      agentTransport
    );
    const capsText = (mcpCaps?.result as { content: Array<{ text: string }> }).content[0].text;
    expect(capsText).toContain("{{vault.daemon_github}}");
    expect(capsText).not.toContain("ghp_DaemonSecretValue1234567");

    const mcpDenied = await handleMcpMessage(
      {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "vault_http_request",
          arguments: {
            credentialId: secret.id,
            method: "DELETE",
            url: "https://api.github.com/repos/org/repo/issues/1",
            actor: "mcp:agent",
          },
        },
      },
      agentTransport
    );
    const deniedPayload = JSON.parse(
      (mcpDenied?.result as { content: Array<{ text: string }> }).content[0].text
    );
    expect(deniedPayload.allowed).toBe(false);
    expect(deniedPayload.statusCode).toBe(403);

    await expect(agentTransport.getAuditEntries()).rejects.toThrow(/Admin token required/i);
    const auditVerify = await adminTransport.verifyAuditChain();
    expect(auditVerify.valid).toBe(true);
  });

  it("queries daemon T3 profile state and status cleanly via /v1/profiles/t3/status without legacy backend registry", async () => {
    const adminTransport = new VaultdClientTransport({ baseUrl, token: adminToken, label: "Local" });
    const lock = await adminTransport.getLockStatus();
    expect(lock.initialized).toBe(true);
    const t3Status = await adminTransport.getDaemonBackendStatus();
    expect(t3Status.status.kind).toBe("local-vault");
    expect(t3Status.status.t3nState.connected).toBe(false);
  });
});
