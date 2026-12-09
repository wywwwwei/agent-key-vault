import * as http from "node:http";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { EnclaveVault } from "../packages/vaultd/src/application/enclaveVault";
import { MemoryKeychainProvider } from "../packages/vaultd/src/infrastructure/keychainTypes";
import { clearRateLimitWindow } from "../packages/vaultd/src/domain/policyEngine";
import { VaultdClientTransport as RemoteIsolatedProxyBackend } from "../packages/clients/shared/vaultdClientTransport";
import { createMemoryStore } from "../packages/vaultd/src/infrastructure/storage";
import { VaultBackendRegistry } from "../packages/vaultd/src/profiles/vaultBackend";
import { createIsolatedDaemonHandler } from "../packages/vaultd/src/api/server";
import { handleMcpMessage } from "../packages/clients/mcp/handler";

const FAST_ARGON = { t: 1, m: 1024, p: 1, dkLen: 32 };

describe("Self-Hosted Isolated Proxy & 3-Tier Backend Switching", () => {
  let server: http.Server;
  let baseUrl: string;
  const adminToken = "adm_test_token_1234567890abcdef";
  const agentToken = "agt_test_token_fedcba0987654321";

  beforeEach(async () => {
    clearRateLimitWindow();

    const daemonVault = new EnclaveVault(createMemoryStore(), {
      keychain: new MemoryKeychainProvider(false),
      argon2idParams: FAST_ARGON,
    });
    await daemonVault.initialize({ mode: "password", masterPassword: "daemon-master-pw-123" });

    const handler = createIsolatedDaemonHandler({
      vault: daemonVault,
      adminToken,
      agentToken,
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
    // 1. Unauthenticated request rejected
    const unauth = await fetch(`${baseUrl}/v1/health`);
    expect(unauth.status).toBe(401);

    // 2. Admin backend can add secrets and manage policies
    const adminBackend = new RemoteIsolatedProxyBackend(
      { baseUrl, token: adminToken, label: "Aliyun-ECS" },
      { connected: true, baseUrl, role: "admin", label: "Aliyun-ECS" }
    );
    expect(adminBackend.getStatus().executionMode).toBe("remote-isolated-proxy");
    expect(adminBackend.getStatus().label).toBe("Aliyun-ECS");

    const secret = await adminBackend.addSecret({
      name: "Daemon GitHub",
      service: "github",
      secretValue: "ghp_DaemonSecretValue1234567",
    });
    expect(secret.last4).toBe("4567");

    // 3. Agent-scoped backend can read capabilities & audit, but CANNOT mutate secrets or unlock/lock
    const agentBackend = new RemoteIsolatedProxyBackend(
      { baseUrl, token: agentToken, label: "Docker-Agent" },
      { connected: true, baseUrl, role: "agent", label: "Docker-Agent" }
    );

    const caps = await agentBackend.getCapabilities();
    expect(caps.length).toBe(1);
    expect(caps[0].placeholder).toBe("{{vault.daemon_github}}");

    await expect(
      agentBackend.addSecret({
        name: "Rogue Key",
        service: "custom",
        secretValue: "sk_rogue_9999",
      })
    ).rejects.toThrow(/Admin token required/i);

    await expect(agentBackend.deleteSecret(secret.id)).rejects.toThrow(/Admin token required/i);

    // 4. MCP handler works transparently against RemoteIsolatedProxyBackend
    const mcpCaps = await handleMcpMessage(
      {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "vault_list_capabilities", arguments: {} },
      },
      agentBackend
    );
    const capsText = (mcpCaps?.result as { content: Array<{ text: string }> }).content[0].text;
    expect(capsText).toContain("{{vault.daemon_github}}");
    expect(capsText).not.toContain("ghp_DaemonSecretValue1234567");

    // 5. Denied request through remote proxy logs to remote AuditLedger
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
      agentBackend
    );
    const deniedPayload = JSON.parse(
      (mcpDenied?.result as { content: Array<{ text: string }> }).content[0].text
    );
    expect(deniedPayload.allowed).toBe(false);
    expect(deniedPayload.statusCode).toBe(403);

    await expect(agentBackend.getAuditEntries()).rejects.toThrow(/Admin token required/i);
    const auditVerify = await adminBackend.verifyAuditChain();
    expect(auditVerify.valid).toBe(true);
  });

  it("switches smoothly across Local Vault -> Remote Isolated Proxy -> Local Vault in VaultBackendRegistry", async () => {
    const registry = new VaultBackendRegistry(createMemoryStore(), {
      keychain: new MemoryKeychainProvider(true),
      argon2idParams: FAST_ARGON,
    });

    // Starts on Local Vault
    expect(registry.getBackend().getStatus().kind).toBe("local-vault");
    expect(registry.getBackend().getStatus().executionMode).toBe("local-vault");

    // Switch to Self-Hosted Isolated Proxy
    const remoteState = await registry.connectRemoteProxy({
      baseUrl,
      token: adminToken,
      label: "LAN-Proxy",
    });
    expect(remoteState.connected).toBe(true);
    expect(remoteState.role).toBe("admin");
    expect(registry.getBackend().getStatus().kind).toBe("remote-proxy");
    expect(registry.getBackend().getStatus().executionMode).toBe("remote-isolated-proxy");
    expect(registry.getBackend().getStatus().label).toBe("LAN-Proxy");

    // Switch back to Local Vault
    registry.switchToLocal();
    expect(registry.getBackend().getStatus().kind).toBe("local-vault");
    expect(registry.getBackend().getStatus().executionMode).toBe("local-vault");
  });
});
