import * as http from "node:http";
import { beforeEach, describe, expect, it } from "vitest";
import { handleMcpMessage } from "../packages/clients/mcp/handler";
import { VaultdClientTransport } from "../packages/clients/shared/vaultdClientTransport";
import { createAuthorityRuntime } from "../packages/vaultd/src/bootstrap";
import { createGatewayHandler } from "../packages/vaultd/src/gateway";
import { MemoryKeychainProvider } from "../packages/vaultd/src/infrastructure";
import { clearRateLimitWindow } from "../packages/vaultd/src/modules/policy";

describe("MCP Server JSON-RPC Handler (Thin Contract Client)", () => {
  beforeEach(() => {
    clearRateLimitWindow();
  });

  it("handles initialize and tools/list", async () => {
    const transport = new VaultdClientTransport({
      baseUrl: "http://127.0.0.1:8787",
      token: "agt_unused",
    });

    const init = await handleMcpMessage(
      { jsonrpc: "2.0", id: 1, method: "initialize" },
      transport
    );
    expect((init?.result as { serverInfo: { name: string } }).serverInfo.name).toBe(
      "agent-key-vault-mcp"
    );

    const list = await handleMcpMessage(
      { jsonrpc: "2.0", id: 2, method: "tools/list" },
      transport
    );
    const tools = (list?.result as { tools: Array<{ name: string }> }).tools;
    expect(tools.map((t) => t.name)).toEqual([
      "vault_list_capabilities",
      "vault_http_request",
      "vault_audit_recent",
    ]);
  });

  it("exposes capabilities without plaintext and enforces policy on vault_http_request over Gateway", async () => {
    let seenAuth = "";
    const secretValue = "sk_live_SuperSecretMcpTest9900";
    const mockFetch: typeof fetch = async (_url, init) => {
      seenAuth = (init?.headers as Record<string, string>).Authorization;
      return new Response(JSON.stringify({ invoices: [1, 2], leak: secretValue }), {
        status: 200,
      });
    };

    const rt = createAuthorityRuntime({
      keychain: new MemoryKeychainProvider(true),
      dnsResolver: async () => [{ address: "93.184.216.34", family: 4 }],
      pinnedFetch: mockFetch,
      adminToken: "adm_mcp_test_001",
      agentToken: "agt_mcp_test_001",
    });
    await rt.lifecycle.initialize({ mode: "keychain" });
    const added = await rt.credentials.addCredential({
      name: "Internal Billing API",
      service: "custom",
      secretValue,
    });

    const handler = createGatewayHandler({ core: rt.coreTransport });
    const server = http.createServer((req, res) => void handler(req, res));
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const port = (server.address() as { port: number }).port;
    const transport = new VaultdClientTransport(
      { baseUrl: `http://127.0.0.1:${port}`, token: "agt_mcp_test_001" },
      { connected: true, baseUrl: `http://127.0.0.1:${port}`, role: "agent" }
    );

    try {
      const capsResp = await handleMcpMessage(
        {
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: { name: "vault_list_capabilities", arguments: {} },
        },
        transport
      );
      const capsText = (capsResp?.result as { content: Array<{ text: string }> }).content[0].text;
      expect(capsText).not.toContain(secretValue);
      expect(capsText).toContain("{{vault.internal_billing_api}}");

      const allowedResp = await handleMcpMessage(
        {
          jsonrpc: "2.0",
          id: 4,
          method: "tools/call",
          params: {
            name: "vault_http_request",
            arguments: {
              credentialId: added.id,
              method: "GET",
              url: "https://api.example.com/v1/invoices",
              actor: "mcp:cursor",
            },
          },
        },
        transport
      );
      const allowedPayload = JSON.parse(
        (allowedResp?.result as { content: Array<{ text: string }> }).content[0].text
      );
      expect(allowedPayload.allowed).toBe(true);
      expect(seenAuth).toBe(`Bearer ${secretValue}`);
      expect(allowedPayload.body).not.toContain(secretValue);

      const deniedResp = await handleMcpMessage(
        {
          jsonrpc: "2.0",
          id: 5,
          method: "tools/call",
          params: {
            name: "vault_http_request",
            arguments: {
              credentialId: added.id,
              method: "DELETE",
              url: "https://api.example.com/v1/invoices/1",
              actor: "mcp:cursor",
            },
          },
        },
        transport
      );
      expect((deniedResp?.result as { isError?: boolean }).isError).toBe(true);

      const auditResp = await handleMcpMessage(
        {
          jsonrpc: "2.0",
          id: 6,
          method: "tools/call",
          params: { name: "vault_audit_recent", arguments: { limit: 10 } },
        },
        transport
      );
      const auditPayload = JSON.parse(
        (auditResp?.result as { content: Array<{ text: string }> }).content[0].text
      );
      expect(auditPayload.scope).toBe("agent");
      expect(auditPayload.recentEntries.length).toBeGreaterThanOrEqual(4);
      expect((await rt.audit.verifyChain()).valid).toBe(true);
    } finally {
      server.close();
    }
  });
});
