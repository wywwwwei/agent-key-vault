import { describe, expect, it, beforeEach } from "vitest";
import { MemoryKeychainProvider } from "../packages/vaultd/src/infrastructure/keychainTypes";
import { clearRateLimitWindow } from "../packages/vaultd/src/domain/policyEngine";
import { createMemoryStore } from "../packages/vaultd/src/infrastructure/storage";
import { LocalVaultBackend } from "../packages/vaultd/src/profiles/vaultBackend";
import { handleMcpMessage } from "../packages/clients/mcp/handler";

describe("MCP Server JSON-RPC Handler", () => {
  beforeEach(() => {
    clearRateLimitWindow();
  });

  it("handles initialize and tools/list", async () => {
    const backend = new LocalVaultBackend(createMemoryStore(), {
      keychain: new MemoryKeychainProvider(true),
    });

    const init = await handleMcpMessage(
      { jsonrpc: "2.0", id: 1, method: "initialize" },
      backend
    );
    expect((init?.result as { serverInfo: { name: string } }).serverInfo.name).toBe(
      "agent-key-vault-mcp"
    );

    const list = await handleMcpMessage(
      { jsonrpc: "2.0", id: 2, method: "tools/list" },
      backend
    );
    const tools = (list?.result as { tools: Array<{ name: string }> }).tools;
    expect(tools.map((t) => t.name)).toEqual([
      "vault_list_capabilities",
      "vault_http_request",
      "vault_audit_recent",
    ]);
  });

  it("exposes capabilities without plaintext and enforces policy on vault_http_request", async () => {
    let seenAuth = "";
    const secretValue = "sk_live_SuperSecretMcpTest9900";
    const mockFetch: typeof fetch = async (_url, init) => {
      seenAuth = (init?.headers as Record<string, string>).Authorization;
      return new Response(JSON.stringify({ invoices: [1, 2], leak: secretValue }), {
        status: 200,
      });
    };

    const backend = new LocalVaultBackend(createMemoryStore(), {
      keychain: new MemoryKeychainProvider(true),
      pinnedFetch: mockFetch as typeof fetch,
    });
    await backend.initializeVault({ mode: "keychain" });

    const added = await backend.addSecret({
      name: "Internal Billing API",
      service: "custom",
      secretValue,
    });

    const capsResp = await handleMcpMessage(
      {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "vault_list_capabilities", arguments: {} },
      },
      backend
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
      backend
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
      backend
    );
    expect((deniedResp?.result as { isError?: boolean }).isError).toBe(true);

    const auditResp = await handleMcpMessage(
      {
        jsonrpc: "2.0",
        id: 6,
        method: "tools/call",
        params: { name: "vault_audit_recent", arguments: { limit: 10 } },
      },
      backend
    );
    const auditPayload = JSON.parse(
      (auditResp?.result as { content: Array<{ text: string }> }).content[0].text
    );
    expect(auditPayload.verification.valid).toBe(true);
    expect(auditPayload.verification.checkedCount).toBe(6); // init + seal + intent + started + completed + denied
  });
});
