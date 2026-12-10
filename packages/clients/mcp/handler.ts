import type { HttpMethod, McpVaultPort } from "@agent-key-vault/client-vaultd-api";

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

export const MCP_TOOLS = [
  {
    name: "vault_list_capabilities",
    description:
      "List available encrypted credentials in Agent Key Vault. Returns ONLY credential IDs, {{vault.*}} placeholders, allowed hosts, and permission summaries—never plaintext secrets.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "vault_http_request",
    description:
      "Execute an outbound HTTPS API request through the Vault policy firewall. Evaluates Read-Only / No-Delete, Egress host allowlist, and path prefixes before injecting the real secret inside the isolated boundary, scrubbing echoed secrets, and recording a signed audit log entry.",
    inputSchema: {
      type: "object",
      properties: {
        credentialId: {
          type: "string",
          description: "Target credential ID from vault_list_capabilities",
        },
        method: {
          type: "string",
          enum: ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"],
        },
        url: {
          type: "string",
          description: "Full HTTPS target URL (must match credential Egress Allowlist)",
        },
        headers: {
          type: "object",
          additionalProperties: { type: "string" },
          description: "Optional extra HTTP headers (Authorization is injected automatically)",
        },
        body: {
          type: "string",
          description: "Optional request body for POST/PUT/PATCH",
        },
        actor: {
          type: "string",
          description: "Caller agent metadata for the audit log (e.g. 'mcp:cursor')",
        },
      },
      required: ["credentialId", "method", "url"],
      additionalProperties: false,
    },
  },
  {
    name: "vault_audit_recent",
    description:
      "Inspect recent caller-scoped audit log entries via /v1/audit/self without exposing other callers' credentials or requests.",
    inputSchema: {
      type: "object",
      properties: {
        limit: {
          type: "number",
          description: "Maximum number of recent entries to return (default 10)",
        },
      },
      additionalProperties: false,
    },
  },
];

function toolTextResult(payload: unknown, isError = false) {
  return {
    content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
    ...(isError ? { isError: true } : {}),
  };
}

export async function handleMcpMessage(
  msg: JsonRpcRequest,
  client: McpVaultPort
): Promise<JsonRpcResponse | null> {
  if (msg.id === undefined) {
    return null;
  }

  const id = msg.id ?? null;

  try {
    if (msg.method === "initialize") {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2024-11-05",
          capabilities: { tools: {} },
          serverInfo: {
            name: "agent-key-vault-mcp",
            version: "1.0.0",
          },
        },
      };
    }

    if (msg.method === "ping") {
      return { jsonrpc: "2.0", id, result: {} };
    }

    if (msg.method === "tools/list") {
      return {
        jsonrpc: "2.0",
        id,
        result: { tools: MCP_TOOLS },
      };
    }

    if (msg.method === "tools/call") {
      const params = msg.params ?? {};
      const toolName = String(params.name ?? "");
      const args = (params.arguments ?? {}) as Record<string, unknown>;

      if (toolName === "vault_list_capabilities") {
        const capabilities = await client.getCapabilities();
        return {
          jsonrpc: "2.0",
          id,
          result: toolTextResult({
            backend: client.getStatus(),
            credentials: capabilities,
          }),
        };
      }

      if (toolName === "vault_http_request") {
        const credentialId = String(args.credentialId ?? "");
        const method = String(args.method ?? "GET").toUpperCase() as HttpMethod;
        const url = String(args.url ?? "");
        const actor = String(args.actor ?? "mcp:external-agent");
        const headers =
          args.headers && typeof args.headers === "object"
            ? (args.headers as Record<string, string>)
            : undefined;
        const body = typeof args.body === "string" ? args.body : undefined;
        const timeoutMs = typeof args.timeoutMs === "number" ? args.timeoutMs : undefined;

        const res = await client.executeProxy({
          credentialId,
          actor,
          stepTitle: `MCP ${method} ${url}`,
          method,
          url,
          headers,
          body,
          timeoutMs,
        });

        return {
          jsonrpc: "2.0",
          id,
          result: toolTextResult(
            {
              allowed: res.allowed,
              statusCode: res.statusCode,
              outcome: res.outcome,
              sent: res.sent,
              denyReason: res.denyReason,
              body: res.sanitizedBody,
              auditSeq: res.trace.auditSeq,
              auditHash: res.trace.auditHash,
            },
            !res.allowed
          ),
        };
      }

      if (toolName === "vault_audit_recent") {
        const limit = typeof args.limit === "number" && args.limit > 0 ? args.limit : 10;

        if (typeof client.getSelfAuditEntries === "function") {
          const selfAudit = await client.getSelfAuditEntries({ limit });
          let verification: unknown = {
            valid: true,
            scope: "caller-self",
            note: "Caller-scoped audit slice (/v1/audit/self); full chain verification is Admin-only.",
          };
          if (selfAudit.scope === "admin") {
            verification = await client.verifyAuditChain();
          }
          return {
            jsonrpc: "2.0",
            id,
            result: toolTextResult({
              scope: selfAudit.scope,
              callerActorId: selfAudit.callerActorId,
              verification,
              recentEntries: selfAudit.entries.slice(-limit).reverse().map((e) => ({
                seq: e.seq,
                timestamp: e.timestamp,
                actor: e.actor,
                sessionId: e.sessionId,
                credentialName: e.credentialName,
                method: e.method,
                targetUrl: e.targetUrl,
                verdict: e.verdict,
                phase: e.phase,
                outcome: e.outcome,
                statusCode: e.statusCode,
                denyReason: e.denyReason,
                entryHash: e.entryHash,
              })),
            }),
          };
        }

        const callerFilter =
          typeof args.actor === "string" && args.actor.trim() ? args.actor.trim() : undefined;
        const [allEntries, verification] = await Promise.all([
          client.getAuditEntries(),
          client.verifyAuditChain(),
        ]);
        const entries = callerFilter
          ? allEntries.filter((e) => e.actor === callerFilter)
          : allEntries.filter((e) => e.actor.startsWith("mcp:") || e.actor.startsWith("agent:"));
        return {
          jsonrpc: "2.0",
          id,
          result: toolTextResult({
            scope: "caller-self",
            verification,
            recentEntries: entries.slice(-limit).reverse().map((e) => ({
              seq: e.seq,
              timestamp: e.timestamp,
              actor: e.actor,
              credentialName: e.credentialName,
              method: e.method,
              targetUrl: e.targetUrl,
              verdict: e.verdict,
              phase: e.phase,
              outcome: e.outcome,
              statusCode: e.statusCode,
              denyReason: e.denyReason,
              entryHash: e.entryHash,
            })),
          }),
        };
      }

      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `Unknown tool: ${toolName}` },
      };
    }

    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Method not found: ${msg.method}` },
    };
  } catch (err) {
    return {
      jsonrpc: "2.0",
      id,
      error: {
        code: -32000,
        message: err instanceof Error ? err.message : "MCP execution failed",
      },
    };
  }
}
