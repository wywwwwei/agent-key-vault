import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { probeRemoteIsolatedProxy, VaultdClientTransport } from "../shared/vaultdClientTransport";
import { handleMcpMessage, JsonRpcRequest } from "./handler";

function expandTildePath(rawPath: string): string {
  const trimmed = rawPath.trim();
  if (trimmed === "~") return homedir();
  if (trimmed.startsWith("~/") || trimmed.startsWith("~\\")) {
    return join(homedir(), trimmed.slice(2));
  }
  return resolve(trimmed);
}

function getDefaultVaultPath(): string {
  const envPath = process.env.AGENT_VAULT_PATH;
  if (envPath && envPath.trim()) {
    return expandTildePath(envPath);
  }
  return join(homedir(), ".agent-key-vault", "vault.json");
}

async function main() {
  if (process.env.AGENT_VAULT_OFFLINE === "1") {
    console.error(
      "[agent-key-vault-mcp] AGENT_VAULT_OFFLINE=1 is retired; MCP connects strictly to the authoritative vaultd daemon (Fail Closed)."
    );
    process.exit(1);
  }

  const vaultPath = getDefaultVaultPath();
  let remoteUrl = process.env.AGENT_VAULT_REMOTE_URL;
  let remoteToken = process.env.AGENT_VAULT_REMOTE_TOKEN;

  if (!remoteUrl && !remoteToken) {
    const discoveryPath = `${vaultPath}.vaultd.json`;
    if (existsSync(discoveryPath)) {
      try {
        const d = JSON.parse(readFileSync(discoveryPath, "utf8")) as {
          pid?: number;
          baseUrl?: string;
          agentToken?: string;
        };
        if (d.pid && d.baseUrl && d.agentToken) {
          process.kill(d.pid, 0);
          remoteUrl = d.baseUrl;
          remoteToken = d.agentToken;
        }
      } catch {
        // Discovery file invalid or process no longer alive
      }
    }
  }

  if (!remoteUrl || !remoteToken) {
    console.error(
      `[agent-key-vault-mcp] Fail Closed: no running vaultd authority found (${vaultPath}.vaultd.json) and AGENT_VAULT_REMOTE_URL/TOKEN not set. Start vaultd ('npm run daemon').`
    );
    process.exit(1);
  }

  const probe = await probeRemoteIsolatedProxy({
    baseUrl: remoteUrl,
    token: remoteToken,
    label: process.env.AGENT_VAULT_REMOTE_LABEL,
  });
  if (!probe.connected) {
    console.error(
      `[agent-key-vault-mcp] vaultd Authority connection failed (Fail Closed): ${probe.error || "unreachable"}`
    );
    process.exit(1);
  }

  const transport = new VaultdClientTransport(
    {
      baseUrl: probe.baseUrl,
      token: remoteToken,
      label: process.env.AGENT_VAULT_REMOTE_LABEL,
    },
    probe
  );
  console.error(
    `[agent-key-vault-mcp] Connected to vaultd Authority (${probe.baseUrl}, role=${probe.role ?? "unknown"})`
  );

  const rl = createInterface({
    input: process.stdin,
    crlfDelay: Infinity,
  });

  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const req = JSON.parse(trimmed) as JsonRpcRequest;
      const response = await handleMcpMessage(req, transport);
      if (response) {
        process.stdout.write(`${JSON.stringify(response)}\n`);
      }
    } catch (err) {
      const parseErr = {
        jsonrpc: "2.0",
        id: null,
        error: {
          code: -32700,
          message: err instanceof Error ? err.message : "Invalid JSON",
        },
      };
      process.stdout.write(`${JSON.stringify(parseErr)}\n`);
    }
  });
}

main().catch((err) => {
  console.error("[agent-key-vault-mcp] Fatal error:", err);
  process.exit(1);
});
