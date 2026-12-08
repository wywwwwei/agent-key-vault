import { existsSync, readFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { acquireExclusiveOfflineLock, FileKeyValueStore, getDefaultVaultFilePath } from "../../vaultd/src/infrastructure/fileStore";
import { createNodeKeychainProvider } from "../../vaultd/src/infrastructure/nodeKeychain";
import { createNodeDnsResolver, createNodePinnedFetch } from "../../vaultd/src/infrastructure/nodeNetworkTransport";
import { PersistentRateLimitStore } from "../../vaultd/src/domain/policyEngine";
import { T3nEnvironment } from "../../vaultd/src/domain/types";
import { VaultBackendRegistry } from "../../vaultd/src/profiles/vaultBackend";
import { handleMcpMessage, JsonRpcRequest } from "./handler";

async function main() {
  const vaultPath = getDefaultVaultFilePath();
  const store = new FileKeyValueStore(vaultPath);
  const keychain = createNodeKeychainProvider();
  const idleTimeoutMs = process.env.AGENT_VAULT_IDLE_MS
    ? Number(process.env.AGENT_VAULT_IDLE_MS)
    : undefined;

  const rateLimitStore = new PersistentRateLimitStore(
    new FileKeyValueStore(`${vaultPath}.ratelimits.json`)
  );

  const registry = new VaultBackendRegistry(store, {
    keychain,
    idleTimeoutMs: Number.isFinite(idleTimeoutMs) ? idleTimeoutMs : undefined,
    dnsResolver: createNodeDnsResolver(),
    pinnedFetch: createNodePinnedFetch(),
    rateLimitStore,
  });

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
        // Stale discovery file; fall back to local store
      }
    }
  }

  if (remoteUrl && remoteToken) {
    if (process.env.AGENT_VAULT_OFFLINE === "1") {
      console.error(
        `[agent-key-vault-mcp] Refusing AGENT_VAULT_OFFLINE=1 because an active vaultd authority is configured or running (${remoteUrl}).`
      );
      process.exit(1);
    }
    try {
      const state = await registry.connectRemoteProxy({
        baseUrl: remoteUrl,
        token: remoteToken,
        label: process.env.AGENT_VAULT_REMOTE_LABEL,
      });
      console.error(
        `[agent-key-vault-mcp] Connected to vaultd Authority (${state.baseUrl}, role=${state.role ?? "unknown"})`
      );
    } catch (err) {
      console.error(
        `[agent-key-vault-mcp] vaultd Authority connection failed (Fail Closed):`,
        err instanceof Error ? err.message : err
      );
      process.exit(1);
    }
  } else if (process.env.AGENT_VAULT_OFFLINE === "1") {
    acquireExclusiveOfflineLock(vaultPath);
    const backend = registry.getBackend();
    try {
      const lockStatus = await backend.getLockStatus();
      if (lockStatus.initialized) {
        if (lockStatus.kdfAlgorithm === "os-keychain") {
          await backend.unlockVault();
          console.error(`[agent-key-vault-mcp] Unlocked via system keychain (${vaultPath})`);
        } else if (process.env.AGENT_VAULT_PASSWORD) {
          await backend.unlockVault(process.env.AGENT_VAULT_PASSWORD);
          console.error(`[agent-key-vault-mcp] Unlocked via AGENT_VAULT_PASSWORD (${vaultPath})`);
        } else {
          console.error(
            `[agent-key-vault-mcp] Vault is locked (${vaultPath}). Supply AGENT_VAULT_PASSWORD or use os-keychain mode.`
          );
        }
      } else {
        console.error(`[agent-key-vault-mcp] Vault not yet initialized (${vaultPath}).`);
      }
    } catch (err) {
      console.error(
        `[agent-key-vault-mcp] Startup unlock failed:`,
        err instanceof Error ? err.message : err
      );
    }
  } else {
    console.error(
      `[agent-key-vault-mcp] Fail Closed: no running vaultd authority found (${vaultPath}.vaultd.json) and AGENT_VAULT_REMOTE_URL/TOKEN not set. Start vaultd ('npm run daemon') or set AGENT_VAULT_OFFLINE=1 explicitly.`
    );
    process.exit(1);
  }

  // Optional: connect automatically to Terminal 3 if env vars are supplied
  if (process.env.T3N_ETH_KEY) {
    const env = (process.env.T3N_ENV as T3nEnvironment) || "testnet";
    try {
      await registry.connectT3nWithPrivateKey({
        env,
        ethPrivateKey: process.env.T3N_ETH_KEY,
        orgDid: process.env.T3N_ORG_DID,
      });
      console.error(`[agent-key-vault-mcp] Connected to Terminal 3 (${env})`);
    } catch (err) {
      console.error(
        `[agent-key-vault-mcp] T3N connection failed, falling back to Local Vault:`,
        err instanceof Error ? err.message : err
      );
    }
  }

  const rl = createInterface({
    input: process.stdin,
    crlfDelay: Infinity,
  });

  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const req = JSON.parse(trimmed) as JsonRpcRequest;
      const response = await handleMcpMessage(req, registry.getBackend());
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
