import { createInterface } from "node:readline";
import { FileKeyValueStore, getDefaultVaultFilePath } from "../core/fileStore";
import { T3nEnvironment } from "../core/types";
import { VaultBackendRegistry } from "../core/vaultBackend";
import { handleMcpMessage, JsonRpcRequest } from "./handler";

async function main() {
  const vaultPath = getDefaultVaultFilePath();
  const store = new FileKeyValueStore(vaultPath);
  const registry = new VaultBackendRegistry(store);

  // Optional: connect automatically to T3 Cloud Enclave if env vars are supplied
  if (process.env.T3N_ETH_KEY) {
    const env = (process.env.T3N_ENV as T3nEnvironment) || "testnet";
    try {
      await registry.connectT3nWithPrivateKey({
        env,
        ethPrivateKey: process.env.T3N_ETH_KEY,
        orgDid: process.env.T3N_ORG_DID,
      });
      console.error(`[t3-enclave-vault-mcp] Connected to T3 Cloud Enclave (${env})`);
    } catch (err) {
      console.error(
        `[t3-enclave-vault-mcp] T3N connection failed, falling back to Local Vault:`,
        err instanceof Error ? err.message : err
      );
    }
  } else {
    console.error(`[t3-enclave-vault-mcp] Local Vault active (${vaultPath})`);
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
  console.error("[t3-enclave-vault-mcp] Fatal error:", err);
  process.exit(1);
});
