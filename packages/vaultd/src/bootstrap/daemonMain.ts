import { randomBytes } from "node:crypto";
import { unlinkSync, writeFileSync } from "node:fs";
import * as http from "node:http";
import * as https from "node:https";
import { pathToFileURL } from "node:url";
import { isLoopbackHostname } from "@agent-key-vault/client-vaultd-api";
import type { VaultStorePort } from "@agent-key-vault/profile-spi";
import {
  createGatewayHandler,
  resolveDaemonServerTransport,
  resolveDefaultWebDistDir,
  UdsCoreClient,
  UdsCoreServer,
  type CoreAuthorityPort,
} from "../gateway";
import {
  createFileAuthorityDatabase,
  createNodeDnsResolver,
  createNodeKeychainProvider,
  createNodePinnedFetch,
  getDefaultVaultFilePath,
  type DnsResolver,
  type PinnedFetch,
} from "../infrastructure";
import { createAuthorityRuntime } from "./authorityRuntime";

export interface StartDaemonBootstrapOptions {
  remoteStorePort?: VaultStorePort;
  vaultFilePath?: string;
  dnsResolver?: DnsResolver;
  pinnedFetch?: PinnedFetch;
}

export async function startIsolatedDaemon(bootstrap: StartDaemonBootstrapOptions = {}) {
  const vaultPath = bootstrap.vaultFilePath || getDefaultVaultFilePath();
  const database = createFileAuthorityDatabase(vaultPath);
  const keychain = createNodeKeychainProvider();
  const idleTimeoutMs = process.env.AGENT_VAULT_IDLE_MS
    ? Number(process.env.AGENT_VAULT_IDLE_MS)
    : undefined;

  const adminToken =
    process.env.AGENT_VAULT_ADMIN_TOKEN || randomBytes(32).toString("base64url");
  const agentToken =
    process.env.AGENT_VAULT_AGENT_TOKEN || randomBytes(32).toString("base64url");

  const runtime = createAuthorityRuntime({
    database,
    keychain,
    idleTimeoutMs: Number.isFinite(idleTimeoutMs) ? idleTimeoutMs : undefined,
    dnsResolver: bootstrap.dnsResolver ?? createNodeDnsResolver(),
    pinnedFetch: bootstrap.pinnedFetch ?? createNodePinnedFetch(),
    remoteStorePort: bootstrap.remoteStorePort,
    adminToken,
    agentToken,
    vaultFilePath: vaultPath,
  });

  await runtime.durableStore.recover();
  await runtime.identity.load();
  await runtime.profiles.load();

  const status = await runtime.lifecycle.getStatus();
  if (status.initialized) {
    if (status.kdfAlgorithm === "os-keychain") {
      await runtime.lifecycle.unlock();
      console.error(`[agent-vault-daemon] Unlocked via system keychain (${vaultPath})`);
    } else if (process.env.AGENT_VAULT_PASSWORD) {
      await runtime.lifecycle.unlock(process.env.AGENT_VAULT_PASSWORD);
      console.error(
        `[agent-vault-daemon] Unlocked via AGENT_VAULT_PASSWORD (${vaultPath})`
      );
    } else {
      console.error(
        `[agent-vault-daemon] Vault is locked (${vaultPath}). Unlock via Admin API or AGENT_VAULT_PASSWORD.`
      );
    }
  } else {
    console.error(
      `[agent-vault-daemon] Vault not initialized (${vaultPath}). Initialize via Admin API or CLI.`
    );
  }

  // F09 / F08: Only recover & sign dangling intents / flush outbox once Vault is unlocked
  // so locked daemon startup never fails before offering an unlock endpoint.
  const postUnlockStatus = await runtime.lifecycle.getStatus();
  if (!postUnlockStatus.locked) {
    await runtime.auditOutboxConsumer?.flushPending({ ignoreBackoff: true });
    const recovered = await runtime.audit.recoverDanglingIntents("vaultd:startup-recovery");
    if (recovered.length > 0) {
      console.error(
        `[agent-vault-daemon] Recovered ${recovered.length} dangling audit intent(s) as UNKNOWN`
      );
    }
  }

  if (!process.env.AGENT_VAULT_ADMIN_TOKEN) {
    console.error(`[agent-vault-daemon] Generated Admin Token: ${adminToken}`);
  }
  if (!process.env.AGENT_VAULT_AGENT_TOKEN) {
    console.error(`[agent-vault-daemon] Generated Agent Token: ${agentToken}`);
  }

  let gatewayCore: CoreAuthorityPort = runtime.coreTransport;
  let udsServer: UdsCoreServer | null = null;
  if (process.env.AGENT_VAULT_DISABLE_UDS !== "1" && process.platform !== "win32") {
    const udsPath = `${vaultPath}.core.sock`;
    udsServer = new UdsCoreServer(udsPath, runtime.coreTransport);
    await udsServer.start();
    gatewayCore = new UdsCoreClient(runtime.authorityId, udsPath);
  }

  const allowedCorsOrigins = (process.env.AGENT_VAULT_CORS_ORIGINS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  const host = process.env.AGENT_VAULT_HOST || "127.0.0.1";
  const port = Number(process.env.AGENT_VAULT_PORT || "8787");
  const transport = resolveDaemonServerTransport(host, {
    certPath: process.env.AGENT_VAULT_TLS_CERT,
    keyPath: process.env.AGENT_VAULT_TLS_KEY,
    allowInsecureHttp: process.env.AGENT_VAULT_ALLOW_INSECURE_HTTP === "1",
  });

  const webDistDir = resolveDefaultWebDistDir();
  const handler = createGatewayHandler({
    core: gatewayCore,
    allowedCorsOrigins,
    webDistDir,
    loopbackAdminToken: adminToken,
    injectLoopbackAdminToken: isLoopbackHostname(host),
    agentId: process.env.AGENT_VAULT_AGENT_ID,
  });

  const server =
    transport.protocol === "https"
      ? https.createServer({ cert: transport.cert, key: transport.key }, (req, res) => {
          void handler(req, res);
        })
      : http.createServer((req, res) => {
          void handler(req, res);
        });

  const discoveryPath = `${vaultPath}.vaultd.json`;
  let cleanupPromise: Promise<void> | null = null;
  const cleanup = (): Promise<void> => {
    if (cleanupPromise) return cleanupPromise;
    cleanupPromise = (async () => {
      try {
        unlinkSync(discoveryPath);
      } catch {
        // ignore
      }
      try {
        const st = await runtime.lifecycle.getStatus();
        if (!st.locked) {
          await runtime.auditOutboxConsumer?.flushPending({ ignoreBackoff: true });
        }
      } catch {
        // ignore best-effort flush on shutdown
      }
      await udsServer?.close();
      await runtime.durableStore.close?.();
    })();
    return cleanupPromise;
  };

  await new Promise<void>((resolvePromise, rejectPromise) => {
    server.once("error", (err) => {
      cleanup();
      rejectPromise(err);
    });
    server.listen(port, host, () => {
      const addr = server.address();
      const boundPort = addr && typeof addr !== "string" ? addr.port : port;
      const baseUrl = `${transport.protocol}://${host === "0.0.0.0" ? "127.0.0.1" : host}:${boundPort}`;
      try {
        writeFileSync(
          discoveryPath,
          JSON.stringify(
            {
              pid: process.pid,
              baseUrl,
              adminToken,
              agentToken,
              startedAtMs: Date.now(),
            },
            null,
            2
          ),
          { encoding: "utf8", mode: 0o600 }
        );
      } catch {
        // Ignore discovery write failure on read-only paths
      }
      console.error(`[agent-vault-daemon] Listening on ${baseUrl}`);
      resolvePromise();
    });
  });

  server.on("close", () => {
    void cleanup();
  });
  process.once("SIGINT", () => {
    void cleanup().finally(() => process.exit(0));
  });
  process.once("SIGTERM", () => {
    void cleanup().finally(() => process.exit(0));
  });

  const handle = server as http.Server & { shutdown?: () => Promise<void> };
  handle.shutdown = async () => {
    server.closeAllConnections?.();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await cleanup();
  };

  return handle;
}

if (
  typeof process !== "undefined" &&
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  startIsolatedDaemon().catch((err) => {
    console.error("[agent-vault-daemon] Fatal error:", err);
    process.exit(1);
  });
}
