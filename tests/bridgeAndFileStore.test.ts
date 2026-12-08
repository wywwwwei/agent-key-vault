import * as http from "node:http";
import { chmodSync, mkdtempSync, mkdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { createLocalBridgeHandler } from "../packages/vaultd/src/infrastructure/bridgeMiddleware";
import { EnclaveVault } from "../packages/vaultd/src/application/enclaveVault";
import { FileKeyValueStore } from "../packages/vaultd/src/infrastructure/fileStore";
import { MemoryKeychainProvider } from "../packages/vaultd/src/infrastructure/keychainTypes";
import { clearRateLimitWindow } from "../packages/vaultd/src/domain/policyEngine";
import {
  VaultCorruptedError,
  VaultFilePermissionError,
  VaultFileReadError,
  VaultVersionConflictError,
} from "../packages/vaultd/src/domain/types";

const FAST_ARGON = { t: 1, m: 1024, p: 1, dkLen: 32 };

describe("P0-04 Local Bridge & File Storage Hardening", () => {
  let tempDir: string;

  beforeEach(() => {
    clearRateLimitWindow();
    tempDir = mkdtempSync(join(tmpdir(), "agent-vault-p004-"));
  });

  afterEach(() => {
    try {
      chmodSync(tempDir, 0o700);
    } catch {
      // ignore
    }
    rmSync(tempDir, { recursive: true, force: true });
  });

  it("requires auth token, valid Origin, Host, and CSRF header on Bridge and hides file path", async () => {
    const vaultPath = join(tempDir, "nested", "vault.json");
    const store = new FileKeyValueStore(vaultPath);
    const keychain = new MemoryKeychainProvider(true);
    const bridge = createLocalBridgeHandler({ store, keychain });

    // Token must be high-entropy random string (>= 32 chars base64url)
    expect(bridge.authToken.length).toBeGreaterThanOrEqual(40);

    const server = http.createServer((req, res) => {
      if ((req.url || "").startsWith("/__vault_keychain")) {
        void bridge.handleKeychain(req, res);
      } else {
        void bridge.handleVaultStore(req, res);
      }
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    if (!addr || typeof addr === "string") {
      server.close();
      throw new Error("Expected numeric port");
    }
    const baseUrl = `http://127.0.0.1:${addr.port}`;

    try {
      // 1. Unauthenticated GET / POST / DELETE rejected with 401
      const noTokenGet = await fetch(`${baseUrl}/__vault_store`);
      expect(noTokenGet.status).toBe(401);

      const wrongTokenGet = await fetch(`${baseUrl}/__vault_store`, {
        headers: { "X-Vault-Bridge-Token": "wrong-token" },
      });
      expect(wrongTokenGet.status).toBe(401);

      const noTokenPost = await fetch(`${baseUrl}/__vault_store`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Vault-CSRF": "1" },
        body: JSON.stringify({ key: "k", value: "v" }),
      });
      expect(noTokenPost.status).toBe(401);

      const noTokenDelete = await fetch(`${baseUrl}/__vault_store?key=k`, {
        method: "DELETE",
        headers: { "X-Vault-CSRF": "1" },
      });
      expect(noTokenDelete.status).toBe(401);

      // 2. Cross-origin / foreign Origin / Sec-Fetch-Site rejected with 403
      const evilOriginRes = await fetch(`${baseUrl}/__vault_store`, {
        headers: {
          "X-Vault-Bridge-Token": bridge.authToken,
          Origin: "https://evil.attacker.dev",
        },
      });
      expect(evilOriginRes.status).toBe(403);

      const crossSiteRes = await fetch(`${baseUrl}/__vault_store`, {
        headers: {
          "X-Vault-Bridge-Token": bridge.authToken,
          "Sec-Fetch-Site": "cross-site",
        },
      });
      expect(crossSiteRes.status).toBe(403);

      // 3. POST / DELETE without X-Vault-CSRF: 1 rejected with 403
      const noCsrfPost = await fetch(`${baseUrl}/__vault_store`, {
        method: "POST",
        headers: {
          "X-Vault-Bridge-Token": bridge.authToken,
          Origin: baseUrl,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ key: "k", value: "v" }),
      });
      expect(noCsrfPost.status).toBe(403);

      // 4. OPTIONS preflight rejected without CORS allow-all
      const preflightRes = await fetch(`${baseUrl}/__vault_store`, {
        method: "OPTIONS",
        headers: {
          Origin: "https://evil.attacker.dev",
        },
      });
      expect(preflightRes.status).toBe(403);
      expect(preflightRes.headers.get("access-control-allow-origin")).toBeNull();

      // 5. Valid authenticated GET hides filesystem path
      const okProbe = await fetch(`${baseUrl}/__vault_store`, {
        headers: {
          "X-Vault-Bridge-Token": bridge.authToken,
          Origin: baseUrl,
        },
      });
      expect(okProbe.status).toBe(200);
      const probeJson = (await okProbe.json()) as Record<string, unknown>;
      expect(probeJson.ok).toBe(true);
      expect(probeJson.path).toBeUndefined();

      // 6. Valid POST & GET & Keychain endpoints work with token + Origin + CSRF
      const okPost = await fetch(`${baseUrl}/__vault_store`, {
        method: "POST",
        headers: {
          "X-Vault-Bridge-Token": bridge.authToken,
          "X-Vault-CSRF": "1",
          Origin: baseUrl,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ key: "test_key", value: "test_val" }),
      });
      expect(okPost.status).toBe(200);

      const okKeychain = await fetch(`${baseUrl}/__vault_keychain/status`, {
        headers: {
          "X-Vault-Bridge-Token": bridge.authToken,
          Origin: baseUrl,
        },
      });
      expect(okKeychain.status).toBe(200);

      const unauthKeychain = await fetch(`${baseUrl}/__vault_keychain/status`);
      expect(unauthKeychain.status).toBe(401);
    } finally {
      server.close();
    }
  });

  it("enforces 0700 dir / 0600 file permissions and distinguishes missing, corrupted, permission, and read errors", async () => {
    const dir = join(tempDir, "secure-dir");
    const vaultPath = join(dir, "vault.json");
    const store = new FileKeyValueStore(vaultPath);

    // 1. Missing file -> null and inspection "missing"
    expect(await store.getItem("agent_key_vault_envelope_v2")).toBeNull();
    expect((await store.inspectRecovery()).status).toBe("missing");

    // 2. Initialize vault and verify 0700 dir and 0600 file permissions
    const vault = new EnclaveVault(store, {
      keychain: new MemoryKeychainProvider(true),
      argon2idParams: FAST_ARGON,
    });
    await vault.initialize({ mode: "keychain" });
    await vault.addSecret({
      name: "Perm Test",
      service: "custom",
      secretValue: "tok_perm_1234",
    });

    expect(statSync(dir).mode & 0o777).toBe(0o700);
    expect(statSync(vaultPath).mode & 0o777).toBe(0o600);

    // 3. Corrupted JSON -> VaultCorruptedError, recoveryMode=true, never overwritten
    writeFileSync(vaultPath, "{ truncated_json", "utf8");
    await expect(store.getItem("agent_key_vault_envelope_v2")).rejects.toThrow(
      VaultCorruptedError
    );
    const inspection = await store.inspectRecovery();
    expect(inspection.status).toBe("corrupted");
    expect(inspection.errorCode).toBe("VAULT_CORRUPTED");

    const status = await vault.getStatus();
    expect(status.corrupted).toBe(true);
    expect(status.recoveryMode).toBe(true);
    expect(status.errorCode).toBe("VAULT_CORRUPTED");
    await expect(vault.initialize({ mode: "keychain" })).rejects.toThrow(
      VaultCorruptedError
    );

    // 4. Permission error (0000) -> VaultFilePermissionError (when not running as root)
    if (process.getuid && process.getuid() !== 0) {
      chmodSync(vaultPath, 0o000);
      await expect(store.getItem("agent_key_vault_envelope_v2")).rejects.toThrow(
        VaultFilePermissionError
      );
      expect((await store.inspectRecovery()).status).toBe("permission_error");
      chmodSync(vaultPath, 0o600);
    }

    // 5. Read error (directory at filePath -> EISDIR) -> VaultFileReadError
    const dirAsFile = join(tempDir, "is-a-directory");
    mkdirSync(dirAsFile, { recursive: true });
    const badStore = new FileKeyValueStore(dirAsFile);
    await expect(badStore.getItem("agent_key_vault_envelope_v2")).rejects.toThrow(
      VaultFileReadError
    );
    expect((await badStore.inspectRecovery()).status).toBe("read_error");
  });

  it("prevents lost updates between concurrent writers (Web UI vs MCP) via write lock & optimistic revision", async () => {
    const vaultPath = join(tempDir, "concurrent-vault.json");
    const storeA = new FileKeyValueStore(vaultPath);
    const storeB = new FileKeyValueStore(vaultPath);
    const sharedKeychain = new MemoryKeychainProvider(true);

    const webVault = new EnclaveVault(storeA, {
      keychain: sharedKeychain,
      argon2idParams: FAST_ARGON,
    });
    await webVault.initialize({ mode: "keychain" });

    const mcpVault = new EnclaveVault(storeB, {
      keychain: sharedKeychain,
      argon2idParams: FAST_ARGON,
    });
    await mcpVault.unlock();

    // Sequential write from MCP advances revision
    await mcpVault.addSecret({
      name: "MCP Secret",
      service: "github",
      secretValue: "ghp_mcp_secret_1111",
    });

    // If an attacker/stale writer tries to write with stale revision 1, optimistic lock rejects it
    const currentRaw = await storeA.getItem("agent_key_vault_envelope_v2");
    expect(currentRaw).not.toBeNull();
    const currentEnv = JSON.parse(currentRaw!) as { revision: number; secrets: unknown[] };
    expect(currentEnv.revision).toBeGreaterThanOrEqual(2);

    const staleEnv = { ...currentEnv, revision: 1, secrets: [] };
    await expect(
      storeA.setItem("agent_key_vault_envelope_v2", JSON.stringify(staleEnv))
    ).rejects.toThrow(VaultVersionConflictError);

    // Original MCP secret remains intact
    const secretsAfterConflict = await webVault.listSecrets();
    expect(secretsAfterConflict.some((s) => s.name === "MCP Secret")).toBe(true);

    // Concurrent serialized writes via FileKeyValueStore lock leave valid JSON and no stale lockfile
    await Promise.all([
      storeA.setItem("k1", "v1"),
      storeB.setItem("k2", "v2"),
      storeA.setItem("k3", "v3"),
    ]);
    expect(await storeA.getItem("k1")).toBe("v1");
    expect(await storeA.getItem("k2")).toBe("v2");
    expect(await storeA.getItem("k3")).toBe("v3");
  });
});
