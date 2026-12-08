import { chmodSync, mkdtempSync, mkdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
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

describe("P0-04 File Storage Hardening", () => {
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
