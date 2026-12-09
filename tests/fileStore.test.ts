import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { chmodSync, mkdtempSync, mkdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createAuthorityRuntime } from "../packages/vaultd/src/bootstrap";
import {
  createFileAuthorityDatabase,
  FileKeyValueStore,
  MemoryKeychainProvider,
  VaultCorruptedError,
  VaultFilePermissionError,
  VaultFileReadError,
  VaultVersionConflictError,
} from "../packages/vaultd/src/infrastructure";

const FAST_ARGON = { t: 1, m: 4096, p: 1, dkLen: 32 };

describe("FileKeyValueStore & FileAuthorityDatabase Integrity", () => {
  let tempDir: string;

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), "akv-filestore-"));
  });

  afterEach(() => {
    rmSync(tempDir, { recursive: true, force: true });
  });

  it("enforces 0700/0600 permissions, fails closed on corrupted JSON/permission/read errors", async () => {
    const vaultPath = join(tempDir, "nested", "vault.json");
    const db = createFileAuthorityDatabase(vaultPath);
    const store = db.envelopeStore as FileKeyValueStore;

    expect((await store.inspectRecovery()).status).toBe("missing");

    const rt = createAuthorityRuntime({
      database: db,
      keychain: new MemoryKeychainProvider(true),
      argon2idParams: FAST_ARGON,
    });
    await rt.lifecycle.initialize({ mode: "keychain" });
    await rt.credentials.addCredential({
      name: "Perm Test",
      service: "custom",
      secretValue: "tok_perm_1234",
    });

    const dir = join(tempDir, "nested");
    expect(statSync(dir).mode & 0o777).toBe(0o700);
    expect(statSync(vaultPath).mode & 0o777).toBe(0o600);

    writeFileSync(vaultPath, "{ truncated_json", "utf8");
    await expect(store.getItem("agent_key_vault_envelope_v2")).rejects.toThrow(
      VaultCorruptedError
    );
    const inspection = await store.inspectRecovery();
    expect(inspection.status).toBe("corrupted");
    expect(inspection.errorCode).toBe("VAULT_CORRUPTED");

    const status = await rt.lifecycle.getStatus();
    expect(status.corrupted).toBe(true);
    expect(status.recoveryMode).toBe(true);
    expect(status.errorCode).toBe("VAULT_CORRUPTED");
    await expect(rt.lifecycle.initialize({ mode: "keychain" })).rejects.toThrow(
      VaultCorruptedError
    );

    if (process.getuid && process.getuid() !== 0) {
      chmodSync(vaultPath, 0o000);
      await expect(store.getItem("agent_key_vault_envelope_v2")).rejects.toThrow(
        VaultFilePermissionError
      );
      expect((await store.inspectRecovery()).status).toBe("permission_error");
      chmodSync(vaultPath, 0o600);
    }

    const dirAsFile = join(tempDir, "is-a-directory");
    mkdirSync(dirAsFile, { recursive: true });
    const badStore = new FileKeyValueStore(dirAsFile);
    await expect(badStore.getItem("agent_key_vault_envelope_v2")).rejects.toThrow(
      VaultFileReadError
    );
    expect((await badStore.inspectRecovery()).status).toBe("read_error");
  });

  it("prevents lost updates between concurrent writers via write lock & optimistic revision", async () => {
    const vaultPath = join(tempDir, "concurrent-vault.json");
    const dbA = createFileAuthorityDatabase(vaultPath);
    const dbB = createFileAuthorityDatabase(vaultPath);
    const sharedKeychain = new MemoryKeychainProvider(true);

    const webRt = createAuthorityRuntime({
      database: dbA,
      keychain: sharedKeychain,
      argon2idParams: FAST_ARGON,
    });
    await webRt.lifecycle.initialize({ mode: "keychain" });

    const mcpRt = createAuthorityRuntime({
      database: dbB,
      keychain: sharedKeychain,
      argon2idParams: FAST_ARGON,
    });
    await mcpRt.lifecycle.unlock();

    await mcpRt.credentials.addCredential({
      name: "MCP Secret",
      service: "github",
      secretValue: "ghp_mcp_secret_1111",
    });

    const currentRaw = await dbA.envelopeStore.getItem("agent_key_vault_envelope_v2");
    expect(currentRaw).not.toBeNull();
    const currentEnv = JSON.parse(currentRaw!) as { revision: number; secrets: unknown[] };
    expect(currentEnv.revision).toBeGreaterThanOrEqual(2);

    const staleEnv = { ...currentEnv, revision: 1, secrets: [] };
    await expect(
      dbA.envelopeStore.setItem("agent_key_vault_envelope_v2", JSON.stringify(staleEnv))
    ).rejects.toThrow(VaultVersionConflictError);

    const secretsAfterConflict = await webRt.credentials.listRedacted();
    expect(secretsAfterConflict.some((s) => s.name === "MCP Secret")).toBe(true);

    await Promise.all([
      dbA.envelopeStore.setItem("k1", "v1"),
      dbB.envelopeStore.setItem("k2", "v2"),
      dbA.envelopeStore.setItem("k3", "v3"),
    ]);
    expect(await dbA.envelopeStore.getItem("k1")).toBe("v1");
    expect(await dbA.envelopeStore.getItem("k2")).toBe("v2");
    expect(await dbA.envelopeStore.getItem("k3")).toBe("v3");
  });
});
