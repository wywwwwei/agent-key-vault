import { describe, expect, it } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { FileKeyValueStore } from "../packages/vaultd/src/infrastructure/fileStore";
import { MemoryKeychainProvider } from "../packages/vaultd/src/infrastructure/keychainTypes";
import { createMemoryStore } from "../packages/vaultd/src/infrastructure/storage";
import {
  T3CloudEnclaveBackend,
  VaultBackendRegistry,
} from "../packages/vaultd/src/profiles/vaultBackend";

const FAST_ARGON = { t: 1, m: 1024, p: 1, dkLen: 32 };

describe("VaultBackendRegistry & FileKeyValueStore", () => {
  it("defaults to LocalVaultBackend with local-vault mode and never labels local mode as TEE", async () => {
    const registry = new VaultBackendRegistry(createMemoryStore(), {
      keychain: new MemoryKeychainProvider(true),
      argon2idParams: FAST_ARGON,
    });
    const backend = registry.getBackend();
    await backend.initializeVault({ mode: "keychain" });
    const status = backend.getStatus();

    expect(backend.kind).toBe("local-vault");
    expect(status.executionMode).toBe("local-vault");
    expect(status.hardwareTeeAttested).toBe(false);
    expect(status.label).not.toContain("TEE");
    expect(status.connected).toBe(true);

    await backend.addSecret({
      name: "Service Key",
      service: "custom",
      secretValue: "secret_123456",
    });

    const list = await backend.listSecrets();
    expect(list.length).toBe(1);

    registry.switchToLocal();
    expect(registry.getBackend().kind).toBe("local-vault");
  });

  it("labels T3N as TEE only when connected and attestationVerified=true", () => {
    const store = createMemoryStore();
    const unattested = new T3CloudEnclaveBackend(store, {
      connected: true,
      environment: "testnet",
      nodeUrl: "https://cn-api.sg.testnet.t3n.terminal3.io",
      attestationVerified: false,
    });
    expect(unattested.getStatus().executionMode).toBe("t3-remote-unattested");
    expect(unattested.getStatus().hardwareTeeAttested).toBe(false);
    expect(unattested.getStatus().label).toBe("T3 Remote (Unattested)");

    const attested = new T3CloudEnclaveBackend(store, {
      connected: true,
      environment: "testnet",
      nodeUrl: "https://cn-api.sg.testnet.t3n.terminal3.io",
      attestationVerified: true,
    });
    expect(attested.getStatus().executionMode).toBe("t3-hardware-tee");
    expect(attested.getStatus().hardwareTeeAttested).toBe(true);
    expect(attested.getStatus().label).toContain("T3 TEE");
  });

  it("persists encrypted envelope across FileKeyValueStore restarts", async () => {
    const dir = mkdtempSync(join(tmpdir(), "agent-vault-test-"));
    try {
      const filePath = join(dir, "vault.json");
      const keychain = new MemoryKeychainProvider(true);
      const store1 = new FileKeyValueStore(filePath);
      const reg1 = new VaultBackendRegistry(store1, { keychain });
      await reg1.getBackend().initializeVault({ mode: "keychain" });
      await reg1.getBackend().addSecret({
        name: "Persisted Key",
        service: "custom",
        secretValue: "tok_persisted_9988",
      });

      const store2 = new FileKeyValueStore(filePath);
      const reg2 = new VaultBackendRegistry(store2, { keychain });
      const lockStatus = await reg2.getBackend().getLockStatus();
      expect(lockStatus.initialized).toBe(true);
      expect(lockStatus.locked).toBe(true);

      await reg2.getBackend().unlockVault();
      const secrets = await reg2.getBackend().listSecrets();
      const audit = await reg2.getBackend().getAuditEntries();

      expect(secrets.length).toBe(1);
      expect(secrets[0].last4).toBe("9988");
      expect(audit.length).toBe(2); // init + seal
      expect(audit[0].executionMode).toBe("local-vault");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
