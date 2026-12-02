import { describe, expect, it } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { FileKeyValueStore } from "../src/core/fileStore";
import { createMemoryStore } from "../src/core/storage";
import { VaultBackendRegistry } from "../src/core/vaultBackend";

describe("VaultBackendRegistry & FileKeyValueStore", () => {
  it("defaults to LocalVaultBackend and supports switching cleanly", async () => {
    const registry = new VaultBackendRegistry(createMemoryStore());
    expect(registry.getBackend().kind).toBe("local-vault");
    expect(registry.getBackend().getStatus().connected).toBe(true);

    await registry.getBackend().addSecret({
      name: "Service Key",
      service: "custom",
      secretValue: "secret_123456",
    });

    const list = await registry.getBackend().listSecrets();
    expect(list.length).toBe(1);

    registry.switchToLocal();
    expect(registry.getBackend().kind).toBe("local-vault");
  });

  it("persists secrets and audit logs via FileKeyValueStore", async () => {
    const dir = mkdtempSync(join(tmpdir(), "t3-vault-test-"));
    try {
      const filePath = join(dir, "vault.json");
      const store1 = new FileKeyValueStore(filePath);
      const reg1 = new VaultBackendRegistry(store1);
      await reg1.getBackend().addSecret({
        name: "Persisted Key",
        service: "custom",
        secretValue: "tok_persisted_9988",
      });

      const store2 = new FileKeyValueStore(filePath);
      const reg2 = new VaultBackendRegistry(store2);
      const secrets = await reg2.getBackend().listSecrets();
      const audit = await reg2.getBackend().getAuditEntries();

      expect(secrets.length).toBe(1);
      expect(secrets[0].last4).toBe("9988");
      expect(audit.length).toBe(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
