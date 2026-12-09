import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { LocalProfileProvider } from "../packages/profiles/local/src/index";
import { T3ProfileProvider } from "../packages/profiles/t3/src/index";
import { createAuthorityRuntime } from "../packages/vaultd/src/bootstrap";
import {
  createFileAuthorityDatabase,
  MemoryKeychainProvider,
} from "../packages/vaultd/src/infrastructure";

const FAST_ARGON = { t: 1, m: 1024, p: 1, dkLen: 32 };

describe("ProfilesModule, T3 Fail-Closed & FileAuthorityDatabase Persistence", () => {
  it("retires VaultBackendRegistry and enforces per-credential profile routing without local fallback", async () => {
    expect(existsSync(join(process.cwd(), "packages/vaultd/src/profiles/vaultBackend.ts"))).toBe(
      false
    );

    const rt = createAuthorityRuntime({
      keychain: new MemoryKeychainProvider(true),
      argon2idParams: FAST_ARGON,
    });
    await rt.lifecycle.initialize({ mode: "keychain" });

    const states = await rt.profiles.listProfileStates();
    expect(states.map((s) => s.manifest.profileId)).toEqual([
      "local-vault",
      "remote-storage",
      "t3-cloud",
    ]);
    expect(rt.profiles.getDefaultProfileId()).toBe("local-vault");

    await rt.credentials.addCredential({
      name: "Service Key",
      service: "custom",
      secretValue: "secret_123456",
    });

    const list = await rt.credentials.listRedacted();
    expect(list.length).toBe(1);
    expect(list[0].credentialBinding?.profileId).toBe("local-vault");
  });

  it("reports T3ProfileProvider as unready/unattested unless BOTH connected AND hardware-attested", async () => {
    const connectedUnattested = new T3ProfileProvider({
      isConnected: () => true,
      isAttested: () => false,
      getAttestationIdentity: () => "did:t3:unverified",
      executeRemoteTee: async () => ({ status: 200, body: "{}" }),
    });
    const unattestedHealth = await connectedUnattested.healthCheck();
    expect(unattestedHealth.ready).toBe(false);
    expect(unattestedHealth.attested).toBe(false);
    await expect(
      connectedUnattested.execute({
        requestId: "r-unattested",
        credential: {
          credentialId: "c1",
          placeholder: "{{vault.k}}",
          headerName: "Authorization",
          headerPrefix: "Bearer ",
        },
        method: "GET",
        url: "https://api.github.com/user",
      })
    ).rejects.toThrow(/not connected & attested/i);

    const attested = new T3ProfileProvider({
      isConnected: () => true,
      isAttested: () => true,
      getAttestationIdentity: () => "did:t3:tee-verified",
      executeRemoteTee: async () => ({
        status: 200,
        body: JSON.stringify({ ok: true }),
        outcome: "succeeded",
        sent: true,
        retryDisposition: "do-not-retry",
      }),
    });
    const attestedHealth = await attested.healthCheck();
    expect(attestedHealth.ready).toBe(true);
    expect(attestedHealth.attested).toBe(true);
    const execRes = await attested.execute({
      requestId: "r-attested",
      credential: {
        credentialId: "c1",
        placeholder: "{{vault.k}}",
        headerName: "Authorization",
        headerPrefix: "Bearer ",
      },
      method: "GET",
      url: "https://api.github.com/user",
    });
    expect(execRes.evidence.executionMode).toBe("t3-hardware-tee");
    expect(execRes.evidence.attested).toBe(true);
    expect(execRes.evidence.attestationIdentity).toBe("did:t3:tee-verified");
    expect(LocalProfileProvider).toBeDefined();
  });

  it("persists encrypted envelope and separated audit ledger across FileAuthorityDatabase restarts", async () => {
    const dir = mkdtempSync(join(tmpdir(), "agent-vault-test-"));
    try {
      const filePath = join(dir, "vault.json");
      const keychain = new MemoryKeychainProvider(true);
      const rt1 = createAuthorityRuntime({
        database: createFileAuthorityDatabase(filePath),
        keychain,
        argon2idParams: FAST_ARGON,
      });
      await rt1.lifecycle.initialize({ mode: "keychain" });
      await rt1.credentials.addCredential({
        name: "Persisted Key",
        service: "custom",
        secretValue: "tok_persisted_9988",
      });

      const rt2 = createAuthorityRuntime({
        database: createFileAuthorityDatabase(filePath),
        keychain,
        argon2idParams: FAST_ARGON,
      });
      const lockStatus = await rt2.lifecycle.getStatus();
      expect(lockStatus.initialized).toBe(true);
      expect(lockStatus.locked).toBe(true);

      await rt2.lifecycle.unlock();
      const secrets = await rt2.credentials.listRedacted();
      const audit = (await rt2.audit.queryAdminPage()).entries;

      expect(secrets.length).toBe(1);
      expect(secrets[0].last4).toBe("9988");
      expect(audit.length).toBe(2);
      expect(audit[0].executionMode).toBe("local-vault");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
