import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { createAuthorityRuntime } from "../packages/vaultd/src/bootstrap";
import {
  createFileAuthorityDatabase,
  InvalidMasterPasswordError,
  MemoryKeychainProvider,
  VaultAlreadyInitializedError,
  VaultCorruptedError,
  type VaultEnvelopeV2,
  VaultLockedError,
} from "../packages/vaultd/src/infrastructure";
import { executeCredentialWorkflow } from "../packages/vaultd/src/workflows";

const FAST_ARGON = { t: 1, m: 1024, p: 1, dkLen: 32 };
const FAST_SCRYPT = { N: 1024, r: 8, p: 1, dkLen: 32 };

describe("P0-02 Envelope Encryption, Keychain, Lock/Unlock & Recovery", () => {
  it("stores ONLY ciphertext, nonces, KDF salt/params, and wrapped DEK in vault.json; offline copy cannot decrypt", async () => {
    const dir = mkdtempSync(join(tmpdir(), "vault-offline-copy-"));
    try {
      const filePath = join(dir, "vault.json");
      const copiedPath = join(dir, "copied-vault.json");
      const keychain = new MemoryKeychainProvider(true);
      const rt = createAuthorityRuntime({
        database: createFileAuthorityDatabase(filePath),
        keychain,
        argon2idParams: FAST_ARGON,
      });

      await rt.lifecycle.initialize({ mode: "keychain" });
      const secretPlain = "sk_live_TopSecretOfflineCopyTest_9911";
      const added = await rt.credentials.addCredential({
        name: "Prod API",
        service: "custom",
        secretValue: secretPlain,
      });

      const rawDisk = readFileSync(filePath, "utf8");
      expect(rawDisk).not.toContain(secretPlain);
      expect(rawDisk).not.toContain("MASTER_KEY");

      const parsed = JSON.parse(rawDisk) as VaultEnvelopeV2;
      expect(parsed.version).toBe(2);
      expect(parsed.kdf.algorithm).toBe("os-keychain");
      expect(parsed.kdf.saltB64).toBeTruthy();
      expect(parsed.wrappedDek.ciphertextB64).toBeTruthy();
      expect(parsed.wrappedDek.nonceB64).toBeTruthy();
      expect(parsed.secrets[0].ciphertextB64).toBeTruthy();
      expect(parsed.secrets[0].nonceB64).toBeTruthy();

      copyFileSync(filePath, copiedPath);
      const attackerRt = createAuthorityRuntime({
        database: createFileAuthorityDatabase(copiedPath),
        keychain: new MemoryKeychainProvider(true),
      });

      await expect(attackerRt.lifecycle.unlock()).rejects.toThrow(InvalidMasterPasswordError);
      await expect(
        executeCredentialWorkflow(
          {
            kernel: attackerRt.kernel,
            lifecycle: attackerRt.lifecycle,
            credentials: attackerRt.credentials,
            profiles: attackerRt.profiles,
            execution: attackerRt.execution,
          },
          {
            requestId: "req-attacker",
            credentialId: added.id,
            method: "GET",
            url: "https://api.example.com/v1/data",
          }
        )
      ).rejects.toThrow(VaultLockedError);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("requires Master Password when system keychain is unavailable", async () => {
    const unavailableKc = new MemoryKeychainProvider(false);
    expect((await unavailableKc.checkAvailability()).available).toBe(false);

    const rt = createAuthorityRuntime({
      keychain: unavailableKc,
      argon2idParams: FAST_ARGON,
    });

    await expect(rt.lifecycle.initialize({ mode: "keychain" })).rejects.toThrow();
    const status = await rt.lifecycle.initialize({
      mode: "password",
      masterPassword: "strong-password-99",
    });
    expect(status.kdfAlgorithm).toBe("argon2id");
    expect(status.locked).toBe(false);
  });

  it("rejects wrong password WITHOUT overwriting vault.json and unlocks with correct password (Argon2id & scrypt)", async () => {
    for (const kdfAlgorithm of ["argon2id", "scrypt"] as const) {
      const dir = mkdtempSync(join(tmpdir(), `vault-pw-${kdfAlgorithm}-`));
      try {
        const filePath = join(dir, "vault.json");
        let seenHeader = "";
        const rt = createAuthorityRuntime({
          database: createFileAuthorityDatabase(filePath),
          keychain: new MemoryKeychainProvider(false),
          argon2idParams: FAST_ARGON,
          scryptParams: FAST_SCRYPT,
          dnsResolver: async () => [{ address: "93.184.216.34", family: 4 }],
          pinnedFetch: async (_u, init) => {
            seenHeader = (init?.headers as Record<string, string>).Authorization;
            return new Response("{}", { status: 200 });
          },
        });

        await rt.lifecycle.initialize({
          mode: "password",
          masterPassword: "correct-horse-battery",
          kdfAlgorithm,
        });
        const added = await rt.credentials.addCredential({
          name: "Key",
          service: "custom",
          secretValue: "secret_abc_7777",
        });

        const snapshotBeforeWrongPw = readFileSync(filePath, "utf8");
        rt.lifecycle.lock();

        await expect(rt.lifecycle.unlock("wrong-password-000")).rejects.toThrow(
          InvalidMasterPasswordError
        );
        expect(readFileSync(filePath, "utf8")).toBe(snapshotBeforeWrongPw);
        expect(rt.lifecycle.isLocked()).toBe(true);

        await expect(
          rt.lifecycle.initialize({ mode: "password", masterPassword: "overwrite-attempt" })
        ).rejects.toThrow(VaultAlreadyInitializedError);

        await rt.lifecycle.unlock("correct-horse-battery");
        expect(rt.lifecycle.isLocked()).toBe(false);

        const res = await executeCredentialWorkflow(
          {
            kernel: rt.kernel,
            lifecycle: rt.lifecycle,
            credentials: rt.credentials,
            profiles: rt.profiles,
            execution: rt.execution,
          },
          {
            requestId: "req-unlock-ok",
            credentialId: added.id,
            method: "GET",
            url: "https://api.example.com/v1/ok",
          }
        );
        expect(res.headers?.["x-akv-allowed"]).toBe("true");
        expect(seenHeader).toBe("Bearer secret_abc_7777");
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it("changes Master Password by re-wrapping DEK ONLY without re-encrypting Secrets", async () => {
    const dir = mkdtempSync(join(tmpdir(), "vault-passwd-"));
    try {
      const filePath = join(dir, "vault.json");
      let seenHeader = "";
      const rt = createAuthorityRuntime({
        database: createFileAuthorityDatabase(filePath),
        keychain: new MemoryKeychainProvider(false),
        argon2idParams: FAST_ARGON,
        dnsResolver: async () => [{ address: "93.184.216.34", family: 4 }],
        pinnedFetch: async (_u, init) => {
          seenHeader = (init?.headers as Record<string, string>).Authorization;
          return new Response("{}", { status: 200 });
        },
      });

      await rt.lifecycle.initialize({
        mode: "password",
        masterPassword: "initial-password-1",
      });
      const added = await rt.credentials.addCredential({
        name: "S1",
        service: "custom",
        secretValue: "secret_value_unchanged_5555",
      });

      const beforeEnv = JSON.parse(readFileSync(filePath, "utf8")) as VaultEnvelopeV2;
      const beforeSecretCiphertext = beforeEnv.secrets[0].ciphertextB64;
      const beforeSecretNonce = beforeEnv.secrets[0].nonceB64;
      const beforeWrappedDek = beforeEnv.wrappedDek.ciphertextB64;

      await expect(
        rt.lifecycle.changeMasterPassword("wrong-old-pw", "new-password-2")
      ).rejects.toThrow(InvalidMasterPasswordError);

      await rt.lifecycle.changeMasterPassword("initial-password-1", "new-password-2");

      const afterEnv = JSON.parse(readFileSync(filePath, "utf8")) as VaultEnvelopeV2;
      expect(afterEnv.wrappedDek.ciphertextB64).not.toBe(beforeWrappedDek);
      expect(afterEnv.secrets[0].ciphertextB64).toBe(beforeSecretCiphertext);
      expect(afterEnv.secrets[0].nonceB64).toBe(beforeSecretNonce);

      rt.lifecycle.lock();
      await expect(rt.lifecycle.unlock("initial-password-1")).rejects.toThrow(
        InvalidMasterPasswordError
      );
      await rt.lifecycle.unlock("new-password-2");

      await executeCredentialWorkflow(
        {
          kernel: rt.kernel,
          lifecycle: rt.lifecycle,
          credentials: rt.credentials,
          profiles: rt.profiles,
          execution: rt.execution,
        },
        {
          requestId: "req-after-passwd",
          credentialId: added.id,
          method: "GET",
          url: "https://api.example.com/v1/check",
        }
      );
      expect(seenHeader).toBe("Bearer secret_value_unchanged_5555");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rotates DEK, re-encrypting all Secrets with fresh nonces while preserving plaintext", async () => {
    const dir = mkdtempSync(join(tmpdir(), "vault-rotate-"));
    try {
      const filePath = join(dir, "vault.json");
      const rt = createAuthorityRuntime({
        database: createFileAuthorityDatabase(filePath),
        keychain: new MemoryKeychainProvider(false),
        argon2idParams: FAST_ARGON,
      });

      await rt.lifecycle.initialize({ mode: "password", masterPassword: "master-pw-rotate" });
      const added = await rt.credentials.addCredential({
        name: "S1",
        service: "custom",
        secretValue: "secret_for_rotation_3344",
      });

      const beforeEnv = JSON.parse(readFileSync(filePath, "utf8")) as VaultEnvelopeV2;
      await rt.lifecycle.rotateDek("master-pw-rotate");
      const afterEnv = JSON.parse(readFileSync(filePath, "utf8")) as VaultEnvelopeV2;

      expect(afterEnv.wrappedDek.ciphertextB64).not.toBe(beforeEnv.wrappedDek.ciphertextB64);
      expect(afterEnv.secrets[0].ciphertextB64).not.toBe(beforeEnv.secrets[0].ciphertextB64);
      expect(afterEnv.secrets[0].nonceB64).not.toBe(beforeEnv.secrets[0].nonceB64);

      let seenHeader = "";
      const freshRt = createAuthorityRuntime({
        database: createFileAuthorityDatabase(filePath),
        keychain: new MemoryKeychainProvider(false),
        argon2idParams: FAST_ARGON,
        dnsResolver: async () => [{ address: "93.184.216.34", family: 4 }],
        pinnedFetch: async (_u, init) => {
          seenHeader = (init?.headers as Record<string, string>).Authorization;
          return new Response("{}", { status: 200 });
        },
      });
      await freshRt.lifecycle.unlock("master-pw-rotate");

      await executeCredentialWorkflow(
        {
          kernel: freshRt.kernel,
          lifecycle: freshRt.lifecycle,
          credentials: freshRt.credentials,
          profiles: freshRt.profiles,
          execution: freshRt.execution,
        },
        {
          requestId: "req-after-rotate",
          credentialId: added.id,
          method: "GET",
          url: "https://api.example.com/v1/ok",
        }
      );
      expect(seenHeader).toBe("Bearer secret_for_rotation_3344");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("auto-locks after idle timeout and throws clear errors on corrupted files", async () => {
    const dir = mkdtempSync(join(tmpdir(), "vault-idle-corrupt-"));
    try {
      const filePath = join(dir, "vault.json");
      const rt = createAuthorityRuntime({
        database: createFileAuthorityDatabase(filePath),
        keychain: new MemoryKeychainProvider(true),
        idleTimeoutMs: 40,
      });
      await rt.lifecycle.initialize({ mode: "keychain" });
      expect(rt.lifecycle.isLocked()).toBe(false);

      await new Promise((r) => setTimeout(r, 80));
      expect(rt.lifecycle.isLocked()).toBe(true);

      writeFileSync(filePath, "{ truncated-json", "utf8");
      const brokenRt = createAuthorityRuntime({
        database: createFileAuthorityDatabase(filePath),
        keychain: new MemoryKeychainProvider(true),
      });
      await expect(brokenRt.lifecycle.unlock()).rejects.toThrow(VaultCorruptedError);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
