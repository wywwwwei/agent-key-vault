import { describe, expect, it } from "vitest";
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { EnclaveVault } from "../packages/vaultd/src/application/enclaveVault";
import { FileKeyValueStore } from "../packages/vaultd/src/infrastructure/fileStore";
import { MemoryKeychainProvider } from "../packages/vaultd/src/infrastructure/keychainTypes";
import {
  LinuxSecretServiceStub,
  WindowsCredentialManagerStub,
} from "../packages/vaultd/src/infrastructure/nodeKeychain";
import { createMemoryStore } from "../packages/vaultd/src/infrastructure/storage";
import {
  InvalidMasterPasswordError,
  VaultAlreadyInitializedError,
  VaultCorruptedError,
  VaultEnvelopeV2,
  VaultLockedError,
} from "../packages/vaultd/src/domain/types";

const FAST_ARGON = { t: 1, m: 1024, p: 1, dkLen: 32 };
const FAST_SCRYPT = { N: 1024, r: 8, p: 1, dkLen: 32 };

describe("P0-02 Envelope Encryption, Keychain, Lock/Unlock & Recovery", () => {
  it("stores ONLY ciphertext, nonces, KDF salt/params, and wrapped DEK in vault.json; offline copy cannot decrypt", async () => {
    const dir = mkdtempSync(join(tmpdir(), "vault-offline-copy-"));
    try {
      const filePath = join(dir, "vault.json");
      const copiedPath = join(dir, "copied-vault.json");
      const keychain = new MemoryKeychainProvider(true);
      const vault = new EnclaveVault(new FileKeyValueStore(filePath), {
        keychain,
        argon2idParams: FAST_ARGON,
      });

      await vault.initialize({ mode: "keychain" });
      const secretPlain = "sk_live_TopSecretOfflineCopyTest_9911";
      const added = await vault.addSecret({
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

      // Simulate attacker copying vault.json to another machine without the macOS Keychain KEK
      copyFileSync(filePath, copiedPath);
      const attackerVault = new EnclaveVault(new FileKeyValueStore(copiedPath), {
        keychain: new MemoryKeychainProvider(true), // empty keychain on attacker machine
      });

      await expect(attackerVault.unlock()).rejects.toThrow(InvalidMasterPasswordError);
      await expect(
        attackerVault.executeWithEnclaveProxy({
          credentialId: added.id,
          actor: "attacker",
          stepTitle: "Try decrypt",
          method: "GET",
          url: "https://api.example.com/v1/data",
        })
      ).rejects.toThrow(VaultLockedError);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("requires Master Password when system keychain is unavailable (Windows/Linux stubs)", async () => {
    const winAvail = await new WindowsCredentialManagerStub().checkAvailability();
    const linuxAvail = await new LinuxSecretServiceStub().checkAvailability();
    expect(winAvail.available).toBe(false);
    expect(linuxAvail.available).toBe(false);

    const vault = new EnclaveVault(createMemoryStore(), {
      keychain: new LinuxSecretServiceStub(),
      argon2idParams: FAST_ARGON,
    });

    await expect(vault.initialize({ mode: "keychain" })).rejects.toThrow();
    const status = await vault.initialize({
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
        const vault = new EnclaveVault(new FileKeyValueStore(filePath), {
          keychain: new MemoryKeychainProvider(false),
          argon2idParams: FAST_ARGON,
          scryptParams: FAST_SCRYPT,
        });

        await vault.initialize({
          mode: "password",
          masterPassword: "correct-horse-battery",
          kdfAlgorithm,
        });
        const added = await vault.addSecret({
          name: "Key",
          service: "custom",
          secretValue: "secret_abc_7777",
        });

        const snapshotBeforeWrongPw = readFileSync(filePath, "utf8");
        vault.lock();

        // Wrong password must fail AND leave vault.json untouched
        await expect(vault.unlock("wrong-password-000")).rejects.toThrow(
          InvalidMasterPasswordError
        );
        expect(readFileSync(filePath, "utf8")).toBe(snapshotBeforeWrongPw);
        expect(vault.isLocked()).toBe(true);

        // Cannot re-initialize over an existing vault
        await expect(
          vault.initialize({ mode: "password", masterPassword: "overwrite-attempt" })
        ).rejects.toThrow(VaultAlreadyInitializedError);

        // Correct password unlocks cleanly
        await vault.unlock("correct-horse-battery");
        expect(vault.isLocked()).toBe(false);

        let seenHeader = "";
        const res = await vault.executeWithEnclaveProxy({
          credentialId: added.id,
          actor: "test",
          stepTitle: "GET",
          method: "GET",
          url: "https://api.example.com/v1/ok",
          fetchImpl: async (_u, init) => {
            seenHeader = (init?.headers as Record<string, string>).Authorization;
            return new Response("{}", { status: 200 });
          },
        });
        expect(res.allowed).toBe(true);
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
      const vault = new EnclaveVault(new FileKeyValueStore(filePath), {
        keychain: new MemoryKeychainProvider(false),
        argon2idParams: FAST_ARGON,
      });

      await vault.initialize({
        mode: "password",
        masterPassword: "initial-password-1",
      });
      const added = await vault.addSecret({
        name: "S1",
        service: "custom",
        secretValue: "secret_value_unchanged_5555",
      });

      const beforeEnv = JSON.parse(readFileSync(filePath, "utf8")) as VaultEnvelopeV2;
      const beforeSecretCiphertext = beforeEnv.secrets[0].ciphertextB64;
      const beforeSecretNonce = beforeEnv.secrets[0].nonceB64;
      const beforeWrappedDek = beforeEnv.wrappedDek.ciphertextB64;

      // Wrong current password must fail without modifying vault
      await expect(
        vault.changeMasterPassword("wrong-old-pw", "new-password-2")
      ).rejects.toThrow(InvalidMasterPasswordError);

      await vault.changeMasterPassword("initial-password-1", "new-password-2");

      const afterEnv = JSON.parse(readFileSync(filePath, "utf8")) as VaultEnvelopeV2;
      expect(afterEnv.wrappedDek.ciphertextB64).not.toBe(beforeWrappedDek);
      // Verify secrets were NOT re-encrypted
      expect(afterEnv.secrets[0].ciphertextB64).toBe(beforeSecretCiphertext);
      expect(afterEnv.secrets[0].nonceB64).toBe(beforeSecretNonce);

      vault.lock();
      await expect(vault.unlock("initial-password-1")).rejects.toThrow(
        InvalidMasterPasswordError
      );
      await vault.unlock("new-password-2");

      let seenHeader = "";
      await vault.executeWithEnclaveProxy({
        credentialId: added.id,
        actor: "test",
        stepTitle: "GET",
        method: "GET",
        url: "https://api.example.com/v1/check",
        fetchImpl: async (_u, init) => {
          seenHeader = (init?.headers as Record<string, string>).Authorization;
          return new Response("{}", { status: 200 });
        },
      });
      expect(seenHeader).toBe("Bearer secret_value_unchanged_5555");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rotates DEK, re-encrypting all Secrets with fresh nonces while preserving plaintext", async () => {
    const dir = mkdtempSync(join(tmpdir(), "vault-rotate-"));
    try {
      const filePath = join(dir, "vault.json");
      const vault = new EnclaveVault(new FileKeyValueStore(filePath), {
        keychain: new MemoryKeychainProvider(false),
        argon2idParams: FAST_ARGON,
      });

      await vault.initialize({ mode: "password", masterPassword: "master-pw-rotate" });
      const added = await vault.addSecret({
        name: "S1",
        service: "custom",
        secretValue: "secret_for_rotation_3344",
      });

      const beforeEnv = JSON.parse(readFileSync(filePath, "utf8")) as VaultEnvelopeV2;
      await vault.rotateDek("master-pw-rotate");
      const afterEnv = JSON.parse(readFileSync(filePath, "utf8")) as VaultEnvelopeV2;

      expect(afterEnv.wrappedDek.ciphertextB64).not.toBe(beforeEnv.wrappedDek.ciphertextB64);
      expect(afterEnv.secrets[0].ciphertextB64).not.toBe(beforeEnv.secrets[0].ciphertextB64);
      expect(afterEnv.secrets[0].nonceB64).not.toBe(beforeEnv.secrets[0].nonceB64);

      // Re-unlock from disk and verify secret still decrypts accurately
      const freshVault = new EnclaveVault(new FileKeyValueStore(filePath), {
        keychain: new MemoryKeychainProvider(false),
        argon2idParams: FAST_ARGON,
      });
      await freshVault.unlock("master-pw-rotate");

      let seenHeader = "";
      await freshVault.executeWithEnclaveProxy({
        credentialId: added.id,
        actor: "test",
        stepTitle: "GET",
        method: "GET",
        url: "https://api.example.com/v1/ok",
        fetchImpl: async (_u, init) => {
          seenHeader = (init?.headers as Record<string, string>).Authorization;
          return new Response("{}", { status: 200 });
        },
      });
      expect(seenHeader).toBe("Bearer secret_for_rotation_3344");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("auto-locks after idle timeout and throws clear errors on corrupted files", async () => {
    const dir = mkdtempSync(join(tmpdir(), "vault-idle-corrupt-"));
    try {
      const filePath = join(dir, "vault.json");
      const vault = new EnclaveVault(new FileKeyValueStore(filePath), {
        keychain: new MemoryKeychainProvider(true),
        idleTimeoutMs: 40,
      });
      await vault.initialize({ mode: "keychain" });
      expect(vault.isLocked()).toBe(false);

      await new Promise((r) => setTimeout(r, 80));
      expect(vault.isLocked()).toBe(true);

      // Simulate truncated / interrupted JSON write corruption
      writeFileSync(filePath, "{ truncated-json", "utf8");
      const brokenVault = new EnclaveVault(new FileKeyValueStore(filePath), {
        keychain: new MemoryKeychainProvider(true),
      });
      await expect(brokenVault.unlock()).rejects.toThrow(VaultCorruptedError);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
