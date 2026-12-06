import { execFileSync } from "node:child_process";
import {
  KeychainAvailability,
  KeychainProvider,
  MemoryKeychainProvider,
} from "./keychainTypes";

const KEYCHAIN_SERVICE = "agent-key-vault-kek";

/**
 * macOS Keychain implementation backed by `/usr/bin/security` using
 * `execFileSync` (fixed argument vector, zero shell interpolation).
 */
export class MacOsKeychainProvider implements KeychainProvider {
  async checkAvailability(): Promise<KeychainAvailability> {
    if (process.platform !== "darwin") {
      return {
        available: false,
        platform: "macos-keychain",
        reason: "macOS Keychain is only available on darwin",
      };
    }
    try {
      execFileSync("/usr/bin/security", ["list-keychains"], { stdio: "pipe" });
      return { available: true, platform: "macos-keychain" };
    } catch {
      return {
        available: false,
        platform: "macos-keychain",
        reason: "macOS security CLI is unavailable or keychain is inaccessible",
      };
    }
  }

  async getKek(account: string): Promise<string | null> {
    try {
      const out = execFileSync(
        "/usr/bin/security",
        ["find-generic-password", "-s", KEYCHAIN_SERVICE, "-a", account, "-w"],
        { encoding: "utf8", stdio: ["pipe", "pipe", "pipe"] }
      );
      const trimmed = out.trim();
      return trimmed.length > 0 ? trimmed : null;
    } catch {
      return null;
    }
  }

  async setKek(account: string, kekB64: string): Promise<void> {
    execFileSync(
      "/usr/bin/security",
      ["add-generic-password", "-U", "-s", KEYCHAIN_SERVICE, "-a", account, "-w", kekB64],
      { stdio: ["pipe", "pipe", "pipe"] }
    );
  }

  async deleteKek(account: string): Promise<void> {
    try {
      execFileSync(
        "/usr/bin/security",
        ["delete-generic-password", "-s", KEYCHAIN_SERVICE, "-a", account],
        { stdio: ["pipe", "pipe", "pipe"] }
      );
    } catch {
      // Ignore missing entry on delete
    }
  }
}

/**
 * Planned provider for Windows Credential Manager (`win32`).
 * Explicitly reports unavailable so callers require Master Password setup.
 */
export class WindowsCredentialManagerStub implements KeychainProvider {
  async checkAvailability(): Promise<KeychainAvailability> {
    return {
      available: false,
      platform: "windows-credman",
      reason: "Windows Credential Manager support is planned; please configure a Master Password.",
    };
  }
  async getKek(): Promise<string | null> {
    return null;
  }
  async setKek(): Promise<void> {
    throw new Error("Windows Credential Manager is not yet implemented; use Master Password mode.");
  }
  async deleteKek(): Promise<void> {}
}

/**
 * Planned provider for Linux Secret Service (`libsecret` / `secret-tool`).
 * Explicitly reports unavailable so callers require Master Password setup.
 */
export class LinuxSecretServiceStub implements KeychainProvider {
  async checkAvailability(): Promise<KeychainAvailability> {
    return {
      available: false,
      platform: "linux-secret-service",
      reason: "Linux Secret Service support is planned; please configure a Master Password.",
    };
  }
  async getKek(): Promise<string | null> {
    return null;
  }
  async setKek(): Promise<void> {
    throw new Error("Linux Secret Service is not yet implemented; use Master Password mode.");
  }
  async deleteKek(): Promise<void> {}
}

export function createNodeKeychainProvider(): KeychainProvider {
  if (process.env.AGENT_VAULT_DISABLE_KEYCHAIN === "1") {
    return new MemoryKeychainProvider(false);
  }
  if (process.platform === "darwin") {
    return new MacOsKeychainProvider();
  }
  if (process.platform === "win32") {
    return new WindowsCredentialManagerStub();
  }
  if (process.platform === "linux") {
    return new LinuxSecretServiceStub();
  }
  return new MemoryKeychainProvider(false);
}
