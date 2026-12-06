import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import type { KeychainAvailability, KeychainProvider } from "./keychainTypes";

const SERVICE_NAME = "agent-key-vault";

/**
 * macOS Keychain implementation using `/usr/bin/security` (no shell interpolation).
 */
export class MacOsKeychainProvider implements KeychainProvider {
  async checkAvailability(): Promise<KeychainAvailability> {
    if (process.platform !== "darwin") {
      return {
        available: false,
        platform: "none",
        reason: "macOS Keychain is only available on darwin.",
      };
    }
    try {
      execFileSync("/usr/bin/security", ["help"], { stdio: "ignore" });
      return { available: true, platform: "macos-keychain" };
    } catch {
      return {
        available: false,
        platform: "macos-keychain",
        reason: "/usr/bin/security is unavailable; Master Password required.",
      };
    }
  }

  async getKek(account: string): Promise<string | null> {
    try {
      const out = execFileSync(
        "/usr/bin/security",
        ["find-generic-password", "-s", SERVICE_NAME, "-a", account, "-w"],
        { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }
      );
      const trimmed = out.trim();
      return trimmed || null;
    } catch {
      return null;
    }
  }

  async setKek(account: string, kekB64: string): Promise<void> {
    execFileSync(
      "/usr/bin/security",
      ["add-generic-password", "-U", "-s", SERVICE_NAME, "-a", account, "-w", kekB64],
      { stdio: "ignore" }
    );
  }

  async deleteKek(account: string): Promise<void> {
    try {
      execFileSync(
        "/usr/bin/security",
        ["delete-generic-password", "-s", SERVICE_NAME, "-a", account],
        { stdio: "ignore" }
      );
    } catch {
      // Entry may already be absent
    }
  }
}

/**
 * Windows Credential Manager / DPAPI provider using PowerShell
 * (`Windows.Security.Credentials.PasswordVault` with CurrentUser isolation).
 * Falls back cleanly to `available: false` outside win32 or when unavailable.
 */
export class WindowsCredentialManagerProvider implements KeychainProvider {
  async checkAvailability(): Promise<KeychainAvailability> {
    if (process.platform !== "win32") {
      return {
        available: false,
        platform: "windows-credman",
        reason: "Windows Credential Manager is only available on win32; Master Password required.",
      };
    }
    try {
      execFileSync(
        "powershell.exe",
        ["-NoProfile", "-NonInteractive", "-Command", "[Windows.Security.Credentials.PasswordVault,Windows.Security.Credentials,ContentType=WindowsRuntime] | Out-Null"],
        { stdio: "ignore", timeout: 3000 }
      );
      return { available: true, platform: "windows-credman" };
    } catch {
      return {
        available: false,
        platform: "windows-credman",
        reason: "Windows PasswordVault unavailable in current session; Master Password required.",
      };
    }
  }

  private resourceKey(account: string): string {
    const hash = createHash("sha256").update(account).digest("hex").slice(0, 16);
    return `${SERVICE_NAME}:${hash}`;
  }

  async getKek(account: string): Promise<string | null> {
    if (process.platform !== "win32") return null;
    const res = this.resourceKey(account);
    const script = [
      "[Windows.Security.Credentials.PasswordVault,Windows.Security.Credentials,ContentType=WindowsRuntime] | Out-Null;",
      "$v = New-Object Windows.Security.Credentials.PasswordVault;",
      `$c = $v.Retrieve('${res}', '${account.replace(/'/g, "''")}');`,
      "$c.RetrievePassword();",
      "Write-Output $c.Password;",
    ].join(" ");
    try {
      const out = execFileSync(
        "powershell.exe",
        ["-NoProfile", "-NonInteractive", "-Command", script],
        { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: 5000 }
      );
      const trimmed = out.trim();
      return trimmed || null;
    } catch {
      return null;
    }
  }

  async setKek(account: string, kekB64: string): Promise<void> {
    if (process.platform !== "win32") {
      throw new Error("Windows Credential Manager is only available on win32.");
    }
    const res = this.resourceKey(account);
    const safeAcc = account.replace(/'/g, "''");
    const safeSecret = kekB64.replace(/'/g, "''");
    const script = [
      "[Windows.Security.Credentials.PasswordVault,Windows.Security.Credentials,ContentType=WindowsRuntime] | Out-Null;",
      "$v = New-Object Windows.Security.Credentials.PasswordVault;",
      `try { $old = $v.Retrieve('${res}', '${safeAcc}'); $v.Remove($old) } catch {};`,
      `$cred = New-Object Windows.Security.Credentials.PasswordCredential('${res}', '${safeAcc}', '${safeSecret}');`,
      "$v.Add($cred);",
    ].join(" ");
    execFileSync(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-Command", script],
      { stdio: "ignore", timeout: 5000 }
    );
  }

  async deleteKek(account: string): Promise<void> {
    if (process.platform !== "win32") return;
    const res = this.resourceKey(account);
    const safeAcc = account.replace(/'/g, "''");
    const script = [
      "[Windows.Security.Credentials.PasswordVault,Windows.Security.Credentials,ContentType=WindowsRuntime] | Out-Null;",
      "$v = New-Object Windows.Security.Credentials.PasswordVault;",
      `try { $old = $v.Retrieve('${res}', '${safeAcc}'); $v.Remove($old) } catch {};`,
    ].join(" ");
    try {
      execFileSync(
        "powershell.exe",
        ["-NoProfile", "-NonInteractive", "-Command", script],
        { stdio: "ignore", timeout: 5000 }
      );
    } catch {
      // ignore
    }
  }
}

/**
 * Linux Secret Service implementation using `secret-tool` (libsecret / GNOME Keyring / KWallet).
 * Passes secrets via stdin rather than argv and requires an active D-Bus user session.
 */
export class LinuxSecretServiceProvider implements KeychainProvider {
  async checkAvailability(): Promise<KeychainAvailability> {
    if (process.platform !== "linux") {
      return {
        available: false,
        platform: "linux-secret-service",
        reason: "Linux Secret Service is only available on linux; Master Password required.",
      };
    }
    if (!process.env.DBUS_SESSION_BUS_ADDRESS) {
      return {
        available: false,
        platform: "linux-secret-service",
        reason: "No active D-Bus session (headless Linux); Master Password required.",
      };
    }
    try {
      execFileSync("secret-tool", ["--version"], { stdio: "ignore", timeout: 2000 });
      return { available: true, platform: "linux-secret-service" };
    } catch {
      return {
        available: false,
        platform: "linux-secret-service",
        reason: "secret-tool (libsecret) not installed; Master Password required.",
      };
    }
  }

  async getKek(account: string): Promise<string | null> {
    if (process.platform !== "linux") return null;
    try {
      const out = execFileSync(
        "secret-tool",
        ["lookup", "service", SERVICE_NAME, "account", account],
        { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: 3000 }
      );
      const trimmed = out.trim();
      return trimmed || null;
    } catch {
      return null;
    }
  }

  async setKek(account: string, kekB64: string): Promise<void> {
    if (process.platform !== "linux") {
      throw new Error("Linux Secret Service is only available on linux.");
    }
    execFileSync(
      "secret-tool",
      ["store", "--label", `Agent Key Vault (${account})`, "service", SERVICE_NAME, "account", account],
      { input: kekB64, encoding: "utf8", stdio: ["pipe", "ignore", "ignore"], timeout: 3000 }
    );
  }

  async deleteKek(account: string): Promise<void> {
    if (process.platform !== "linux") return;
    try {
      execFileSync(
        "secret-tool",
        ["clear", "service", SERVICE_NAME, "account", account],
        { stdio: "ignore", timeout: 3000 }
      );
    } catch {
      // ignore
    }
  }
}

// Preserve backwards-compatible stub exports if referenced externally
export const WindowsCredentialManagerStub = WindowsCredentialManagerProvider;
export const LinuxSecretServiceStub = LinuxSecretServiceProvider;

export function createNodeKeychainProvider(
  platformOverride: NodeJS.Platform = process.platform
): KeychainProvider {
  if (process.env.AGENT_VAULT_DISABLE_KEYCHAIN === "1") {
    return {
      async checkAvailability() {
        return {
          available: false,
          platform: "none",
          reason: "System keychain disabled by AGENT_VAULT_DISABLE_KEYCHAIN=1; Master Password required.",
        };
      },
      async getKek() {
        return null;
      },
      async setKek() {
        throw new Error("System keychain disabled");
      },
      async deleteKek() {},
    };
  }

  if (platformOverride === "darwin") {
    return new MacOsKeychainProvider();
  }
  if (platformOverride === "win32") {
    return new WindowsCredentialManagerProvider();
  }
  if (platformOverride === "linux") {
    return new LinuxSecretServiceProvider();
  }
  return {
    async checkAvailability() {
      return {
        available: false,
        platform: "none",
        reason: `No system keychain provider for platform "${platformOverride}"; Master Password required.`,
      };
    },
    async getKek() {
      return null;
    },
    async setKek() {
      throw new Error(`No system keychain provider for platform "${platformOverride}"`);
    },
    async deleteKek() {},
  };
}
