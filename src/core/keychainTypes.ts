import { buildBridgeHeaders, getBridgeAuthToken } from "./storage";

export type KeychainPlatform =
  | "macos-keychain"
  | "windows-credman"
  | "linux-secret-service"
  | "memory-mock"
  | "none";

export interface KeychainAvailability {
  available: boolean;
  platform: KeychainPlatform;
  reason?: string;
}

export interface KeychainProvider {
  checkAvailability(): Promise<KeychainAvailability>;
  getKek(account: string): Promise<string | null>;
  setKek(account: string, kekB64: string): Promise<void>;
  deleteKek(account: string): Promise<void>;
}

export class MemoryKeychainProvider implements KeychainProvider {
  private readonly entries = new Map<string, string>();
  private readonly available: boolean;

  constructor(available = true) {
    this.available = available;
  }

  async checkAvailability(): Promise<KeychainAvailability> {
    return this.available
      ? { available: true, platform: "memory-mock" }
      : {
          available: false,
          platform: "none",
          reason: "System keychain unavailable; Master Password required.",
        };
  }

  async getKek(account: string): Promise<string | null> {
    return this.entries.get(account) ?? null;
  }

  async setKek(account: string, kekB64: string): Promise<void> {
    if (!this.available) {
      throw new Error("System keychain unavailable");
    }
    this.entries.set(account, kekB64);
  }

  async deleteKek(account: string): Promise<void> {
    this.entries.delete(account);
  }
}

/**
 * Browser-side proxy to the local Vite bridge's `/__vault_keychain` endpoint.
 * Falls back cleanly to `available: false` in static web hosting or Chrome Extension mode.
 */
export class BrowserBridgeKeychainProvider implements KeychainProvider {
  private availabilityPromise: Promise<KeychainAvailability> | null = null;

  async checkAvailability(): Promise<KeychainAvailability> {
    if (
      typeof window === "undefined" ||
      !window.location.origin.startsWith("http") ||
      (typeof chrome !== "undefined" && Boolean(chrome.storage?.local)) ||
      !getBridgeAuthToken()
    ) {
      return {
        available: false,
        platform: "none",
        reason: "System keychain unavailable in extension/static browser; Master Password required.",
      };
    }

    if (!this.availabilityPromise) {
      this.availabilityPromise = (async () => {
        try {
          const res = await fetch("/__vault_keychain/status", {
            headers: buildBridgeHeaders(false),
          });
          if (res.ok && res.headers.get("X-T3-Vault-Bridge") === "1") {
            return (await res.json()) as KeychainAvailability;
          }
        } catch {
          // Local bridge absent
        }
        return {
          available: false,
          platform: "none" as const,
          reason: "System keychain bridge unavailable; Master Password required.",
        };
      })();
    }
    return this.availabilityPromise;
  }

  async getKek(account: string): Promise<string | null> {
    const res = await fetch(`/__vault_keychain?account=${encodeURIComponent(account)}`, {
      headers: buildBridgeHeaders(false),
    });
    if (!res.ok) return null;
    const json = (await res.json()) as { kekB64: string | null };
    return json.kekB64 ?? null;
  }

  async setKek(account: string, kekB64: string): Promise<void> {
    const res = await fetch("/__vault_keychain", {
      method: "POST",
      headers: buildBridgeHeaders(true, { "Content-Type": "application/json" }),
      body: JSON.stringify({ account, kekB64 }),
    });
    if (!res.ok) {
      const err = (await res.json().catch(() => ({}))) as { error?: string };
      throw new Error(err.error || "Failed to store KEK in system keychain");
    }
  }

  async deleteKek(account: string): Promise<void> {
    await fetch(`/__vault_keychain?account=${encodeURIComponent(account)}`, {
      method: "DELETE",
      headers: buildBridgeHeaders(true),
    }).catch(() => {});
  }
}
