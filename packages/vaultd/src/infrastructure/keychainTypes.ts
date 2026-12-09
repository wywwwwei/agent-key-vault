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
    this.entries.set(account, kekB64);
  }

  async deleteKek(account: string): Promise<void> {
    this.entries.delete(account);
  }
}
