import type { ProfileHealth, ProfileManifest } from "@agent-key-vault/profile-spi";
import { createMemoryStore, type KeyValueStore } from "../../infrastructure/storage";
import type { AuthorityTransaction } from "../../kernel/durableAuthorityStore";

export const PROFILE_SETTINGS_STORAGE_KEY = "agent_key_vault_profile_settings_v1";

export interface ProfileDescriptorRecord {
  manifest: ProfileManifest;
  lastHealth?: ProfileHealth;
  registeredAtMs: number;
}

export interface PersistedProfileSettings {
  formatVersion: 1;
  defaultProfileId: string;
  revision: number;
  updatedAtMs: number;
}

/**
 * Profiles state owner: persists default profile ID (with revision) and registered provider descriptors/health snapshots.
 */
export class ProfileRepository {
  private defaultProfileId = "local-vault";
  private revision = 0;
  private readonly records = new Map<string, ProfileDescriptorRecord>();

  constructor(
    private readonly store: KeyValueStore = createMemoryStore(),
    private readonly getActiveTx?: () => AuthorityTransaction | undefined
  ) {}

  async load(): Promise<void> {
    const raw = await this.store.getItem(PROFILE_SETTINGS_STORAGE_KEY);
    if (!raw) return;
    try {
      const parsed = JSON.parse(raw) as Partial<PersistedProfileSettings>;
      if (typeof parsed.defaultProfileId === "string" && parsed.defaultProfileId.trim()) {
        this.defaultProfileId = parsed.defaultProfileId.trim();
        this.revision = typeof parsed.revision === "number" ? parsed.revision : 1;
      }
    } catch {
      // Keep safe default if settings file is unparseable
    }
  }

  getDefaultProfileId(): string {
    return this.defaultProfileId;
  }

  getSettingsRevision(): number {
    return this.revision;
  }

  async setDefaultProfileId(profileId: string): Promise<PersistedProfileSettings> {
    const nextSettings: PersistedProfileSettings = {
      formatVersion: 1,
      defaultProfileId: profileId,
      revision: this.revision + 1,
      updatedAtMs: Date.now(),
    };
    this.getActiveTx?.()?.mutate("profiles", {
      namespace: "profiles",
      op: "put",
      key: "defaultProfile",
      afterImage: nextSettings,
    });
    await this.store.setItem(PROFILE_SETTINGS_STORAGE_KEY, JSON.stringify(nextSettings));
    this.defaultProfileId = profileId;
    this.revision = nextSettings.revision;
    return nextSettings;
  }

  upsertDescriptor(manifest: ProfileManifest): void {
    const existing = this.records.get(manifest.profileId);
    this.records.set(manifest.profileId, {
      manifest,
      lastHealth: existing?.lastHealth,
      registeredAtMs: existing?.registeredAtMs ?? Date.now(),
    });
  }

  updateHealth(profileId: string, health: ProfileHealth): void {
    const existing = this.records.get(profileId);
    if (existing) {
      existing.lastHealth = health;
    }
  }

  listDescriptors(): ProfileDescriptorRecord[] {
    return Array.from(this.records.values());
  }
}
