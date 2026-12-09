import type { ProfileHealth, ProfileManifest } from "@agent-key-vault/profile-spi";

export interface ProfileDescriptorRecord {
  manifest: ProfileManifest;
  lastHealth?: ProfileHealth;
  registeredAtMs: number;
}

/**
 * Profiles state owner: stores default profile ID and registered provider descriptors/health snapshots.
 */
export class ProfileRepository {
  private defaultProfileId = "local-vault";
  private readonly records = new Map<string, ProfileDescriptorRecord>();

  getDefaultProfileId(): string {
    return this.defaultProfileId;
  }

  setDefaultProfileId(profileId: string): void {
    this.defaultProfileId = profileId;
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
