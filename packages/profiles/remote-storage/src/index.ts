import {
  ProfileSpiError,
  type ProfileCapabilities,
  type ProfileExecutionRequest,
  type ProfileExecutionResult,
  type ProfileHealth,
  type ProfileManifest,
  type ProfileProvider,
  type SealedCiphertextRecord,
  type VaultStorePort,
} from "@agent-key-vault/profile-spi";

export interface RemoteCiphertextStoreConfig {
  profileId?: string;
  displayName?: string;
  endpointLabel?: string;
  storePort?: VaultStorePort;
  executeWithLocalAuthority?: (req: ProfileExecutionRequest) => Promise<ProfileExecutionResult>;
}

/**
 * Pure In-Memory / Testable CAS Ciphertext Store implementing VaultStorePort.
 * Stores ONLY encrypted ciphertext records + etag; NEVER sees plaintext secrets or DEKs.
 */
export class MemoryCiphertextCasStore implements VaultStorePort {
  private readonly records = new Map<string, SealedCiphertextRecord>();
  private healthy = true;

  setHealthy(healthy: boolean): void {
    this.healthy = healthy;
  }

  async ping(): Promise<{ ok: boolean; latencyMs: number; reason?: string }> {
    return {
      ok: this.healthy,
      latencyMs: 1,
      reason: this.healthy ? undefined : "Remote ciphertext CAS store unreachable",
    };
  }

  async getEnvelope(credentialId: string): Promise<SealedCiphertextRecord | null> {
    if (!this.healthy) {
      throw new ProfileSpiError("PROFILE_UNAVAILABLE", "remote-storage", "Remote ciphertext store unreachable");
    }
    return this.records.get(credentialId) ?? null;
  }

  async putEnvelope(
    record: SealedCiphertextRecord,
    expectedEtag?: string
  ): Promise<SealedCiphertextRecord> {
    if (!this.healthy) {
      throw new ProfileSpiError("PROFILE_UNAVAILABLE", "remote-storage", "Remote ciphertext store unreachable");
    }
    const existing = this.records.get(record.credentialId);
    if (expectedEtag !== undefined && existing && existing.etag !== expectedEtag) {
      throw new ProfileSpiError(
        "MIGRATION_CONFLICT",
        "remote-storage",
        `CAS etag mismatch for credential ${record.credentialId}`
      );
    }
    const saved: SealedCiphertextRecord = {
      ...record,
      etag: record.etag || `etag_${record.version}_${Date.now().toString(36)}`,
    };
    this.records.set(record.credentialId, saved);
    return saved;
  }

  async deleteEnvelope(credentialId: string): Promise<void> {
    this.records.delete(credentialId);
  }
}

/**
 * Remote Ciphertext Store Provider (P03 / A03 / A04):
 * Replaces the deprecated delegated `remote-vaultd` proxy loop.
 * Persists encrypted ciphertext envelopes + CAS tags remotely WITHOUT holding KEK/DEK
 * or decrypting secrets remotely; fails closed when store health fails or credential
 * ciphertext is missing.
 */
export class RemoteCiphertextStoreProvider implements ProfileProvider {
  readonly manifest: ProfileManifest;
  readonly storePort?: VaultStorePort;
  private readonly executeWithLocalAuthority?: (
    req: ProfileExecutionRequest
  ) => Promise<ProfileExecutionResult>;

  constructor(config: RemoteCiphertextStoreConfig = {}) {
    this.storePort = config.storePort;
    this.executeWithLocalAuthority = config.executeWithLocalAuthority;
    this.manifest = {
      profileId: config.profileId || "remote-storage",
      kind: "remote-storage",
      spiVersion: "1.0",
      displayName:
        config.displayName ||
        (config.endpointLabel
          ? `Remote Ciphertext Store (${config.endpointLabel})`
          : "Remote Ciphertext Store (Ciphertext CAS)"),
      requiresAttestation: false,
      supportsSubprocessIsolation: false,
    };
  }

  getCapabilities(): ProfileCapabilities {
    return {
      supportsExecuteProxy: Boolean(this.executeWithLocalAuthority),
      supportsMigration: true,
      supportsAttestation: false,
    };
  }

  async healthCheck(): Promise<ProfileHealth> {
    if (!this.storePort) {
      return {
        profileId: this.manifest.profileId,
        lifecycleState: "DISCOVERED",
        ready: false,
        attested: false,
        reason: "Remote ciphertext CAS endpoint not configured",
        checkedAtMs: Date.now(),
      };
    }
    try {
      const ping = await this.storePort.ping();
      return {
        profileId: this.manifest.profileId,
        lifecycleState: ping.ok ? "READY" : "CONNECTED",
        ready: ping.ok,
        attested: false,
        reason: ping.reason,
        checkedAtMs: Date.now(),
      };
    } catch (err) {
      return {
        profileId: this.manifest.profileId,
        lifecycleState: "DISCOVERED",
        ready: false,
        attested: false,
        reason: err instanceof Error ? err.message : "Remote ciphertext store check failed",
        checkedAtMs: Date.now(),
      };
    }
  }

  async execute(req: ProfileExecutionRequest): Promise<ProfileExecutionResult> {
    if (!this.storePort) {
      throw new ProfileSpiError(
        "PROFILE_UNAVAILABLE",
        this.manifest.profileId,
        "Remote ciphertext store is not configured; refusing silent fallback to Local."
      );
    }
    const sealed = await this.storePort.getEnvelope(req.credential.credentialId);
    if (!sealed) {
      throw new ProfileSpiError(
        "MATERIAL_UNAVAILABLE",
        this.manifest.profileId,
        `Sealed ciphertext missing from remote-storage for credential "${req.credential.credentialId}"`
      );
    }
    if (!this.executeWithLocalAuthority) {
      throw new ProfileSpiError(
        "PROFILE_UNAVAILABLE",
        this.manifest.profileId,
        "Authority execution transport not attached to remote-storage provider"
      );
    }
    const res = await this.executeWithLocalAuthority(req);
    return {
      ...res,
      evidence: {
        ...res.evidence,
        effectiveProfileId: this.manifest.profileId,
        executionMode: "local-vault",
        attested: false,
      },
    };
  }
}
