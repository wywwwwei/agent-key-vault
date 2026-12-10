import {
  ProfileSpiError,
  type ProfileCapabilities,
  type ProfileExecutionRequest,
  type ProfileExecutionResult,
  type ProfileHealth,
  type ProfileManifest,
  type ProfileProvider,
  type RemoteEnvelopeV1,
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
 * Pure In-Memory / Testable CAS Ciphertext Store implementing `VaultStorePort` + `RemoteEnvelopeV1` (`AO-P0-05`).
 * Keyed by opaque random `objectId` (never Credential Name/Policy); NEVER sees plaintext secrets or raw DEK.
 */
export class MemoryCiphertextCasStore implements VaultStorePort {
  private readonly records = new Map<string, SealedCiphertextRecord>();
  private readonly remoteEnvelopes = new Map<string, RemoteEnvelopeV1>();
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
      throw new ProfileSpiError(
        "PROFILE_UNAVAILABLE",
        "remote-storage",
        "Remote ciphertext store unreachable"
      );
    }
    return this.records.get(credentialId) ?? null;
  }

  async putEnvelope(
    record: SealedCiphertextRecord,
    expectedEtag?: string
  ): Promise<SealedCiphertextRecord> {
    if (!this.healthy) {
      throw new ProfileSpiError(
        "PROFILE_UNAVAILABLE",
        "remote-storage",
        "Remote ciphertext store unreachable"
      );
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

  async getRemoteEnvelope(objectId: string): Promise<RemoteEnvelopeV1 | null> {
    if (!this.healthy) {
      throw new ProfileSpiError(
        "PROFILE_UNAVAILABLE",
        "remote-storage",
        "Remote ciphertext store unreachable"
      );
    }
    return this.remoteEnvelopes.get(objectId) ?? null;
  }

  async putRemoteEnvelope(
    envelope: RemoteEnvelopeV1,
    expectedEtag?: string
  ): Promise<RemoteEnvelopeV1> {
    if (!this.healthy) {
      throw new ProfileSpiError(
        "PROFILE_UNAVAILABLE",
        "remote-storage",
        "Remote ciphertext store unreachable"
      );
    }
    const existing = this.remoteEnvelopes.get(envelope.objectId);
    if (expectedEtag !== undefined && existing && existing.etag !== expectedEtag) {
      throw new ProfileSpiError(
        "MIGRATION_CONFLICT",
        "remote-storage",
        `CAS etag mismatch for remote object ${envelope.objectId}`
      );
    }
    const saved: RemoteEnvelopeV1 = {
      ...envelope,
      etag: envelope.etag || `etag_v${envelope.version}_${Date.now().toString(36)}`,
    };
    this.remoteEnvelopes.set(envelope.objectId, saved);
    return saved;
  }

  async deleteRemoteEnvelope(objectId: string): Promise<void> {
    this.remoteEnvelopes.delete(objectId);
  }
}

/**
 * Remote Ciphertext Store Provider (`AO-P0-05`):
 * Persists encrypted ciphertext envelopes + CAS tags remotely WITHOUT holding KEK/DEK
 * or decrypting secrets remotely; fails closed when store health fails or remote envelope is missing.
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
      const pingRes = await this.storePort.ping();
      return {
        profileId: this.manifest.profileId,
        lifecycleState: pingRes.ok ? "ACTIVATED" : "DEGRADED",
        ready: pingRes.ok,
        attested: false,
        reason: pingRes.ok ? undefined : pingRes.reason || "Remote ciphertext CAS unreachable",
        checkedAtMs: Date.now(),
      };
    } catch (err) {
      return {
        profileId: this.manifest.profileId,
        lifecycleState: "DEGRADED",
        ready: false,
        attested: false,
        reason: err instanceof Error ? err.message : "Remote ciphertext CAS health check failed",
        checkedAtMs: Date.now(),
      };
    }
  }

  async execute(req: ProfileExecutionRequest): Promise<ProfileExecutionResult> {
    if (!this.storePort) {
      throw new ProfileSpiError(
        "PROFILE_UNAVAILABLE",
        this.manifest.profileId,
        "Remote ciphertext store is not configured; refusing fallback to Local"
      );
    }
    const pingRes = await this.storePort.ping();
    if (!pingRes.ok) {
      throw new ProfileSpiError(
        "PROFILE_UNAVAILABLE",
        this.manifest.profileId,
        pingRes.reason || "Remote ciphertext store unreachable; refusing fallback to Local"
      );
    }
    if (!req.dryRun) {
      let verifiedPresent = false;
      if (req.credential.storageRef?.objectId && this.storePort.getRemoteEnvelope) {
        const remoteEnv = await this.storePort.getRemoteEnvelope(req.credential.storageRef.objectId);
        verifiedPresent = Boolean(remoteEnv);
      }
      if (!verifiedPresent) {
        const legacyEnv = await this.storePort.getEnvelope(req.credential.credentialId);
        verifiedPresent = Boolean(legacyEnv);
      }
      if (!verifiedPresent) {
        throw new ProfileSpiError(
          "PROFILE_UNAVAILABLE",
          this.manifest.profileId,
          `Credential "${req.credential.credentialId}" ciphertext envelope missing in remote storage; refusing fallback to Local`
        );
      }
    }
    if (!this.executeWithLocalAuthority) {
      throw new ProfileSpiError(
        "PROFILE_UNAVAILABLE",
        this.manifest.profileId,
        "Local execution authority callback is missing for remote-storage profile"
      );
    }
    const res = await this.executeWithLocalAuthority(req);
    return {
      ...res,
      evidence: {
        ...res.evidence,
        effectiveProfileId: this.manifest.profileId,
        storageProviderId: this.manifest.profileId,
        materialProviderId: req.credential.materialRef?.providerId ?? "local-custody",
        executionProviderId: req.credential.executionRef?.providerId ?? "local-vault",
      },
    };
  }
}
