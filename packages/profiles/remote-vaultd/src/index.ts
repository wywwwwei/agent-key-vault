import { randomBytes } from "node:crypto";
import type { ProxyExecuteRequest } from "@agent-key-vault/client-vaultd-api";
import {
  ProfileSpiError,
  type ProfileCapabilities,
  type ProfileExecutionRequest,
  type ProfileExecutionResult,
  type ProfileHealth,
  type ProfileManifest,
  type ProfileProvider,
} from "@agent-key-vault/profile-spi";

export interface RemoteVaultdProfileConfig {
  profileId?: string;
  authorityId: string;
  baseUrl: string;
  token: string;
  maxHops?: number;
}

export class RemoteVaultdProfileProvider implements ProfileProvider {
  readonly manifest: ProfileManifest;
  private readonly config: RemoteVaultdProfileConfig;

  constructor(config: RemoteVaultdProfileConfig) {
    this.config = config;
    this.manifest = {
      profileId: config.profileId || "remote-vaultd",
      kind: "remote-vaultd",
      spiVersion: "1.0",
      displayName: `Remote vaultd (${config.baseUrl})`,
      requiresAttestation: false,
      supportsSubprocessIsolation: true,
    };
  }

  getCapabilities(): ProfileCapabilities {
    return {
      supportsExecuteProxy: true,
      supportsMigration: true,
      supportsAttestation: false,
    };
  }

  async healthCheck(): Promise<ProfileHealth> {
    try {
      const res = await fetch(`${this.config.baseUrl.replace(/\/+$/, "")}/v1/health`, {
        headers: { Authorization: `Bearer ${this.config.token}` },
      });
      const ok = res.ok;
      return {
        profileId: this.manifest.profileId,
        lifecycleState: ok ? "ACTIVATED" : "DISCOVERED",
        ready: ok,
        attested: false,
        reason: ok ? undefined : `Remote vaultd returned HTTP ${res.status}`,
        checkedAtMs: Date.now(),
      };
    } catch (err) {
      return {
        profileId: this.manifest.profileId,
        lifecycleState: "DISCOVERED",
        ready: false,
        attested: false,
        reason: err instanceof Error ? err.message : "Remote vaultd unreachable",
        checkedAtMs: Date.now(),
      };
    }
  }

  async execute(req: ProfileExecutionRequest): Promise<ProfileExecutionResult> {
    const maxHops = req.delegation?.maxHops ?? this.config.maxHops ?? 3;
    const currentChain = req.delegation?.authorityChain ?? [];
    const hopCount = (req.delegation?.hopCount ?? 0) + 1;

    if (currentChain.includes(this.config.authorityId)) {
      throw new ProfileSpiError(
        "DELEGATION_LOOP_DETECTED",
        this.manifest.profileId,
        `Delegation loop detected for authority "${this.config.authorityId}"`
      );
    }
    if (hopCount > maxHops) {
      throw new ProfileSpiError(
        "DELEGATION_HOP_LIMIT",
        this.manifest.profileId,
        `Delegation hop count ${hopCount} exceeds maxHops=${maxHops}`
      );
    }

    const dto: ProxyExecuteRequest = {
      credentialId: req.credential.credentialId,
      method: req.method,
      url: req.url,
      headers: req.headers,
      body: req.body,
      timeoutMs: req.timeoutMs,
      dryRun: req.dryRun,
      delegation: {
        requestId: req.delegation?.requestId || req.requestId,
        originAuthorityId: req.delegation?.originAuthorityId || this.config.authorityId,
        authorityChain: [...currentChain, this.config.authorityId],
        hopCount,
        maxHops,
        delegationToken: req.delegation?.delegationToken || randomBytes(16).toString("base64url"),
      },
    };

    const res = await fetch(`${this.config.baseUrl.replace(/\/+$/, "")}/v1/proxy/execute`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${this.config.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(dto),
    });

    if (!res.ok) {
      throw new ProfileSpiError(
        "PROFILE_UNAVAILABLE",
        this.manifest.profileId,
        `Remote vaultd execution failed with HTTP ${res.status}`
      );
    }

    const json = (await res.json()) as {
      status: number;
      body: string;
      headers?: Record<string, string>;
    };

    return {
      status: json.status,
      body: json.body,
      headers: json.headers,
      evidence: {
        effectiveProfileId: this.manifest.profileId,
        executionMode: "remote-isolated-proxy",
        attested: false,
        delegationHopCount: hopCount,
      },
    };
  }
}
