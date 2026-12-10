import type {
  AddSecretInput,
  CredentialPlacement,
  CredentialPolicy,
  CredentialStorageRef,
  ExecutionMode,
  PlannerCapability,
  RedactedSecretView,
  ServiceKind,
} from "@agent-key-vault/client-vaultd-api";
import { sealWithAesGcm } from "../../infrastructure/cryptoPrimitives";
import type { CredentialBindingV3, SealedSecretRecord } from "../../infrastructure/vaultTypes";
import { CredentialRepository } from "./credentialRepository";

export interface CredentialPolicyPort {
  defaultForService(service: ServiceKind): CredentialPolicy;
  summarize(policy: CredentialPolicy): string;
  slugifyPlaceholder(name: string, service: ServiceKind): string;
}

export interface CredentialAuditPort {
  append(params: {
    executionMode: ExecutionMode;
    actor: string;
    credentialId: string;
    credentialName: string;
    placeholder: string;
    method: string;
    targetUrl: string;
    egressHost: string;
    verdict: "VAULT_MUTATION";
    policySummary: string;
    requestPayloadForDigest: unknown;
  }): Promise<unknown>;
}

export interface CredentialServiceDeps {
  repository: CredentialRepository;
  requireUnlockedDek: () => CryptoKey;
  policyPort: CredentialPolicyPort;
  auditPort?: CredentialAuditPort;
  defaultProfileIdResolver?: () => string;
  syncRemoteMaterial?: (params: {
    credentialId: string;
    profileId: string;
    secretName: string;
    secretValue: string;
    allowedHosts: string[];
  }) => Promise<{ synced: boolean; materialRef?: string }>;
}

function toRedactedView(record: SealedSecretRecord): RedactedSecretView {
  const { ciphertextB64: _c, nonceB64: _n, ...view } = record;
  return view;
}

function defaultPlacementForProfile(profileId: string): CredentialPlacement {
  if (profileId === "t3-cloud") return "t3-strict";
  if (profileId === "remote-storage") return "remote-storage";
  return "local";
}

function buildCredentialBindingV3(params: {
  credentialId: string;
  profileId: string;
  bindingRevision: number;
  nowMs: number;
  createdAt?: string;
  storageRef?: CredentialStorageRef;
  materialHandle?: string;
}): CredentialBindingV3 {
  const isoNow = new Date(params.nowMs).toISOString();
  const placement = defaultPlacementForProfile(params.profileId);
  const storageProviderId =
    params.profileId === "remote-storage" ? "remote-storage" : "local-vault";
  const materialProviderId =
    params.profileId === "t3-cloud" ? "t3-custody" : "local-custody";
  const executionProviderId = params.profileId;

  return {
    profileId: params.profileId,
    boundAtMs: params.nowMs,
    bindingRevision: params.bindingRevision,
    placement,
    storageRef: params.storageRef ?? {
      providerId: storageProviderId,
      storeId: storageProviderId,
      objectId: params.credentialId,
      version: 1,
      etag: `v1_${params.nowMs}`,
    },
    materialRef: {
      providerId: materialProviderId,
      handle: params.materialHandle || `custody://${params.credentialId}`,
      version: 1,
    },
    executionRef: {
      providerId: executionProviderId,
    },
    createdAt: params.createdAt ?? isoNow,
    updatedAt: isoNow,
  };
}

/**
 * Credentials capability service: owns redacted views, policy metadata,
 * per-credential bindings, and sealed material accessors without leaking plaintext.
 */
export class CredentialService {
  private defaultProfileIdResolver?: () => string;

  constructor(private readonly deps: CredentialServiceDeps) {
    this.defaultProfileIdResolver = deps.defaultProfileIdResolver;
  }

  setDefaultProfileIdResolver(resolver: () => string): void {
    this.defaultProfileIdResolver = resolver;
  }

  async listSecrets(): Promise<RedactedSecretView[]> {
    const records = await this.deps.repository.listRecords();
    return records.map(toRedactedView);
  }

  async getPlannerCapabilities(): Promise<PlannerCapability[]> {
    const records = await this.deps.repository.listRecords();
    return records.map((r) => ({
      id: r.id,
      name: r.name,
      service: r.service,
      placeholder: r.placeholder,
      allowedHosts: r.policy.allowedHosts,
      policySummary: this.deps.policyPort.summarize(r.policy),
    }));
  }

  async addSecret(
    input: AddSecretInput,
    executionMode: ExecutionMode = "local-vault"
  ): Promise<RedactedSecretView> {
    const dekKey = this.deps.requireUnlockedDek();
    const secretTrimmed = input.secretValue.trim();
    if (!secretTrimmed) {
      throw new Error("Credential secret value cannot be empty");
    }

    const { ciphertextB64, nonceB64 } = await sealWithAesGcm(dekKey, secretTrimmed);
    const nowMs = Date.now();
    const id = `cred_${nowMs.toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
    const policy = input.policy ?? this.deps.policyPort.defaultForService(input.service);
    const placeholder =
      input.placeholder?.trim() ||
      this.deps.policyPort.slugifyPlaceholder(input.name, input.service);
    const last4 = secretTrimmed.slice(-4);
    const targetProfileId =
      input.profileId?.trim() || this.defaultProfileIdResolver?.() || "local-vault";

    let syncedToT3n = false;
    let materialRef: string | undefined;
    if (
      (targetProfileId === "t3-cloud" ||
        executionMode === "t3-hardware-tee" ||
        executionMode === "t3-remote-unattested") &&
      this.deps.syncRemoteMaterial
    ) {
      const syncRes = await this.deps.syncRemoteMaterial({
        credentialId: id,
        profileId: targetProfileId,
        secretName: placeholder.replace(/[{}]/g, ""),
        secretValue: secretTrimmed,
        allowedHosts: policy.allowedHosts,
      });
      syncedToT3n = syncRes.synced;
      materialRef = syncRes.materialRef;
    }

    const record: SealedSecretRecord = {
      id,
      name: input.name.trim(),
      service: input.service,
      placeholder,
      last4,
      headerName: input.headerName?.trim() || "Authorization",
      headerPrefix: input.headerPrefix !== undefined ? input.headerPrefix : "Bearer ",
      ciphertextB64,
      nonceB64,
      version: 1,
      policy,
      createdAtMs: nowMs,
      updatedAtMs: nowMs,
      credentialBinding: buildCredentialBindingV3({
        credentialId: id,
        profileId: targetProfileId,
        bindingRevision: 1,
        nowMs,
        materialHandle: materialRef,
      }),
      syncedToT3n,
    };

    await this.deps.repository.appendRecord(record);

    await this.deps.auditPort?.append({
      executionMode,
      actor: "user:vault-owner",
      credentialId: record.id,
      credentialName: record.name,
      placeholder: record.placeholder,
      method: "VAULT_SEAL",
      targetUrl: `vault://local/${record.id}`,
      egressHost: policy.allowedHosts.join(",") || "none",
      verdict: "VAULT_MUTATION",
      policySummary: this.deps.policyPort.summarize(policy),
      requestPayloadForDigest: {
        action: "SEAL_CREDENTIAL",
        last4,
        policy,
        profileId: targetProfileId,
      },
    });

    return toRedactedView(record);
  }

  async updatePolicy(
    credentialId: string,
    policy: CredentialPolicy,
    executionMode: ExecutionMode = "local-vault"
  ): Promise<RedactedSecretView> {
    this.deps.requireUnlockedDek();
    const updated = await this.deps.repository.updateRecord(credentialId, (current) => ({
      ...current,
      policy,
      version: current.version + 1,
      updatedAtMs: Date.now(),
    }));

    await this.deps.auditPort?.append({
      executionMode,
      actor: "user:vault-owner",
      credentialId: updated.id,
      credentialName: updated.name,
      placeholder: updated.placeholder,
      method: "POLICY_UPDATE",
      targetUrl: `vault://local/${updated.id}/policy`,
      egressHost: policy.allowedHosts.join(",") || "none",
      verdict: "VAULT_MUTATION",
      policySummary: this.deps.policyPort.summarize(policy),
      requestPayloadForDigest: {
        action: "UPDATE_POLICY",
        version: updated.version,
        policy,
      },
    });

    return toRedactedView(updated);
  }

  async deleteSecret(
    credentialId: string,
    executionMode: ExecutionMode = "local-vault"
  ): Promise<void> {
    this.deps.requireUnlockedDek();
    const target = await this.deps.repository.deleteRecord(credentialId);
    if (!target) return;

    await this.deps.auditPort?.append({
      executionMode,
      actor: "user:vault-owner",
      credentialId: target.id,
      credentialName: target.name,
      placeholder: target.placeholder,
      method: "VAULT_DELETE",
      targetUrl: `vault://local/${target.id}`,
      egressHost: "local",
      verdict: "VAULT_MUTATION",
      policySummary: "Revoked from Vault",
      requestPayloadForDigest: { action: "REVOKE_CREDENTIAL", id: target.id },
    });
  }

  async getExecutionDescriptor(
    credentialId: string
  ): Promise<
    Pick<
      SealedSecretRecord,
      "id" | "placeholder" | "headerName" | "headerPrefix" | "credentialBinding"
    >
  > {
    this.deps.requireUnlockedDek();
    const record = await this.deps.repository.findRequiredById(credentialId);
    return {
      id: record.id,
      placeholder: record.placeholder,
      headerName: record.headerName,
      headerPrefix: record.headerPrefix,
      credentialBinding: record.credentialBinding
        ? {
            ...buildCredentialBindingV3({
              credentialId: record.id,
              profileId: record.credentialBinding.profileId || "local-vault",
              bindingRevision: record.credentialBinding.bindingRevision ?? 1,
              nowMs: record.credentialBinding.boundAtMs ?? record.createdAtMs,
            }),
            ...record.credentialBinding,
            bindingRevision: record.credentialBinding.bindingRevision ?? 1,
          }
        : buildCredentialBindingV3({
            credentialId: record.id,
            profileId: "local-vault",
            bindingRevision: 1,
            nowMs: record.createdAtMs,
          }),
    };
  }

  async getSealedRecordForAuthority(credentialId: string): Promise<SealedSecretRecord> {
    this.deps.requireUnlockedDek();
    return this.deps.repository.findRequiredById(credentialId);
  }

  async updateBindingFenced(params: {
    credentialId: string;
    expectedRevision: number;
    nextProfileId: string;
    storageRef?: CredentialStorageRef;
    materialRef?: string;
    syncedToT3n?: boolean;
  }): Promise<RedactedSecretView> {
    this.deps.requireUnlockedDek();
    const existing = await this.deps.repository.findRequiredById(params.credentialId);
    const nowMs = Date.now();
    const updated = await this.deps.repository.updateBindingFenced({
      credentialId: params.credentialId,
      expectedRevision: params.expectedRevision,
      nextBinding: buildCredentialBindingV3({
        credentialId: params.credentialId,
        profileId: params.nextProfileId,
        bindingRevision: params.expectedRevision + 1,
        nowMs,
        createdAt: existing.credentialBinding?.createdAt,
        storageRef: params.storageRef,
        materialHandle: params.materialRef,
      }),
      syncedToT3n: params.syncedToT3n,
    });
    return toRedactedView(updated);
  }
}
