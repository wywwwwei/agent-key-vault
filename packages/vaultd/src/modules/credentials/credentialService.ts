import type {
  AddSecretInput,
  CredentialPolicy,
  ExecutionMode,
  PlannerCapability,
  RedactedSecretView,
  ServiceKind,
} from "@agent-key-vault/client-vaultd-api";
import { sealWithAesGcm } from "../../infrastructure/cryptoPrimitives";
import type { CredentialBindingV2, SealedSecretRecord } from "../../infrastructure/vaultTypes";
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

function defaultPlacementForProfile(
  profileId: string
): CredentialBindingV2["placement"] {
  if (profileId === "t3-cloud") return "t3-strict";
  if (profileId === "remote-storage") return "remote-storage";
  return "local-vault";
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
      credentialBinding: {
        profileId: targetProfileId,
        boundAtMs: nowMs,
        bindingRevision: 1,
        placement: defaultPlacementForProfile(targetProfileId),
        ...(materialRef ? { materialRef } : {}),
      },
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
            ...record.credentialBinding,
            bindingRevision: record.credentialBinding.bindingRevision ?? 1,
          }
        : {
            profileId: "local-vault",
            boundAtMs: record.createdAtMs,
            bindingRevision: 1,
            placement: "local-vault",
          },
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
    materialRef?: string;
    syncedToT3n?: boolean;
  }): Promise<RedactedSecretView> {
    this.deps.requireUnlockedDek();
    const nowMs = Date.now();
    const updated = await this.deps.repository.updateBindingFenced({
      credentialId: params.credentialId,
      expectedRevision: params.expectedRevision,
      nextBinding: {
        profileId: params.nextProfileId,
        boundAtMs: nowMs,
        bindingRevision: params.expectedRevision + 1,
        placement: defaultPlacementForProfile(params.nextProfileId),
        ...(params.materialRef ? { materialRef: params.materialRef } : {}),
      },
      syncedToT3n: params.syncedToT3n,
    });
    return toRedactedView(updated);
  }
}
