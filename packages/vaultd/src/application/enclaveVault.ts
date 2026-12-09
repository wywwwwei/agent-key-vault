import type { AuditLedger } from "../domain/auditLedger";
import { sealWithAesGcm } from "../domain/crypto";
import {
  executeHttpProxy,
  HttpProxyRequest,
  HttpProxyResponse,
} from "./httpProxyExecutor";
import { defaultPolicyForService, RateLimitStore, summarizePolicy } from "../domain/policyEngine";
import type { DnsResolver, PinnedFetch } from "../domain/ssrfGuard";
import { KeyValueStore, unifiedStorage } from "../infrastructure/storage";
import { syncSecretToT3nOrgVault } from "../profiles/t3nAdapter";
import {
  CredentialPolicy,
  ExecutionMode,
  SealedSecretRecord,
  ServiceKind,
  VaultLockStatus,
} from "../domain/types";
import {
  DEFAULT_IDLE_TIMEOUT_MS,
  VaultInitOptions,
  VaultLifecycleManager,
  VaultLifecycleOptions,
} from "./vaultLifecycle";

export { DEFAULT_IDLE_TIMEOUT_MS };
export type { VaultInitOptions };

export interface AddSecretInput {
  name: string;
  service: ServiceKind;
  secretValue: string;
  placeholder?: string;
  headerName?: string;
  headerPrefix?: string;
  policy?: CredentialPolicy;
  profileId?: string;
}

export interface RedactedSecretView {
  id: string;
  name: string;
  service: ServiceKind;
  placeholder: string;
  last4: string;
  headerName: string;
  headerPrefix: string;
  version: number;
  policy: CredentialPolicy;
  createdAtMs: number;
  updatedAtMs: number;
  credentialBinding?: {
    profileId: string;
    boundAtMs: number;
    bindingRevision?: number;
  };
  syncedToT3n?: boolean;
}

export type EnclaveHttpRequest = HttpProxyRequest;
export type EnclaveHttpResponse = HttpProxyResponse;

export interface EnclaveVaultOptions extends VaultLifecycleOptions {
  dnsResolver?: DnsResolver;
  pinnedFetch?: PinnedFetch;
  rateLimitStore?: RateLimitStore;
  defaultProfileIdResolver?: () => string;
}

import { slugifyPlaceholder } from "../domain/policyEngine";
export { slugifyPlaceholder };

/**
 * Envelope-encrypted Credential Vault Facade:
 * - Delegates KDF/DEK/lock/password/rotation lifecycle to `VaultLifecycleManager`.
 * - Delegates policy-gated HTTP execution, SSRF/DNS/redirect guards to `executeHttpProxy`.
 * - Exposes Secret CRUD returning only redacted views (never raw secrets or ciphertexts).
 */
export class EnclaveVault {
  private readonly lifecycle: VaultLifecycleManager;
  private readonly dnsResolver?: DnsResolver;
  private readonly pinnedFetch?: PinnedFetch;
  private readonly rateLimitStore?: RateLimitStore;
  private defaultProfileIdResolver?: () => string;
  readonly ledger: AuditLedger;

  constructor(store: KeyValueStore = unifiedStorage, options: EnclaveVaultOptions = {}) {
    this.lifecycle = new VaultLifecycleManager(store, options);
    this.dnsResolver = options.dnsResolver;
    this.pinnedFetch = options.pinnedFetch;
    this.rateLimitStore = options.rateLimitStore;
    this.defaultProfileIdResolver = options.defaultProfileIdResolver;
    this.ledger = this.lifecycle.ledger;
  }

  setDefaultProfileIdResolver(resolver: () => string): void {
    this.defaultProfileIdResolver = resolver;
  }

  isLocked(): boolean {
    return this.lifecycle.isLocked();
  }

  setIdleTimeoutMs(ms: number): void {
    this.lifecycle.setIdleTimeoutMs(ms);
  }

  getStatus(): Promise<VaultLockStatus> {
    return this.lifecycle.getStatus();
  }

  initialize(options: VaultInitOptions = {}): Promise<VaultLockStatus> {
    return this.lifecycle.initialize(options);
  }

  unlock(password?: string): Promise<VaultLockStatus> {
    return this.lifecycle.unlock(password);
  }

  lock(): void {
    this.lifecycle.lock();
  }

  changeMasterPassword(oldPassword: string, newPassword: string): Promise<void> {
    return this.lifecycle.changeMasterPassword(oldPassword, newPassword);
  }

  rotateDek(password?: string): Promise<void> {
    return this.lifecycle.rotateDek(password);
  }

  async listSecrets(): Promise<RedactedSecretView[]> {
    const env = await this.lifecycle.readEnvelopeOptional();
    if (!env) return [];
    return env.secrets.map(({ ciphertextB64: _c, nonceB64: _n, ...rest }) => rest);
  }

  async getPlannerCapabilities(): Promise<
    Array<{
      id: string;
      name: string;
      service: ServiceKind;
      placeholder: string;
      allowedHosts: string[];
      policySummary: string;
    }>
  > {
    const env = await this.lifecycle.readEnvelopeOptional();
    if (!env) return [];
    return env.secrets.map((r) => ({
      id: r.id,
      name: r.name,
      service: r.service,
      placeholder: r.placeholder,
      allowedHosts: r.policy.allowedHosts,
      policySummary: summarizePolicy(r.policy),
    }));
  }

  async addSecret(
    input: AddSecretInput,
    executionMode: ExecutionMode = "local-vault"
  ): Promise<RedactedSecretView> {
    const dekKey = this.lifecycle.requireUnlockedDek();
    const secretTrimmed = input.secretValue.trim();
    if (!secretTrimmed) {
      throw new Error("Credential secret value cannot be empty");
    }

    const envelope = await this.lifecycle.readEnvelopeRequired();
    const { ciphertextB64, nonceB64 } = await sealWithAesGcm(dekKey, secretTrimmed);
    const nowMs = Date.now();
    const id = `cred_${nowMs.toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
    const policy = input.policy ?? defaultPolicyForService(input.service);
    const placeholder = input.placeholder?.trim() || slugifyPlaceholder(input.name, input.service);
    const last4 = secretTrimmed.slice(-4);

    let syncedToT3n = false;
    if (executionMode === "t3-hardware-tee" || executionMode === "t3-remote-unattested") {
      const syncRes = await syncSecretToT3nOrgVault({
        secretName: placeholder.replace(/[{}]/g, ""),
        secretValue: secretTrimmed,
        allowedHosts: policy.allowedHosts,
      });
      syncedToT3n = syncRes.synced;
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
        profileId: input.profileId?.trim() || this.defaultProfileIdResolver?.() || "local-vault",
        boundAtMs: nowMs,
        bindingRevision: 1,
      },
      syncedToT3n,
    };

    await this.lifecycle.writeEnvelope({
      ...envelope,
      secrets: [...envelope.secrets, record],
    });

    await this.ledger.append({
      executionMode,
      actor: "user:vault-owner",
      credentialId: record.id,
      credentialName: record.name,
      placeholder: record.placeholder,
      method: "VAULT_SEAL",
      targetUrl: `vault://local/${record.id}`,
      egressHost: policy.allowedHosts.join(",") || "none",
      verdict: "VAULT_MUTATION",
      policySummary: summarizePolicy(policy),
      requestPayloadForDigest: {
        action: "SEAL_CREDENTIAL",
        last4,
        policy,
      },
    });

    const { ciphertextB64: _c, nonceB64: _n, ...view } = record;
    return view;
  }

  async updatePolicy(
    credentialId: string,
    policy: CredentialPolicy,
    executionMode: ExecutionMode = "local-vault"
  ): Promise<RedactedSecretView> {
    this.lifecycle.requireUnlockedDek();
    const envelope = await this.lifecycle.readEnvelopeRequired();
    const idx = envelope.secrets.findIndex((r) => r.id === credentialId);
    if (idx === -1) {
      throw new Error(`Credential not found: ${credentialId}`);
    }
    const updated: SealedSecretRecord = {
      ...envelope.secrets[idx],
      policy,
      version: envelope.secrets[idx].version + 1,
      updatedAtMs: Date.now(),
    };
    const nextSecrets = [...envelope.secrets];
    nextSecrets[idx] = updated;
    await this.lifecycle.writeEnvelope({
      ...envelope,
      secrets: nextSecrets,
    });

    await this.ledger.append({
      executionMode,
      actor: "user:vault-owner",
      credentialId: updated.id,
      credentialName: updated.name,
      placeholder: updated.placeholder,
      method: "POLICY_UPDATE",
      targetUrl: `vault://local/${updated.id}/policy`,
      egressHost: policy.allowedHosts.join(",") || "none",
      verdict: "VAULT_MUTATION",
      policySummary: summarizePolicy(policy),
      requestPayloadForDigest: {
        action: "UPDATE_POLICY",
        version: updated.version,
        policy,
      },
    });

    const { ciphertextB64: _c, nonceB64: _n, ...view } = updated;
    return view;
  }

  async deleteSecret(
    credentialId: string,
    executionMode: ExecutionMode = "local-vault"
  ): Promise<void> {
    this.lifecycle.requireUnlockedDek();
    const envelope = await this.lifecycle.readEnvelopeRequired();
    const target = envelope.secrets.find((r) => r.id === credentialId);
    if (!target) return;

    await this.lifecycle.writeEnvelope({
      ...envelope,
      secrets: envelope.secrets.filter((r) => r.id !== credentialId),
    });

    await this.ledger.append({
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

  async getCredentialExecutionDescriptor(
    credentialId: string
  ): Promise<Pick<SealedSecretRecord, "id" | "placeholder" | "headerName" | "headerPrefix" | "credentialBinding">> {
    this.lifecycle.requireUnlockedDek();
    const envelope = await this.lifecycle.readEnvelopeRequired();
    const record = envelope.secrets.find((r) => r.id === credentialId);
    if (!record) {
      throw new Error(`Credential missing or revoked: ${credentialId}`);
    }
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
          },
    };
  }

  /**
   * Audited credential migration across execution profiles (AR-P1-05 / P06):
   * plan -> verify target readiness -> prepare/copy sealed material -> switch binding -> commit (or rollback).
   */
  async migrateCredentialProfile(params: {
    credentialId: string;
    targetProfileId: string;
    verifyTargetReady: (profileId: string) => Promise<void>;
    prepareMaterial?: (ctx: {
      credentialId: string;
      fromProfileId: string;
      toProfileId: string;
      sealedMaterial: {
        ciphertextB64: string;
        nonceB64: string;
        version: number;
        updatedAtMs: number;
      };
    }) => Promise<void>;
    rollbackMaterial?: (ctx: {
      credentialId: string;
      fromProfileId: string;
      toProfileId: string;
    }) => Promise<void>;
    actor?: string;
  }): Promise<{
    credentialId: string;
    previousProfileId: string;
    targetProfileId: string;
    bindingRevision: number;
    migratedAtMs: number;
  }> {
    this.lifecycle.requireUnlockedDek();
    const envelope = await this.lifecycle.readEnvelopeRequired();
    const record = envelope.secrets.find((r) => r.id === params.credentialId);
    if (!record) {
      throw new Error(`Credential missing or revoked: ${params.credentialId}`);
    }
    const previousProfileId = record.credentialBinding?.profileId || "local-vault";
    const previousRevision = record.credentialBinding?.bindingRevision ?? 1;
    const nextRevision = previousRevision + 1;
    const actor = params.actor || "owner:admin";
    const nowMs = Date.now();

    await this.ledger.append({
      executionMode: "local-vault",
      actor,
      credentialId: record.id,
      credentialName: record.name,
      placeholder: record.placeholder,
      method: "MIGRATION_PLAN",
      targetUrl: `vault://migration/${record.id}/${previousProfileId}->${params.targetProfileId}`,
      egressHost: "local",
      verdict: "VAULT_MUTATION",
      policySummary: summarizePolicy(record.policy),
      requestPayloadForDigest: {
        action: "MIGRATION_PLAN",
        previousProfileId,
        targetProfileId: params.targetProfileId,
        expectedBindingRevision: previousRevision,
      },
    });

    let materialPrepared = false;
    try {
      await params.verifyTargetReady(params.targetProfileId);
      if (params.prepareMaterial) {
        await params.prepareMaterial({
          credentialId: record.id,
          fromProfileId: previousProfileId,
          toProfileId: params.targetProfileId,
          sealedMaterial: {
            ciphertextB64: record.ciphertextB64,
            nonceB64: record.nonceB64,
            version: record.version,
            updatedAtMs: nowMs,
          },
        });
        materialPrepared = true;
      }
      const updatedRecord: SealedSecretRecord = {
        ...record,
        updatedAtMs: nowMs,
        credentialBinding: {
          profileId: params.targetProfileId,
          boundAtMs: nowMs,
          bindingRevision: nextRevision,
        },
      };
      await this.lifecycle.writeEnvelope({
        ...envelope,
        secrets: envelope.secrets.map((r) => (r.id === record.id ? updatedRecord : r)),
      });
      await this.ledger.append({
        executionMode: "local-vault",
        actor,
        credentialId: record.id,
        credentialName: record.name,
        placeholder: record.placeholder,
        method: "MIGRATION_COMPLETED",
        targetUrl: `vault://migration/${record.id}/${params.targetProfileId}`,
        egressHost: "local",
        verdict: "VAULT_MUTATION",
        policySummary: summarizePolicy(record.policy),
        requestPayloadForDigest: {
          action: "MIGRATION_COMPLETED",
          previousProfileId,
          targetProfileId: params.targetProfileId,
          bindingRevision: nextRevision,
          materialPrepared,
        },
      });
      return {
        credentialId: record.id,
        previousProfileId,
        targetProfileId: params.targetProfileId,
        bindingRevision: nextRevision,
        migratedAtMs: nowMs,
      };
    } catch (err) {
      if (materialPrepared && params.rollbackMaterial) {
        try {
          await params.rollbackMaterial({
            credentialId: record.id,
            fromProfileId: previousProfileId,
            toProfileId: params.targetProfileId,
          });
        } catch {
          // preserve primary migration error
        }
      }
      await this.ledger.append({
        executionMode: "local-vault",
        actor,
        credentialId: record.id,
        credentialName: record.name,
        placeholder: record.placeholder,
        method: "MIGRATION_ROLLED_BACK",
        targetUrl: `vault://migration/${record.id}/${previousProfileId}`,
        egressHost: "local",
        verdict: "DENIED",
        phase: "FAILED",
        denyReason: err instanceof Error ? err.message : String(err),
        policySummary: summarizePolicy(record.policy),
        requestPayloadForDigest: {
          action: "MIGRATION_ROLLED_BACK",
          previousProfileId,
          targetProfileId: params.targetProfileId,
        },
      });
      throw err;
    }
  }

  async executeWithEnclaveProxy(req: EnclaveHttpRequest): Promise<EnclaveHttpResponse> {
    const dekKey = this.lifecycle.requireUnlockedDek();
    const envelope = await this.lifecycle.readEnvelopeRequired();
    const record = envelope.secrets.find((r) => r.id === req.credentialId);

    if (!record) {
      throw new Error(`Credential missing or revoked: ${req.credentialId}`);
    }

    return executeHttpProxy(
      {
        dekKey,
        record,
        ledger: this.ledger,
        defaultDnsResolver: this.dnsResolver,
        defaultPinnedFetch: this.pinnedFetch,
        rateLimitStore: this.rateLimitStore,
      },
      req
    );
  }
}
