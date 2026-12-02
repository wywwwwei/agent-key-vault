import { AuditLedger } from "./auditLedger";
import {
  exportAesKeyJwk,
  generateAesMasterKey,
  importAesKeyJwk,
  sealWithAesGcm,
  unsealWithAesGcm,
} from "./crypto";
import {
  defaultPolicyForService,
  evaluatePolicy,
  summarizePolicy,
} from "./policyEngine";
import { KeyValueStore, unifiedStorage } from "./storage";
import { scrubResponseForAgent, syncSecretToT3nOrgVault } from "./t3nAdapter";
import {
  CredentialPolicy,
  EnclaveExecutionTrace,
  EnclaveMode,
  HttpMethod,
  SealedSecretRecord,
  ServiceKind,
} from "./types";

const VAULT_STORAGE_KEY = "t3_vaultguard_secrets_v1";
const MASTER_KEY_STORAGE_KEY = "t3_vaultguard_master_key_v1";

export interface AddSecretInput {
  name: string;
  service: ServiceKind;
  secretValue: string;
  placeholder?: string;
  headerName?: string;
  headerPrefix?: string;
  policy?: CredentialPolicy;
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
  syncedToT3n?: boolean;
}

export interface EnclaveHttpRequest {
  credentialId: string;
  actor: string;
  stepTitle: string;
  method: HttpMethod;
  url: string;
  headers?: Record<string, string>;
  body?: string;
  enclaveMode?: EnclaveMode;
  /** Optional custom fetch (for testing or mocked/sandbox upstream) */
  fetchImpl?: typeof fetch;
  /** If true, uses sandboxResponder instead of sending a real network request */
  dryRun?: boolean;
  /** Optional sandbox responder when dryRun=true or using a demo_ credential */
  sandboxResponder?: (req: {
    method: HttpMethod;
    url: string;
    headers: Record<string, string>;
    body?: string;
  }) => Promise<{ status: number; body: string }>;
}

export interface EnclaveHttpResponse {
  allowed: boolean;
  statusCode: number;
  sanitizedBody: string;
  denyReason?: string;
  trace: EnclaveExecutionTrace;
}

export function slugifyPlaceholder(name: string, service: ServiceKind): string {
  const clean = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "");
  return `{{vault.${clean || `${service}_token`}}}`;
}

export class EnclaveVault {
  private readonly store: KeyValueStore;
  readonly ledger: AuditLedger;
  private masterKeyPromise: Promise<CryptoKey> | null = null;

  constructor(store: KeyValueStore = unifiedStorage) {
    this.store = store;
    this.ledger = new AuditLedger(store);
  }

  private async getMasterKey(): Promise<CryptoKey> {
    if (!this.masterKeyPromise) {
      this.masterKeyPromise = (async () => {
        const stored = await this.store.getItem(MASTER_KEY_STORAGE_KEY);
        if (stored) {
          try {
            return await importAesKeyJwk(JSON.parse(stored) as JsonWebKey);
          } catch {
            // Fall through to re-generate master key
          }
        }
        const key = await generateAesMasterKey();
        const jwk = await exportAesKeyJwk(key);
        await this.store.setItem(MASTER_KEY_STORAGE_KEY, JSON.stringify(jwk));
        return key;
      })();
    }
    return this.masterKeyPromise;
  }

  private async loadRecords(): Promise<SealedSecretRecord[]> {
    const raw = await this.store.getItem(VAULT_STORAGE_KEY);
    if (!raw) return [];
    try {
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? (parsed as SealedSecretRecord[]) : [];
    } catch {
      return [];
    }
  }

  private async saveRecords(records: SealedSecretRecord[]): Promise<void> {
    await this.store.setItem(VAULT_STORAGE_KEY, JSON.stringify(records));
  }

  /**
   * Returns ONLY redacted secret metadata (never ciphertext or plaintext),
   * safe to render in UI or expose to an AI Planner.
   */
  async listSecrets(): Promise<RedactedSecretView[]> {
    const records = await this.loadRecords();
    return records.map(({ ciphertextB64: _c, ivB64: _iv, ...rest }) => rest);
  }

  /**
   * Generates the prompt-safe descriptor array for the untrusted AI Planner:
   * exposes ONLY placeholder names, allowed hosts, and permission summary.
   */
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
    const records = await this.loadRecords();
    return records.map((r) => ({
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
    enclaveMode: EnclaveMode = "local-tee"
  ): Promise<RedactedSecretView> {
    const secretTrimmed = input.secretValue.trim();
    if (!secretTrimmed) {
      throw new Error("Credential secret value cannot be empty");
    }

    const masterKey = await this.getMasterKey();
    const { ciphertextB64, ivB64 } = await sealWithAesGcm(masterKey, secretTrimmed);
    const nowMs = Date.now();
    const id = `cred_${nowMs.toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
    const policy = input.policy ?? defaultPolicyForService(input.service);
    const placeholder = input.placeholder?.trim() || slugifyPlaceholder(input.name, input.service);
    const last4 = secretTrimmed.slice(-4);

    let syncedToT3n = false;
    if (enclaveMode === "t3n-live") {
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
      ivB64,
      version: 1,
      policy,
      createdAtMs: nowMs,
      updatedAtMs: nowMs,
      syncedToT3n,
    };

    const records = await this.loadRecords();
    records.push(record);
    await this.saveRecords(records);

    await this.ledger.append({
      enclaveMode,
      actor: "user:vault-owner",
      credentialId: record.id,
      credentialName: record.name,
      placeholder: record.placeholder,
      method: "VAULT_SEAL",
      targetUrl: `tee://vault/${record.id}`,
      egressHost: policy.allowedHosts.join(",") || "none",
      verdict: "VAULT_MUTATION",
      policySummary: summarizePolicy(policy),
      requestPayloadForDigest: {
        action: "SEAL_CREDENTIAL",
        last4,
        policy,
      },
    });

    const { ciphertextB64: _c, ivB64: _iv, ...view } = record;
    return view;
  }

  async updatePolicy(
    credentialId: string,
    policy: CredentialPolicy,
    enclaveMode: EnclaveMode = "local-tee"
  ): Promise<RedactedSecretView> {
    const records = await this.loadRecords();
    const idx = records.findIndex((r) => r.id === credentialId);
    if (idx === -1) {
      throw new Error(`Credential not found: ${credentialId}`);
    }
    const updated: SealedSecretRecord = {
      ...records[idx],
      policy,
      version: records[idx].version + 1,
      updatedAtMs: Date.now(),
    };
    records[idx] = updated;
    await this.saveRecords(records);

    await this.ledger.append({
      enclaveMode,
      actor: "user:vault-owner",
      credentialId: updated.id,
      credentialName: updated.name,
      placeholder: updated.placeholder,
      method: "POLICY_UPDATE",
      targetUrl: `tee://vault/${updated.id}/policy`,
      egressHost: policy.allowedHosts.join(",") || "none",
      verdict: "VAULT_MUTATION",
      policySummary: summarizePolicy(policy),
      requestPayloadForDigest: {
        action: "UPDATE_POLICY",
        version: updated.version,
        policy,
      },
    });

    const { ciphertextB64: _c, ivB64: _iv, ...view } = updated;
    return view;
  }

  async deleteSecret(
    credentialId: string,
    enclaveMode: EnclaveMode = "local-tee"
  ): Promise<void> {
    const records = await this.loadRecords();
    const target = records.find((r) => r.id === credentialId);
    if (!target) return;
    await this.saveRecords(records.filter((r) => r.id !== credentialId));

    await this.ledger.append({
      enclaveMode,
      actor: "user:vault-owner",
      credentialId: target.id,
      credentialName: target.name,
      placeholder: target.placeholder,
      method: "VAULT_REVOKE",
      targetUrl: `tee://vault/${target.id}`,
      egressHost: "none",
      verdict: "VAULT_MUTATION",
      policySummary: "REVOKED",
      requestPayloadForDigest: {
        action: "REVOKE_CREDENTIAL",
        id: target.id,
      },
    });
  }

  /**
   * Core T3 TEE `http-with-placeholders` boundary:
   * 1. Untrusted AI Planner passes placeholder (e.g. `Authorization: Bearer {{vault.github_pat}}`).
   * 2. TEE Enclave evaluates Policy Guardrails (Read-Only/No-Delete, Egress Allowlist, Path Prefix, Rate Limit).
   * 3. If DENIED -> never unseals secret, logs signed DENIED entry to immutable ledger.
   * 4. If ALLOWED -> unseals AES-256-GCM secret inside Enclave memory, injects into outbound request,
   *    executes HTTP call, scrubs any echoed secret from response, and appends signed ALLOWED entry.
   */
  async executeWithEnclaveProxy(req: EnclaveHttpRequest): Promise<EnclaveHttpResponse> {
    const startMs = Date.now();
    const enclaveMode = req.enclaveMode ?? "local-tee";
    const records = await this.loadRecords();
    const record = records.find((r) => r.id === req.credentialId);

    if (!record) {
      throw new Error(`Credential missing or revoked: ${req.credentialId}`);
    }

    const plannerHeaders: Record<string, string> = {
      ...(req.headers ?? {}),
      [record.headerName]: `${record.headerPrefix}${record.placeholder}`,
    };

    const evaluation = evaluatePolicy(
      record.id,
      record.policy,
      req.method,
      req.url,
      startMs
    );

    const policySummary = summarizePolicy(record.policy);

    if (!evaluation.allowed) {
      const audit = await this.ledger.append({
        enclaveMode,
        actor: req.actor,
        credentialId: record.id,
        credentialName: record.name,
        placeholder: record.placeholder,
        method: req.method,
        targetUrl: req.url,
        egressHost: evaluation.host,
        verdict: "DENIED",
        statusCode: 403,
        denyReason: evaluation.reason,
        policySummary,
        requestPayloadForDigest: {
          method: req.method,
          url: req.url,
          headers: plannerHeaders,
        },
      });

      const trace: EnclaveExecutionTrace = {
        id: `trace_${startMs}_${Math.random().toString(36).slice(2, 6)}`,
        timestampMs: startMs,
        stepTitle: req.stepTitle,
        plannerPayload: {
          method: req.method,
          url: req.url,
          headers: plannerHeaders,
          bodyPreview: req.body ? req.body.slice(0, 200) : undefined,
        },
        enclaveVerdict: evaluation,
        sanitizedOutputPreview: `[TEE BLOCKED 403] ${evaluation.reason}`,
        statusCode: 403,
        latencyMs: Date.now() - startMs,
        auditHash: audit.entryHash,
        auditSeq: audit.seq,
      };

      return {
        allowed: false,
        statusCode: 403,
        sanitizedBody: "",
        denyReason: evaluation.reason,
        trace,
      };
    }

    // Allowed: unseal AES-GCM inside the Enclave execution boundary ONLY
    const masterKey = await this.getMasterKey();
    const plaintextSecret = await unsealWithAesGcm(
      masterKey,
      record.ciphertextB64,
      record.ivB64
    );

    // Replace {{vault.*}} placeholders inside headers only inside Enclave
    const injectedHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(plannerHeaders)) {
      injectedHeaders[k] = v.split(record.placeholder).join(plaintextSecret);
    }

    let statusCode = 200;
    let rawResponseBody = "";
    let simulatedUpstream = false;

    try {
      if (req.sandboxResponder && (req.dryRun || plaintextSecret.startsWith("demo_"))) {
        simulatedUpstream = true;
        const sim = await req.sandboxResponder({
          method: req.method,
          url: req.url,
          headers: injectedHeaders,
          body: req.body,
        });
        statusCode = sim.status;
        rawResponseBody = sim.body;
      } else {
        const fetchFn = req.fetchImpl ?? globalThis.fetch;
        const resp = await fetchFn(req.url, {
          method: req.method,
          headers: injectedHeaders,
          body: req.method !== "GET" && req.method !== "HEAD" ? req.body : undefined,
        });
        statusCode = resp.status;
        rawResponseBody = await resp.text();
      }
    } catch (err) {
      statusCode = 502;
      rawResponseBody = JSON.stringify({
        error: err instanceof Error ? err.message : "Upstream network error",
      });
    }

    const sanitizedBody = scrubResponseForAgent(rawResponseBody, [plaintextSecret]);

    const audit = await this.ledger.append({
      enclaveMode,
      actor: req.actor,
      credentialId: record.id,
      credentialName: record.name,
      placeholder: record.placeholder,
      method: req.method,
      targetUrl: req.url,
      egressHost: evaluation.host,
      verdict: "ALLOWED",
      statusCode,
      policySummary,
      requestPayloadForDigest: {
        method: req.method,
        url: req.url,
        headers: plannerHeaders,
      },
    });

    const trace: EnclaveExecutionTrace = {
      id: `trace_${startMs}_${Math.random().toString(36).slice(2, 6)}`,
      timestampMs: startMs,
      stepTitle: req.stepTitle,
      plannerPayload: {
        method: req.method,
        url: req.url,
        headers: plannerHeaders,
        bodyPreview: req.body ? req.body.slice(0, 200) : undefined,
      },
      enclaveVerdict: evaluation,
      sanitizedOutputPreview: sanitizedBody.slice(0, 500),
      statusCode,
      latencyMs: Date.now() - startMs,
      auditHash: audit.entryHash,
      auditSeq: audit.seq,
      simulatedUpstream,
    };

    return {
      allowed: true,
      statusCode,
      sanitizedBody,
      trace,
    };
  }

  /**
   * Seeds safe demo credentials on first launch so the user can test GitHub Issue triage,
   * Email summarization, and Prompt Injection / Delete blocking immediately.
   */
  async ensureDemoVaultSeeded(): Promise<boolean> {
    const existing = await this.loadRecords();
    if (existing.length > 0) return false;

    await this.addSecret({
      name: "GitHub Triage PAT (Demo)",
      service: "github",
      secretValue: "demo_ghp_T3EnclaveVaultDemoToken9876",
      placeholder: "{{vault.github_pat}}",
      headerName: "Authorization",
      headerPrefix: "Bearer ",
      policy: defaultPolicyForService("github"),
    });

    await this.addSecret({
      name: "Gmail ReadOnly Token (Demo)",
      service: "email",
      secretValue: "demo_ya29_T3EnclaveMailReadOnly5432",
      placeholder: "{{vault.gmail_token}}",
      headerName: "Authorization",
      headerPrefix: "Bearer ",
      policy: defaultPolicyForService("email"),
    });

    return true;
  }
}
