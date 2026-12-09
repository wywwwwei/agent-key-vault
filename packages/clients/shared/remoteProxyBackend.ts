import type {
  AddSecretInput,
  EnclaveHttpRequest,
  EnclaveHttpResponse,
  RedactedSecretView,
  VaultInitOptions,
} from "../../vaultd/src/application/enclaveVault";
import {
  AuditEntry,
  CredentialPolicy,
  LedgerVerificationResult,
  RemoteProxyConnectionState,
  T3nConnectionState,
  T3nEnvironment,
  VaultCorruptedError,
  VaultError,
  VaultLockedError,
  VaultLockStatus,
  VaultVersionConflictError,
  InvalidMasterPasswordError,
} from "../../vaultd/src/domain/types";
import type { PlannerCapability, VaultBackend, VaultBackendStatus } from "../../vaultd/src/profiles/vaultBackend";

export interface RemoteProxyConnectParams {
  baseUrl: string;
  token: string;
  label?: string;
}

export function isLoopbackHostname(hostname: string): boolean {
  const lower = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "");
  return lower === "127.0.0.1" || lower === "::1" || lower === "localhost";
}

export function assertSecureRemoteProxyUrl(rawUrl: string): string {
  const normalizedUrl = rawUrl.trim().replace(/\/+$/, "");
  const parsed = new URL(normalizedUrl);
  if (parsed.protocol === "https:") {
    return normalizedUrl;
  }
  if (parsed.protocol === "http:" && isLoopbackHostname(parsed.hostname)) {
    return normalizedUrl;
  }
  throw new Error(
    `Insecure http:// remote proxy URL "${normalizedUrl}" rejected for non-loopback host. Use https:// (TLS) for LAN/cloud deployments.`
  );
}

export async function probeRemoteIsolatedProxy(
  params: RemoteProxyConnectParams
): Promise<RemoteProxyConnectionState> {
  const rawNormalized = params.baseUrl.trim().replace(/\/+$/, "");
  try {
    const normalizedUrl = assertSecureRemoteProxyUrl(rawNormalized);
    const res = await fetch(`${normalizedUrl}/v1/health`, {
      headers: {
        Authorization: `Bearer ${params.token.trim()}`,
      },
    });
    const json = (await res.json().catch(() => ({}))) as {
      ok?: boolean;
      role?: "admin" | "agent";
      error?: string;
    };
    if (!res.ok || !json.ok) {
      return {
        connected: false,
        baseUrl: normalizedUrl,
        label: params.label,
        lastCheckedMs: Date.now(),
        error: json.error || `HTTP ${res.status}`,
      };
    }
    return {
      connected: true,
      baseUrl: normalizedUrl,
      role: json.role,
      label: params.label,
      lastCheckedMs: Date.now(),
    };
  } catch (err) {
    return {
      connected: false,
      baseUrl: rawNormalized,
      label: params.label,
      lastCheckedMs: Date.now(),
      error: err instanceof Error ? err.message : "Failed to reach Remote Isolated Proxy",
    };
  }
}

export interface RemoteProxyTestResult {
  ok: boolean;
  baseUrl: string;
  role?: "admin" | "agent";
  initialized?: boolean;
  locked?: boolean;
  backendKind?: string;
  error?: string;
}

export async function testRemoteIsolatedProxy(
  params: RemoteProxyConnectParams
): Promise<RemoteProxyTestResult> {
  const rawNormalized = params.baseUrl.trim().replace(/\/+$/, "");
  try {
    const normalizedUrl = assertSecureRemoteProxyUrl(rawNormalized);
    const headers = { Authorization: `Bearer ${params.token.trim()}` };

    const healthRes = await fetch(`${normalizedUrl}/v1/health`, { headers });
    const healthJson = (await healthRes.json().catch(() => ({}))) as {
      ok?: boolean;
      role?: "admin" | "agent";
      initialized?: boolean;
      locked?: boolean;
      error?: string;
    };
    if (!healthRes.ok || !healthJson.ok) {
      return {
        ok: false,
        baseUrl: normalizedUrl,
        error: healthJson.error || `Health check failed (HTTP ${healthRes.status})`,
      };
    }

    const [statusRes, backendRes] = await Promise.all([
      fetch(`${normalizedUrl}/v1/status`, { headers }),
      fetch(`${normalizedUrl}/v1/backend/status`, { headers }),
    ]);

    if (!statusRes.ok) {
      return {
        ok: false,
        baseUrl: normalizedUrl,
        role: healthJson.role,
        error: `/v1/status check failed (HTTP ${statusRes.status})`,
      };
    }

    const backendJson = backendRes.ok
      ? ((await backendRes.json().catch(() => ({}))) as { status?: { kind?: string } })
      : {};

    return {
      ok: true,
      baseUrl: normalizedUrl,
      role: healthJson.role,
      initialized: healthJson.initialized,
      locked: healthJson.locked,
      backendKind: backendJson.status?.kind || "remote-proxy",
    };
  } catch (err) {
    return {
      ok: false,
      baseUrl: rawNormalized,
      error: err instanceof Error ? err.message : "Failed to test Remote Isolated Proxy",
    };
  }
}

/**
 * VaultBackend implementation talking to a Self-Hosted Isolated Proxy Daemon
 * (local container, LAN host, or cloud server such as Aliyun ECS).
 * Secrets never touch the local AI Agent host's filesystem or memory.
 */
export class RemoteIsolatedProxyBackend implements VaultBackend {
  readonly kind = "remote-proxy" as const;
  private readonly baseUrl: string;
  private readonly token: string;
  private state: RemoteProxyConnectionState;

  constructor(params: RemoteProxyConnectParams, initialState?: RemoteProxyConnectionState) {
    this.baseUrl = assertSecureRemoteProxyUrl(params.baseUrl);
    this.token = params.token.trim();
    this.state = initialState ?? {
      connected: true,
      baseUrl: this.baseUrl,
      label: params.label,
      lastCheckedMs: Date.now(),
    };
  }

  private async requestJson<T>(
    path: string,
    init: RequestInit = {}
  ): Promise<T> {
    const res = await fetch(`${this.baseUrl}${path}`, {
      ...init,
      headers: {
        Authorization: `Bearer ${this.token}`,
        ...(init.body ? { "Content-Type": "application/json" } : {}),
        ...(init.headers as Record<string, string> | undefined),
      },
    });
    const payload = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (!res.ok) {
      const msg = typeof payload.error === "string" ? payload.error : `Remote proxy HTTP ${res.status}`;
      const code = typeof payload.code === "string" ? payload.code : "REMOTE_PROXY_ERROR";
      switch (code) {
        case "VAULT_LOCKED":
          throw new VaultLockedError(msg);
        case "INVALID_MASTER_PASSWORD":
          throw new InvalidMasterPasswordError(msg);
        case "VAULT_CORRUPTED":
          throw new VaultCorruptedError(msg);
        case "VAULT_VERSION_CONFLICT":
          throw new VaultVersionConflictError(msg);
        default:
          throw new VaultError(code, msg);
      }
    }
    return payload as T;
  }

  getStatus(): VaultBackendStatus {
    const hostLabel = (() => {
      try {
        return new URL(this.baseUrl).host;
      } catch {
        return this.baseUrl;
      }
    })();
    return {
      kind: "remote-proxy",
      executionMode: "remote-isolated-proxy",
      label: this.state.label?.trim() || `Isolated Proxy (${hostLabel})`,
      subtitle: `Remote process-isolated Vault · ${this.baseUrl}${
        this.state.role ? ` · role:${this.state.role}` : ""
      }`,
      connected: this.state.connected,
      hardwareTeeAttested: false,
      remoteState: this.state,
      t3nState: {
        connected: false,
        environment: "testnet" as T3nEnvironment,
        nodeUrl: "",
        attestationVerified: false,
      },
    };
  }

  getLockStatus(): Promise<VaultLockStatus> {
    return this.requestJson<VaultLockStatus>("/v1/status");
  }

  initializeVault(options?: VaultInitOptions): Promise<VaultLockStatus> {
    return this.requestJson<VaultLockStatus>("/v1/init", {
      method: "POST",
      body: JSON.stringify(options ?? {}),
    });
  }

  unlockVault(password?: string): Promise<VaultLockStatus> {
    return this.requestJson<VaultLockStatus>("/v1/unlock", {
      method: "POST",
      body: JSON.stringify({ password }),
    });
  }

  lockVault(): void {
    void this.requestJson("/v1/lock", { method: "POST", body: "{}" }).catch(() => {});
  }

  lockVaultConfirmed(): Promise<VaultLockStatus> {
    return this.requestJson<VaultLockStatus>("/v1/lock", { method: "POST", body: "{}" });
  }

  setIdleTimeoutMs(ms: number): void {
    void this.requestJson("/v1/idle-timeout", {
      method: "POST",
      body: JSON.stringify({ ms }),
    }).catch(() => {});
  }

  setIdleTimeoutMsConfirmed(ms: number): Promise<VaultLockStatus> {
    return this.requestJson<VaultLockStatus>("/v1/idle-timeout", {
      method: "POST",
      body: JSON.stringify({ ms }),
    });
  }

  async changeMasterPassword(oldPassword: string, newPassword: string): Promise<void> {
    await this.requestJson("/v1/password", {
      method: "POST",
      body: JSON.stringify({ oldPassword, newPassword }),
    });
  }

  async rotateDek(password?: string): Promise<void> {
    await this.requestJson("/v1/rotate-dek", {
      method: "POST",
      body: JSON.stringify({ password }),
    });
  }

  async listSecrets(): Promise<RedactedSecretView[]> {
    if (this.state.role === "agent") {
      // Agent-scoped tokens read capabilities (no secret admin metadata)
      const caps = await this.getCapabilities();
      return caps.map((c) => ({
        id: c.id,
        name: c.name,
        service: c.service,
        placeholder: c.placeholder,
        last4: "****",
        headerName: "Authorization",
        headerPrefix: "Bearer ",
        version: 1,
        policy: {
          flags: {
            readOnly: true,
            allowRead: true,
            allowCommentOrLabel: false,
            allowWrite: false,
            blockDelete: true,
            enforceEgressAllowlist: true,
          },
          allowedHosts: c.allowedHosts,
          allowedPathPrefixes: ["/"],
          blockedPathPatterns: [],
          rateLimitPerMinute: 30,
        },
        createdAtMs: 0,
        updatedAtMs: 0,
      }));
    }
    const res = await this.requestJson<{ secrets: RedactedSecretView[] }>("/v1/secrets");
    return res.secrets;
  }

  async getCapabilities(): Promise<PlannerCapability[]> {
    const res = await this.requestJson<{ capabilities: PlannerCapability[] }>("/v1/capabilities");
    return res.capabilities;
  }

  async addSecret(input: AddSecretInput): Promise<RedactedSecretView> {
    const res = await this.requestJson<{ secret: RedactedSecretView }>("/v1/secrets", {
      method: "POST",
      body: JSON.stringify(input),
    });
    return res.secret;
  }

  async updatePolicy(credentialId: string, policy: CredentialPolicy): Promise<RedactedSecretView> {
    const res = await this.requestJson<{ secret: RedactedSecretView }>(
      `/v1/secrets/${encodeURIComponent(credentialId)}/policy`,
      {
        method: "PUT",
        body: JSON.stringify({ policy }),
      }
    );
    return res.secret;
  }

  async deleteSecret(credentialId: string): Promise<void> {
    await this.requestJson(`/v1/secrets/${encodeURIComponent(credentialId)}`, {
      method: "DELETE",
    });
  }

  executeProxy(req: Omit<EnclaveHttpRequest, "executionMode">): Promise<EnclaveHttpResponse> {
    return this.requestJson<EnclaveHttpResponse>("/v1/proxy/execute", {
      method: "POST",
      body: JSON.stringify({
        credentialId: req.credentialId,
        actor: req.actor,
        stepTitle: req.stepTitle,
        method: req.method,
        url: req.url,
        headers: req.headers,
        body: req.body,
        followRedirects: req.followRedirects,
        maxRedirects: req.maxRedirects,
        timeoutMs: req.timeoutMs,
        dryRun: req.dryRun,
      }),
    });
  }

  async getAuditEntries(): Promise<AuditEntry[]> {
    const res = await this.requestJson<{ entries: AuditEntry[] }>("/v1/audit");
    return res.entries;
  }

  async getAuditPage(options?: { limit?: number; cursor?: string }): Promise<{
    entries: AuditEntry[];
    totalCount: number;
    nextCursor: string | null;
    hasMore: boolean;
  }> {
    const params = new URLSearchParams();
    if (options?.limit !== undefined) params.set("limit", String(options.limit));
    if (options?.cursor) params.set("cursor", options.cursor);
    const qs = params.toString();
    return this.requestJson(`/v1/audit${qs ? `?${qs}` : ""}`);
  }

  async getSelfAuditEntries(options?: { limit?: number; cursor?: string }): Promise<{
    callerActorId: string;
    scope: "admin" | "agent";
    entries: AuditEntry[];
    totalCount: number;
    nextCursor: string | null;
    hasMore: boolean;
  }> {
    const params = new URLSearchParams();
    if (options?.limit !== undefined) params.set("limit", String(options.limit));
    if (options?.cursor) params.set("cursor", options.cursor);
    const qs = params.toString();
    return this.requestJson(`/v1/audit/self${qs ? `?${qs}` : ""}`);
  }

  verifyAuditChain(): Promise<LedgerVerificationResult> {
    return this.requestJson<LedgerVerificationResult>("/v1/audit/verify", {
      method: "POST",
      body: "{}",
    });
  }

  simulateTamperCheck(): Promise<{
    tamperedSeq: number;
    verification: LedgerVerificationResult;
  }> {
    return this.requestJson("/v1/audit/simulate-tamper", {
      method: "POST",
      body: "{}",
    });
  }

  getMcpSetup(): Promise<{
    mcpEntryPath: string;
    vaultFilePath: string;
    configJson: string;
  }> {
    return this.requestJson("/v1/setup/mcp");
  }

  getDaemonBackendStatus(): Promise<{
    status: VaultBackendStatus;
    lastT3nProbeState: T3nConnectionState | null;
  }> {
    return this.requestJson("/v1/backend/status");
  }

  switchDaemonToLocal(): Promise<{
    status: VaultBackendStatus;
    lastT3nProbeState: T3nConnectionState | null;
  }> {
    return this.requestJson("/v1/backend/local", {
      method: "POST",
      body: "{}",
    });
  }

  probeDaemonT3n(
    env: T3nEnvironment,
    customUrl?: string
  ): Promise<{ t3nState: T3nConnectionState; status: VaultBackendStatus }> {
    return this.requestJson("/v1/backend/t3/probe", {
      method: "POST",
      body: JSON.stringify({ env, customUrl }),
    });
  }

  connectDaemonT3nEth(params: {
    env: T3nEnvironment;
    ethPrivateKey: string;
    customUrl?: string;
    orgDid?: string;
  }): Promise<{ t3nState: T3nConnectionState; status: VaultBackendStatus }> {
    return this.requestJson("/v1/backend/t3/connect-eth", {
      method: "POST",
      body: JSON.stringify(params),
    });
  }

  connectDaemonT3nApiKey(params: {
    env: T3nEnvironment;
    apiKey: string;
    customUrl?: string;
  }): Promise<{ t3nState: T3nConnectionState; status: VaultBackendStatus }> {
    return this.requestJson("/v1/backend/t3/connect-apikey", {
      method: "POST",
      body: JSON.stringify(params),
    });
  }
}
