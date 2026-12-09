import {
  ClientVaultError,
  type AddSecretInput,
  type AuditEntry,
  type AuditPageResponse,
  type AuthorityStatusView,
  type CredentialPolicy,
  type EnclaveHttpRequest,
  type EnclaveHttpResponse,
  type LedgerVerificationResult,
  type McpSetupView,
  type PlannerCapability,
  type ProfilesSnapshotResponse,
  type RedactedSecretView,
  type RedactedTokenSessionView,
  type RemoteProxyConnectionState,
  type T3nConnectionState,
  type T3nEnvironment,
  type TokenScope,
  type VaultInitOptions,
  type VaultLockStatus,
} from "@agent-key-vault/client-vaultd-api";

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

    const [statusRes, profilesRes] = await Promise.all([
      fetch(`${normalizedUrl}/v1/status`, { headers }),
      fetch(`${normalizedUrl}/v1/profiles`, { headers }),
    ]);

    if (!statusRes.ok) {
      return {
        ok: false,
        baseUrl: normalizedUrl,
        role: healthJson.role,
        error: `/v1/status check failed (HTTP ${statusRes.status})`,
      };
    }

    const profilesJson = profilesRes.ok
      ? ((await profilesRes.json().catch(() => ({}))) as { defaultProfileId?: string })
      : {};

    return {
      ok: true,
      baseUrl: normalizedUrl,
      role: healthJson.role,
      initialized: healthJson.initialized,
      locked: healthJson.locked,
      backendKind: profilesJson.defaultProfileId || "local-vault",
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
 * Pure contract-driven client transport talking to authoritative `vaultd` HTTP endpoints.
 * Imports strictly from `@agent-key-vault/client-vaultd-api`.
 */
export class RemoteIsolatedProxyBackend {
  readonly kind = "remote-proxy" as const;
  readonly baseUrl: string;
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

  private async requestJson<T>(path: string, init: RequestInit = {}): Promise<T> {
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
      throw new ClientVaultError(code, msg);
    }
    return payload as T;
  }

  getStatus(): AuthorityStatusView {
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
      label: this.state.label?.trim() || `Authority (${hostLabel})`,
      subtitle: `Process-isolated vaultd · ${this.baseUrl}${
        this.state.role ? ` · role:${this.state.role}` : ""
      }`,
      connected: this.state.connected,
      hardwareTeeAttested: false,
      remoteState: this.state,
      t3nState: {
        connected: false,
        environment: "testnet",
        nodeUrl: "",
        attestationVerified: false,
      },
    };
  }

  async exchangeUiSession(label = "web-control-plane"): Promise<{
    token: string;
    session: RedactedTokenSessionView;
  }> {
    return this.requestJson("/v1/ui/session", {
      method: "POST",
      body: JSON.stringify({ label, ttlMs: 15 * 60_000 }),
    });
  }

  getLockStatus(signal?: AbortSignal): Promise<VaultLockStatus> {
    return this.requestJson<VaultLockStatus>("/v1/status", { signal });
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

  async listSecrets(signal?: AbortSignal): Promise<RedactedSecretView[]> {
    if (this.state.role === "agent") {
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
    const res = await this.requestJson<{ secrets: RedactedSecretView[] }>("/v1/secrets", { signal });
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

  async getAuditPage(
    options?: { limit?: number; cursor?: string },
    signal?: AbortSignal
  ): Promise<AuditPageResponse> {
    const params = new URLSearchParams();
    if (options?.limit !== undefined) params.set("limit", String(options.limit));
    if (options?.cursor) params.set("cursor", options.cursor);
    const qs = params.toString();
    return this.requestJson<AuditPageResponse>(`/v1/audit${qs ? `?${qs}` : ""}`, { signal });
  }

  async getSelfAuditEntries(options?: { limit?: number; cursor?: string }): Promise<
    AuditPageResponse & {
      callerActorId: string;
      scope: "admin" | "agent";
    }
  > {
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

  getMcpSetup(): Promise<McpSetupView> {
    return this.requestJson("/v1/setup/mcp");
  }

  listProfiles(signal?: AbortSignal): Promise<ProfilesSnapshotResponse> {
    return this.requestJson("/v1/profiles", { signal });
  }

  setDefaultProfile(profileId: string): Promise<{ defaultProfileId: string }> {
    return this.requestJson("/v1/profiles/default", {
      method: "POST",
      body: JSON.stringify({ profileId }),
    });
  }

  migrateCredentialProfile(credentialId: string, targetProfileId: string): Promise<{
    credentialId: string;
    previousProfileId: string;
    targetProfileId: string;
    migratedAtMs: number;
  }> {
    return this.requestJson(`/v1/credentials/${encodeURIComponent(credentialId)}/migrate`, {
      method: "POST",
      body: JSON.stringify({ targetProfileId }),
    });
  }

  async listTokens(signal?: AbortSignal): Promise<RedactedTokenSessionView[]> {
    const res = await this.requestJson<{ sessions: RedactedTokenSessionView[] }>("/v1/tokens", {
      signal,
    });
    return res.sessions;
  }

  issueToken(params: {
    scope: TokenScope;
    label?: string;
    ttlMs?: number;
  }): Promise<{ token: string; session: RedactedTokenSessionView }> {
    return this.requestJson("/v1/tokens", {
      method: "POST",
      body: JSON.stringify(params),
    });
  }

  revokeToken(sessionId: string): Promise<{ session: RedactedTokenSessionView }> {
    return this.requestJson(`/v1/tokens/${encodeURIComponent(sessionId)}/revoke`, {
      method: "POST",
      body: "{}",
    });
  }

  getDaemonBackendStatus(signal?: AbortSignal): Promise<{
    status: AuthorityStatusView;
    lastT3nProbeState: T3nConnectionState | null;
  }> {
    return this.requestJson("/v1/backend/status", { signal });
  }

  switchDaemonToLocal(): Promise<{
    status: AuthorityStatusView;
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
  ): Promise<{ t3nState: T3nConnectionState; status: AuthorityStatusView }> {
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
  }): Promise<{ t3nState: T3nConnectionState; status: AuthorityStatusView }> {
    return this.requestJson("/v1/backend/t3/connect-eth", {
      method: "POST",
      body: JSON.stringify(params),
    });
  }

  connectDaemonT3nApiKey(params: {
    env: T3nEnvironment;
    apiKey: string;
    customUrl?: string;
  }): Promise<{ t3nState: T3nConnectionState; status: AuthorityStatusView }> {
    return this.requestJson("/v1/backend/t3/connect-apikey", {
      method: "POST",
      body: JSON.stringify(params),
    });
  }
}
