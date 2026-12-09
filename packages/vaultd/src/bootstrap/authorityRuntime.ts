import { existsSync } from "node:fs";
import { resolve } from "node:path";
import type {
  AuthorityStatusView,
  CredentialPolicy,
  HttpMethod,
  T3nConnectionState,
  T3nEnvironment,
} from "@agent-key-vault/client-vaultd-api";
import { LocalProfileProvider } from "@agent-key-vault/profile-local";
import {
  MemoryCiphertextCasStore,
  RemoteCiphertextStoreProvider,
} from "@agent-key-vault/profile-remote-storage";
import {
  ProfileSpiError,
  type ProfileExecutionRequest,
  type VaultStorePort,
} from "@agent-key-vault/profile-spi";
import {
  executeT3nRemoteProxy,
  syncSecretToT3nOrgVault,
  T3ConnectionManager,
  T3ProfileProvider,
} from "@agent-key-vault/profile-t3";
import {
  InProcessCoreTransport,
  type CoreCommandError,
  type CoreCommandRequest,
  type CoreCommandResult,
} from "../gateway/coreTransport";
import {
  createMemoryAuthorityDatabase,
  getDefaultVaultFilePath,
  type AuthorityDatabase,
  type DnsResolver,
  type KeychainProvider,
  type PinnedFetch,
  VaultError,
} from "../infrastructure";
import { AuthorityKernel } from "../kernel/authorityKernel";
import { AuditModule } from "../modules/audit";
import {
  type AddSecretInput,
  CredentialRepository,
  CredentialsModule,
} from "../modules/credentials";
import {
  executeHttpProxy,
  ExecutionModule,
  type ExecutionPolicyPort,
} from "../modules/execution";
import { IdentityModule } from "../modules/identity";
import {
  LifecycleModule,
  type VaultLifecycleOptions,
} from "../modules/lifecycle";
import { MigrationModule } from "../modules/migration";
import {
  defaultPolicyForService,
  evaluatePolicy,
  PolicyRepository,
  slugifyPlaceholder,
  summarizePolicy,
} from "../modules/policy";
import { ProfileRouter, ProfilesModule } from "../modules/profiles";
import {
  executeCredentialWorkflow,
  lockAuthorityWorkflow,
  migrateCredentialWorkflow,
} from "../workflows";

export interface AuthorityRuntimeOptions {
  database?: AuthorityDatabase;
  keychain?: KeychainProvider;
  idleTimeoutMs?: number;
  argon2idParams?: VaultLifecycleOptions["argon2idParams"];
  scryptParams?: VaultLifecycleOptions["scryptParams"];
  dnsResolver?: DnsResolver;
  pinnedFetch?: PinnedFetch;
  remoteStorePort?: VaultStorePort;
  adminToken?: string;
  agentToken?: string;
  authorityId?: string;
  vaultFilePath?: string;
  allowPersistentRateLimit?: boolean;
  sandboxResponder?: (req: {
    method: HttpMethod;
    url: string;
    headers: Record<string, string>;
    body?: string;
  }) => Promise<{ status: number; body: string }>;
}

export interface AuthorityRuntime {
  readonly authorityId: string;
  readonly database: AuthorityDatabase;
  readonly kernel: AuthorityKernel;
  readonly identity: IdentityModule;
  readonly lifecycle: LifecycleModule;
  readonly credentials: CredentialsModule;
  readonly policy: PolicyRepository;
  readonly execution: ExecutionModule;
  readonly audit: AuditModule;
  readonly profiles: ProfilesModule;
  readonly migration: MigrationModule;
  readonly coreTransport: InProcessCoreTransport;
  readonly t3Manager: T3ConnectionManager;
}

function mapCoreError(err: unknown): CoreCommandError {
  if (err instanceof ProfileSpiError) {
    const statusCode =
      err.code === "DELEGATION_LOOP_DETECTED" || err.code === "DELEGATION_HOP_LIMIT"
        ? 400
        : 503;
    return {
      statusCode,
      code: err.code,
      message: err.message,
      profileId: err.profileId,
    };
  }
  if (err instanceof VaultError) {
    const statusCode =
      err.code === "VAULT_LOCKED"
        ? 423
        : err.code === "INVALID_MASTER_PASSWORD"
          ? 401
          : err.code === "VAULT_VERSION_CONFLICT"
            ? 409
            : err.code === "VAULT_CORRUPTED"
              ? 422
              : 400;
    return {
      statusCode,
      code: err.code,
      message: err.message,
    };
  }
  return {
    statusCode: 500,
    code: "DAEMON_ERROR",
    message: err instanceof Error ? err.message : String(err),
  };
}

function buildBackendStatusView(t3State: T3nConnectionState): AuthorityStatusView {
  return {
    kind: t3State.connected ? "t3-cloud" : "local-vault",
    connected: t3State.connected,
    executionMode: t3State.connected
      ? t3State.attestationVerified
        ? "t3-hardware-tee"
        : "t3-remote-unattested"
      : "local-vault",
    label: t3State.connected
      ? t3State.attestationVerified
        ? "Terminal 3 TEE"
        : "Terminal 3 (Unattested)"
      : "Local Authority Vault",
    subtitle: t3State.connected
      ? t3State.attestationSummary || `Connected to ${t3State.nodeUrl}`
      : "Local Authority Vault + Per-Credential Placement Profiles",
    hardwareTeeAttested: t3State.connected && t3State.attestationVerified,
    t3nState: t3State,
  };
}

/**
 * Composes a complete vertical Authority Core runtime backed by `AuthorityDatabase`.
 */
export function createAuthorityRuntime(options: AuthorityRuntimeOptions = {}): AuthorityRuntime {
  const database = options.database ?? createMemoryAuthorityDatabase();
  const authorityId = options.authorityId || `vaultd:${process.pid}`;
  const kernel = new AuthorityKernel();

  const identity = IdentityModule.createPersistent(database.sessionStore);
  if (options.adminToken) {
    identity.tokenManager.registerBootstrapToken({
      token: options.adminToken,
      scope: "admin",
      label: "bootstrap-admin",
    });
  }
  if (options.agentToken) {
    identity.tokenManager.registerBootstrapToken({
      token: options.agentToken,
      scope: "agent",
      label: "bootstrap-agent",
    });
  }

  const lifecycle = LifecycleModule.create(
    database.envelopeStore,
    {
      keychain: options.keychain,
      idleTimeoutMs: options.idleTimeoutMs,
      argon2idParams: options.argon2idParams,
      scryptParams: options.scryptParams,
      withTransaction: (fn) => database.withTransaction(fn),
      onLockChange: (locked) => {
        if (locked) {
          kernel.permits.revokeAllForVaultLock();
        }
      },
    },
    kernel
  );

  const audit = AuditModule.createWithVaultSigner({
    auditStore: database.auditStore,
    getSignerIdentity: () => lifecycle.requireSigningIdentity(),
    fallbackLegacyEntries: () => lifecycle.service.readLegacyAuditEntries(),
  });

  lifecycle.service.setOnMutationAudit(async (event) => {
    await audit.append({
      executionMode: "local-vault",
      actor: "user:vault-owner",
      credentialId: "vault",
      credentialName: "Vault Envelope",
      placeholder: "n/a",
      method: event.method,
      targetUrl: event.targetUrl,
      egressHost: "local",
      verdict: "VAULT_MUTATION",
      policySummary: event.policySummary,
      requestPayloadForDigest: event.requestPayloadForDigest,
    });
  });

  const policyRepo = new PolicyRepository(
    options.allowPersistentRateLimit === false ? undefined : database.rateLimitStore
  );
  const executionPolicyPort: ExecutionPolicyPort = {
    evaluate: evaluatePolicy,
    summarize: summarizePolicy,
    consumeRateLimit: (credId, limit, nowMs) =>
      policyRepo.rateLimitStore.consume(credId, limit, nowMs),
  };

  const t3Manager = new T3ConnectionManager();
  const credentials = new CredentialsModule({
    repository: new CredentialRepository(database.envelopeStore, (fn) =>
      database.withTransaction(fn)
    ),
    requireUnlockedDek: () => lifecycle.requireUnlockedDek(),
    policyPort: {
      defaultForService: defaultPolicyForService,
      summarize: summarizePolicy,
      slugifyPlaceholder,
    },
    auditPort: audit,
    syncRemoteMaterial: async ({ secretName, secretValue, allowedHosts }) => {
      const state = t3Manager.getState();
      if (!state.connected) {
        return { synced: false };
      }
      const res = await syncSecretToT3nOrgVault({
        secretName,
        secretValue,
        allowedHosts,
      });
      return {
        synced: res.synced,
        materialRef: res.synced ? `t3://${secretName}` : undefined,
      };
    },
  });

  const execution = new ExecutionModule(kernel);
  const router = new ProfileRouter();
  credentials.setDefaultProfileIdResolver(() => router.getDefaultProfileId());

  const executeLocalTransport = async (
    req: ProfileExecutionRequest,
    executionMode: "local-vault" | "t3-hardware-tee" = "local-vault",
    attestationIdentity?: string,
    remoteExecutor?: Parameters<typeof executeHttpProxy>[1]["remoteExecutor"]
  ) => {
    const dekKey = lifecycle.requireUnlockedDek();
    const record = await credentials.getSealedRecordForAuthority(req.credential.credentialId);
    const res = await executeHttpProxy(
      {
        dekKey,
        record,
        audit,
        policy: executionPolicyPort,
        defaultDnsResolver: options.dnsResolver,
        defaultPinnedFetch: options.pinnedFetch,
      },
      {
        credentialId: req.credential.credentialId,
        actor: req.actorContext?.actorId ?? "vaultd:profile",
        actorContext: req.actorContext,
        stepTitle: `SPI(${executionMode}): ${req.method} ${req.url}`,
        method: req.method as HttpMethod,
        url: req.url,
        headers: req.headers,
        body: req.body,
        timeoutMs: req.timeoutMs,
        dryRun: req.dryRun,
        executionMode,
        attestationIdentity,
        remoteExecutor,
        sandboxResponder: options.sandboxResponder,
      }
    );
    return {
      status: res.statusCode,
      body: res.sanitizedBody,
      outcome: res.outcome,
      sent: res.sent,
      retryDisposition: res.retryDisposition,
      headers: {
        "x-akv-allowed": String(res.allowed),
        "x-akv-audit-seq": String(res.trace.auditSeq),
        "x-akv-audit-hash": res.trace.auditHash,
        "x-akv-deny-reason": res.denyReason ?? "",
        "x-akv-outcome": res.outcome,
        "x-akv-sent": String(res.sent),
        "x-akv-retry-disposition": res.retryDisposition,
      },
    };
  };

  const localProvider = new LocalProfileProvider({
    isUnlocked: () => !lifecycle.isLocked(),
    executeLocal: (req) => executeLocalTransport(req, "local-vault"),
  });

  const remoteStore =
    options.remoteStorePort ??
    (process.env.AGENT_VAULT_REMOTE_STORAGE_MEMORY === "1"
      ? new MemoryCiphertextCasStore()
      : undefined);

  const remoteStorageProvider = new RemoteCiphertextStoreProvider({
    profileId: "remote-storage",
    displayName: "Remote Ciphertext Store (Envelope CAS Only)",
    endpointLabel: process.env.AGENT_VAULT_REMOTE_STORAGE_LABEL,
    storePort: remoteStore,
    executeWithLocalAuthority: async (req) => {
      const res = await executeLocalTransport(req, "local-vault");
      return {
        ...res,
        evidence: {
          effectiveProfileId: "remote-storage",
          executionMode: "local-vault",
          attested: false,
          outcome: res.outcome,
          sent: res.sent,
          retryDisposition: res.retryDisposition,
        },
      };
    },
  });

  const t3Provider = new T3ProfileProvider({
    isConnected: () => t3Manager.getState().connected,
    isAttested: () => {
      const st = t3Manager.getState();
      return st.connected && st.attestationVerified;
    },
    getAttestationIdentity: () => t3Manager.getState().did,
    executeRemoteTee: async (req) => {
      const st = t3Manager.getState();
      if (!st.connected || !st.attestationVerified) {
        throw new ProfileSpiError(
          "PROFILE_NOT_ATTESTED",
          "t3-cloud",
          "Terminal 3 session or hardware attestation is not verified (Fail Closed)"
        );
      }
      return executeLocalTransport(
        req,
        "t3-hardware-tee",
        st.did,
        async (remoteReq) => executeT3nRemoteProxy(remoteReq)
      );
    },
  });

  router.register(localProvider);
  router.register(remoteStorageProvider);
  router.register(t3Provider);

  const profiles = new ProfilesModule(router, {
    getState: () => t3Manager.getState(),
    probe: (env, customUrl) => t3Manager.probe(env ?? "testnet", customUrl),
    connectEth: (params) =>
      t3Manager.connectWithPrivateKey({
        env: params.environment ?? "testnet",
        ethPrivateKey: params.privateKey,
      }),
    connectApiKey: (params) =>
      t3Manager.connectWithApiKey({
        env: params.environment ?? "testnet",
        apiKey: params.apiKey,
        customUrl: params.endpointUrl,
      }),
    disconnect: async () => {
      t3Manager.disconnect();
      return t3Manager.getState();
    },
  });

  const migration = new MigrationModule(database.migrationStore, kernel);
  if (remoteStore) {
    migration.registerRemoteStore("remote-storage", remoteStore);
  }

  const dispatch = async (req: CoreCommandRequest): Promise<CoreCommandResult> => {
    const params = req.params ?? {};
    try {
      switch (req.action) {
        case "health": {
          const lock = await lifecycle.getStatus();
          return {
            ok: true,
            data: {
              ok: true,
              service: "agent-key-vault-isolated-daemon",
              role: req.ctx.session.scope,
              initialized: lock.initialized,
              locked: lock.locked,
              authoritativeState: {
                initialized: lock.initialized,
                locked: lock.locked,
                secretCount: lock.secretCount,
                defaultProfileId: profiles.getDefaultProfileId(),
              },
            },
          };
        }

        case "setupMcp": {
          const mcpEntryPath = resolve(process.cwd(), "dist/mcp/server.mjs");
          const vaultFilePath = options.vaultFilePath || getDefaultVaultFilePath();
          const config = {
            mcpServers: {
              "agent-key-vault": {
                command: "node",
                args: [mcpEntryPath],
                env: {
                  AGENT_VAULT_PATH: vaultFilePath,
                },
              },
            },
          };
          return {
            ok: true,
            data: {
              mcpEntryPath,
              mcpBundleExists: existsSync(mcpEntryPath),
              vaultFilePath,
              configJson: JSON.stringify(config, null, 2),
              note: "Uses auto-discovered Agent-scoped token via .vaultd.json; Admin Token is never included.",
            },
          };
        }

        case "status": {
          const status = await lifecycle.getStatus();
          return {
            ok: true,
            data: {
              ...status,
              authoritativeState: {
                initialized: status.initialized,
                locked: status.locked,
                secretCount: status.secretCount,
                defaultProfileId: profiles.getDefaultProfileId(),
              },
            },
          };
        }

        case "init": {
          const status = await lifecycle.initialize(
            params as Parameters<LifecycleModule["initialize"]>[0]
          );
          return {
            ok: true,
            data: {
              ...status,
              authoritativeState: {
                initialized: status.initialized,
                locked: status.locked,
                secretCount: status.secretCount,
              },
            },
          };
        }

        case "unlock": {
          const status = await lifecycle.unlock(
            typeof params.password === "string" ? params.password : undefined
          );
          return {
            ok: true,
            data: {
              ...status,
              authoritativeState: {
                initialized: status.initialized,
                locked: status.locked,
                secretCount: status.secretCount,
              },
            },
          };
        }

        case "lock": {
          const lockOutcome = await lockAuthorityWorkflow({
            lifecycle,
            audit,
            actor: "owner:admin",
          });
          const status = await lifecycle.getStatus();
          return {
            ok: true,
            data: {
              ...status,
              revokedPermits: lockOutcome.revokedPermits,
              authoritativeState: {
                initialized: status.initialized,
                locked: status.locked,
                secretCount: status.secretCount,
              },
            },
          };
        }

        case "setIdleTimeout": {
          lifecycle.setIdleTimeoutMs(Number(params.ms));
          const status = await lifecycle.getStatus();
          return {
            ok: true,
            data: {
              ...status,
              authoritativeState: {
                initialized: status.initialized,
                locked: status.locked,
                secretCount: status.secretCount,
              },
            },
          };
        }

        case "changePassword": {
          await lifecycle.changeMasterPassword(
            String(params.oldPassword),
            String(params.newPassword)
          );
          return { ok: true, data: { ok: true } };
        }

        case "rotateDek": {
          await lifecycle.rotateDek(
            typeof params.password === "string" ? params.password : undefined
          );
          return { ok: true, data: { ok: true } };
        }

        case "capabilities": {
          const capabilities = await credentials.getPlannerCapabilities();
          return { ok: true, data: { capabilities } };
        }

        case "listSecrets": {
          const secrets = await credentials.listRedacted();
          return { ok: true, data: { secrets } };
        }

        case "addSecret": {
          const requestedProfileId =
            typeof params.profileId === "string" && params.profileId.trim()
              ? params.profileId.trim()
              : profiles.getDefaultProfileId();
          const created = await credentials.addCredential(
            {
              ...(params as unknown as AddSecretInput),
              profileId: requestedProfileId,
            },
            "remote-isolated-proxy"
          );
          return { ok: true, statusCode: 201, data: { secret: created } };
        }

        case "updatePolicy": {
          const updated = await credentials.updatePolicy(
            String(params.credentialId),
            params.policy as CredentialPolicy,
            "remote-isolated-proxy"
          );
          return { ok: true, data: { secret: updated } };
        }

        case "deleteSecret": {
          await credentials.deleteCredential(
            String(params.credentialId),
            "remote-isolated-proxy"
          );
          return { ok: true, data: { ok: true } };
        }

        case "executeProxy": {
          const nowMs = Date.now();
          const actorContext = identity.buildActorContext({
            session: req.ctx.session,
            overrideAgentId: req.ctx.agentIdOverride,
            callerMetadata: typeof params.actor === "string" ? params.actor : undefined,
          });
          const execMethod = String(params.method || "GET").toUpperCase() as HttpMethod;
          const execUrl = String(params.url || "");
          const execHeaders = (params.headers as Record<string, string> | undefined) ?? undefined;
          const idempotencyKey =
            typeof params.idempotencyKey === "string" ? params.idempotencyKey : undefined;

          const spiResult = await executeCredentialWorkflow(
            {
              kernel,
              lifecycle,
              credentials,
              profiles,
              execution,
            },
            {
              requestId: req.ctx.requestId,
              idempotencyKey,
              credentialId: String(params.credentialId || ""),
              method: execMethod,
              url: execUrl,
              headers: execHeaders,
              body: typeof params.body === "string" ? params.body : undefined,
              timeoutMs: typeof params.timeoutMs === "number" ? params.timeoutMs : undefined,
              dryRun: typeof params.dryRun === "boolean" ? params.dryRun : undefined,
              actorContext,
              delegation:
                params.delegation && typeof params.delegation === "object"
                  ? (params.delegation as ProfileExecutionRequest["delegation"])
                  : undefined,
            }
          );
          const allowed = spiResult.headers?.["x-akv-allowed"] !== "false";
          const denyReason = spiResult.headers?.["x-akv-deny-reason"] || undefined;
          const outcome =
            spiResult.outcome ??
            spiResult.evidence.outcome ??
            (allowed ? "succeeded" : "denied");
          const sent =
            spiResult.sent ??
            spiResult.evidence.sent ??
            (spiResult.headers?.["x-akv-sent"] !== undefined
              ? spiResult.headers["x-akv-sent"] === "true"
              : outcome === "succeeded");
          return {
            ok: true,
            data: {
              allowed,
              statusCode: spiResult.status,
              sanitizedBody: spiResult.body,
              denyReason,
              outcome,
              sent,
              retryDisposition:
                spiResult.retryDisposition ?? spiResult.headers?.["x-akv-retry-disposition"],
              evidence: {
                ...spiResult.evidence,
                outcome,
                sent,
              },
              trace: {
                id: `trace_${nowMs}`,
                timestampMs: nowMs,
                stepTitle: String(params.stepTitle || "Profile SPI Execution"),
                plannerPayload: {
                  method: execMethod,
                  url: execUrl,
                  headers: execHeaders ?? {},
                },
                enclaveVerdict: {
                  allowed,
                  ruleMatched:
                    outcome === "validated-not-sent"
                      ? "DRY_RUN_POLICY_VALIDATED"
                      : allowed
                        ? "PROFILE_SPI_ALLOWED"
                        : "PROFILE_SPI_DENIED",
                  reason: denyReason,
                  method: execMethod,
                  host: (() => {
                    try {
                      return new URL(execUrl).hostname;
                    } catch {
                      return "";
                    }
                  })(),
                  path: (() => {
                    try {
                      return new URL(execUrl).pathname;
                    } catch {
                      return "";
                    }
                  })(),
                },
                sanitizedOutputPreview: spiResult.body.slice(0, 500),
                statusCode: spiResult.status,
                outcome,
                sent,
                latencyMs: Date.now() - nowMs,
                auditHash: spiResult.headers?.["x-akv-audit-hash"] || "",
                auditSeq: Number(spiResult.headers?.["x-akv-audit-seq"] || 0),
                simulatedUpstream: false,
              },
            },
          };
        }

        case "profilesList": {
          const list = await profiles.listProfileStates();
          return {
            ok: true,
            data: {
              defaultProfileId: profiles.getDefaultProfileId(),
              profiles: list,
            },
          };
        }

        case "profilesSetDefault": {
          profiles.setDefaultProfileId(String(params.profileId || ""));
          return {
            ok: true,
            data: { defaultProfileId: profiles.getDefaultProfileId() },
          };
        }

        case "profilesT3Status": {
          const t3nState = profiles.getT3Status();
          return {
            ok: true,
            data: {
              status: buildBackendStatusView(t3nState),
              lastT3nProbeState: t3Manager.getLastProbeState(),
            },
          };
        }

        case "profilesT3Probe": {
          const env = (typeof params.env === "string" ? params.env : "testnet") as T3nEnvironment;
          const customUrl = typeof params.customUrl === "string" ? params.customUrl : undefined;
          const t3nState = await t3Manager.probe(env, customUrl);
          return {
            ok: true,
            data: {
              t3nState,
              status: buildBackendStatusView(t3nState),
            },
          };
        }

        case "profilesT3ConnectEth": {
          const env = (typeof params.env === "string" ? params.env : "testnet") as T3nEnvironment;
          const t3nState = await t3Manager.connectWithPrivateKey({
            env,
            ethPrivateKey: String(params.ethPrivateKey || ""),
            customUrl: typeof params.customUrl === "string" ? params.customUrl : undefined,
            orgDid: typeof params.orgDid === "string" ? params.orgDid : undefined,
          });
          return {
            ok: true,
            data: {
              t3nState,
              status: buildBackendStatusView(t3nState),
            },
          };
        }

        case "profilesT3ConnectApiKey": {
          const env = (typeof params.env === "string" ? params.env : "testnet") as T3nEnvironment;
          const t3nState = await t3Manager.connectWithApiKey({
            env,
            apiKey: String(params.apiKey || ""),
            customUrl: typeof params.customUrl === "string" ? params.customUrl : undefined,
          });
          return {
            ok: true,
            data: {
              t3nState,
              status: buildBackendStatusView(t3nState),
            },
          };
        }

        case "profilesT3Disconnect": {
          const t3nState = await profiles.disconnectT3();
          return {
            ok: true,
            data: {
              t3nState,
              status: buildBackendStatusView(t3nState),
            },
          };
        }

        case "migrateCredential": {
          const outcome = await migrateCredentialWorkflow(
            {
              kernel,
              lifecycle,
              credentials,
              profiles,
              migration,
              audit,
            },
            {
              requestId: req.ctx.requestId,
              credentialId: String(params.credentialId || ""),
              targetProfileId: String(params.targetProfileId || ""),
              actor: "owner:admin",
            }
          );
          return { ok: true, data: { ...outcome } };
        }

        case "uiSession": {
          const requestedTtl =
            typeof params.ttlMs === "number" && Number.isFinite(params.ttlMs)
              ? Math.min(30 * 60_000, Math.max(60_000, params.ttlMs))
              : 15 * 60_000;
          const issued = identity.tokenManager.issueSession({
            scope: "admin",
            label: typeof params.label === "string" ? params.label : "web-control-plane",
            ttlMs: requestedTtl,
          });
          return { ok: true, statusCode: 201, data: { ...issued } };
        }

        case "tokensList": {
          return { ok: true, data: { sessions: identity.tokenManager.listSessions() } };
        }

        case "tokensIssue": {
          const scope = params.scope === "admin" ? "admin" : "agent";
          const issued = identity.tokenManager.issueSession({
            scope,
            label: typeof params.label === "string" ? params.label : undefined,
            ttlMs: typeof params.ttlMs === "number" ? params.ttlMs : undefined,
          });
          return { ok: true, statusCode: 201, data: { ...issued } };
        }

        case "tokensRevoke": {
          const revoked = identity.tokenManager.revokeSession(String(params.sessionId || ""));
          if (!revoked) {
            return {
              ok: false,
              error: { statusCode: 404, code: "NOT_FOUND", message: "Token session not found" },
            };
          }
          return { ok: true, data: { session: revoked } };
        }

        case "tokensRotate": {
          const rotated = identity.tokenManager.rotateSession(
            String(params.sessionId || ""),
            typeof params.ttlMs === "number" ? params.ttlMs : undefined
          );
          if (!rotated) {
            return {
              ok: false,
              error: { statusCode: 404, code: "NOT_FOUND", message: "Token session not found" },
            };
          }
          return { ok: true, data: { ...rotated } };
        }

        case "auditAdminPage": {
          const page = await audit.queryAdminPage({
            limit: typeof params.limit === "number" ? params.limit : undefined,
            cursor: typeof params.cursor === "string" ? params.cursor : undefined,
          });
          return { ok: true, data: { ...page } };
        }

        case "auditCallerScope": {
          const callerActor = identity.buildActorContext({
            session: req.ctx.session,
            overrideAgentId: req.ctx.agentIdOverride,
          });
          const page = await audit.queryCallerScope(callerActor, {
            limit: typeof params.limit === "number" ? params.limit : 50,
            cursor: typeof params.cursor === "string" ? params.cursor : undefined,
          });
          return {
            ok: true,
            data: {
              callerActorId: callerActor.actorId,
              scope: req.ctx.session.scope,
              ...page,
            },
          };
        }

        case "auditVerify": {
          const verification = await audit.verifyChain();
          return { ok: true, data: { ...verification } };
        }

        case "auditSimulateTamper": {
          const resTamper = await audit.simulateTamperDetection();
          return { ok: true, data: { ...resTamper } };
        }
      }
    } catch (err) {
      return { ok: false, error: mapCoreError(err) };
    }
  };

  const coreTransport = new InProcessCoreTransport(
    authorityId,
    (authHeader) => identity.authenticateBearer(authHeader),
    dispatch
  );

  return {
    authorityId,
    database,
    kernel,
    identity,
    lifecycle,
    credentials,
    policy: policyRepo,
    execution,
    audit,
    profiles,
    migration,
    coreTransport,
    t3Manager,
  };
}
