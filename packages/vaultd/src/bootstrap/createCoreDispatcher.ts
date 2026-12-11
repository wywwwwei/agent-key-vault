import { existsSync } from "node:fs";
import { resolve } from "node:path";
import type {
  AuthorityStatusView,
  CredentialPolicy,
  HttpMethod,
  T3nConnectionState,
  T3nEnvironment,
} from "@agent-key-vault/client-vaultd-api";
import { ProfileSpiError, type ProfileExecutionRequest } from "@agent-key-vault/profile-spi";
import {
  InProcessCoreTransport,
  type CoreCommandError,
  type CoreCommandRequest,
  type CoreCommandResult,
} from "../gateway/coreTransport";
import { getDefaultVaultFilePath, VaultError } from "../infrastructure";
import type { AddSecretInput } from "../modules/credentials";
import type { LifecycleModule } from "../modules/lifecycle";
import type { ProfilesModule } from "../modules/profiles";
import type { AuthorityWorkflowsBundle } from "./createAuthorityWorkflows";
import type { CapabilityModulesBundle } from "./createCapabilityModules";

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

export function createCoreDispatcher(deps: {
  authorityId: string;
  vaultFilePath?: string;
  modules: CapabilityModulesBundle;
  profiles: ProfilesModule;
  workflows: AuthorityWorkflowsBundle;
}): InProcessCoreTransport {
  const { authorityId, modules, profiles, workflows } = deps;

  const dispatch = async (req: CoreCommandRequest): Promise<CoreCommandResult> => {
    const params = req.params ?? {};
    try {
      switch (req.action) {
        case "health": {
          const lock = await modules.lifecycle.getStatus();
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
          const vaultFilePath = deps.vaultFilePath || getDefaultVaultFilePath();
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
          const status = await modules.lifecycle.getStatus();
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
          const status = await modules.lifecycle.initialize(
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
          const status = await modules.lifecycle.unlock(
            typeof params.password === "string" ? params.password : undefined
          );
          await modules.auditOutboxConsumer?.flushPending({ ignoreBackoff: true });
          const recovered = await modules.audit.recoverDanglingIntents("vaultd:unlock-recovery");
          if (recovered.length > 0) {
            console.error(
              `[agent-vault-daemon] Recovered ${recovered.length} dangling audit intent(s) on unlock`
            );
          }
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
          const lockOutcome = await workflows.lockAuthority("owner:admin");
          const status = await modules.lifecycle.getStatus();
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
          modules.lifecycle.setIdleTimeoutMs(Number(params.ms));
          const status = await modules.lifecycle.getStatus();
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
          await modules.lifecycle.changeMasterPassword(
            String(params.oldPassword),
            String(params.newPassword)
          );
          return { ok: true, data: { ok: true } };
        }

        case "rotateDek": {
          await modules.lifecycle.rotateDek(
            typeof params.password === "string" ? params.password : undefined
          );
          return { ok: true, data: { ok: true } };
        }

        case "capabilities": {
          const capabilities = await modules.credentials.getPlannerCapabilities();
          return { ok: true, data: { capabilities } };
        }

        case "listSecrets": {
          const secrets = await modules.credentials.listRedacted();
          return { ok: true, data: { secrets } };
        }

        case "addSecret": {
          const requestedProfileId =
            typeof params.profileId === "string" && params.profileId.trim()
              ? params.profileId.trim()
              : profiles.getDefaultProfileId();
          const created = await modules.credentials.addCredential(
            {
              ...(params as unknown as AddSecretInput),
              profileId: requestedProfileId,
            },
            "remote-isolated-proxy"
          );
          return { ok: true, statusCode: 201, data: { secret: created } };
        }

        case "updatePolicy": {
          const updated = await modules.credentials.updatePolicy(
            String(params.credentialId),
            params.policy as CredentialPolicy,
            "remote-isolated-proxy"
          );
          return { ok: true, data: { secret: updated } };
        }

        case "deleteSecret": {
          await modules.credentials.deleteCredential(
            String(params.credentialId),
            "remote-isolated-proxy"
          );
          return { ok: true, data: { ok: true } };
        }

        case "executeProxy": {
          const nowMs = Date.now();
          const actorContext = modules.identity.buildActorContext({
            session: req.ctx.session,
            overrideAgentId: req.ctx.agentIdOverride,
            callerMetadata: typeof params.actor === "string" ? params.actor : undefined,
          });
          const execMethod = String(params.method || "GET").toUpperCase() as HttpMethod;
          const execUrl = String(params.url || "");
          const execHeaders = (params.headers as Record<string, string> | undefined) ?? undefined;
          const idempotencyKey =
            typeof params.idempotencyKey === "string" ? params.idempotencyKey : undefined;

          const spiResult = await workflows.executeCredential({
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
          });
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
          await profiles.setDefaultProfileId(String(params.profileId || ""));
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
              lastT3nProbeState: modules.t3Manager.getLastProbeState(),
            },
          };
        }

        case "profilesT3Probe": {
          const env = (typeof params.env === "string" ? params.env : "testnet") as T3nEnvironment;
          const customUrl = typeof params.customUrl === "string" ? params.customUrl : undefined;
          const t3nState = await modules.t3Manager.probe(env, customUrl);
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
          const t3nState = await modules.t3Manager.connectWithPrivateKey({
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
          const t3nState = await modules.t3Manager.connectWithApiKey({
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
          const outcome = await workflows.migrateCredential({
            requestId: req.ctx.requestId,
            credentialId: String(params.credentialId || ""),
            targetProfileId: String(params.targetProfileId || ""),
            actor: "owner:admin",
          });
          return { ok: true, data: { ...outcome } };
        }

        case "uiSession": {
          const requestedTtl =
            typeof params.ttlMs === "number" && Number.isFinite(params.ttlMs)
              ? Math.min(30 * 60_000, Math.max(60_000, params.ttlMs))
              : 15 * 60_000;
          const issued = modules.identity.tokenManager.issueSession({
            scope: "admin",
            label: typeof params.label === "string" ? params.label : "web-control-plane",
            ttlMs: requestedTtl,
          });
          return { ok: true, statusCode: 201, data: { ...issued } };
        }

        case "tokensList": {
          return { ok: true, data: { sessions: modules.identity.tokenManager.listSessions() } };
        }

        case "tokensIssue": {
          const scope = params.scope === "admin" ? "admin" : "agent";
          const issued = modules.identity.tokenManager.issueSession({
            scope,
            label: typeof params.label === "string" ? params.label : undefined,
            ttlMs: typeof params.ttlMs === "number" ? params.ttlMs : undefined,
          });
          return { ok: true, statusCode: 201, data: { ...issued } };
        }

        case "tokensRevoke": {
          const revoked = modules.identity.tokenManager.revokeSession(String(params.sessionId || ""));
          if (!revoked) {
            return {
              ok: false,
              error: { statusCode: 404, code: "NOT_FOUND", message: "Token session not found" },
            };
          }
          return { ok: true, data: { session: revoked } };
        }

        case "tokensRotate": {
          const rotated = modules.identity.tokenManager.rotateSession(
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
          const page = await modules.audit.queryAdminPage({
            limit: typeof params.limit === "number" ? params.limit : undefined,
            cursor: typeof params.cursor === "string" ? params.cursor : undefined,
          });
          return { ok: true, data: { ...page } };
        }

        case "auditCallerScope": {
          const callerActor = modules.identity.buildActorContext({
            session: req.ctx.session,
            overrideAgentId: req.ctx.agentIdOverride,
          });
          const page = await modules.audit.queryCallerScope(callerActor, {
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
          const verification = await modules.audit.verifyChain();
          return { ok: true, data: { ...verification } };
        }

        case "auditSimulateTamper": {
          const resTamper = await modules.audit.simulateTamperDetection();
          return { ok: true, data: { ...resTamper } };
        }
      }
    } catch (err) {
      return { ok: false, error: mapCoreError(err) };
    }
  };

  return new InProcessCoreTransport(
    authorityId,
    (authHeader) => modules.identity.authenticateBearer(authHeader),
    dispatch
  );
}
