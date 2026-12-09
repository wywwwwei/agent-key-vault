import { randomBytes, randomUUID } from "node:crypto";
import { existsSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import * as http from "node:http";
import * as https from "node:https";
import type { IncomingMessage, ServerResponse } from "node:http";
import { extname, join, normalize, resolve } from "node:path";
import { ProfileSpiError, type VaultStorePort } from "@agent-key-vault/profile-spi";
import { EnclaveVault } from "../application/enclaveVault";
import { AuthorityKernel } from "../kernel/authorityKernel";
import { AuditModule } from "../modules/audit";
import { CredentialsModule } from "../modules/credentials";
import { ExecutionModule } from "../modules/execution";
import { IdentityModule } from "../modules/identity";
import { LifecycleModule } from "../modules/lifecycle";
import { MigrationModule } from "../modules/migration";
import { ProfilesModule } from "../modules/profiles";
import { executeCredentialWorkflow } from "../workflows/executeCredentialWorkflow";
import { lockAuthorityWorkflow } from "../workflows/lockAuthorityWorkflow";
import { migrateCredentialWorkflow } from "../workflows/migrateCredentialWorkflow";
import {
  FileKeyValueStore,
  getDefaultVaultFilePath,
  isOfflineLockActive,
} from "../infrastructure/fileStore";
import { createNodeKeychainProvider } from "../infrastructure/nodeKeychain";
import { createNodeDnsResolver, createNodePinnedFetch } from "../infrastructure/nodeNetworkTransport";
import { PersistentRateLimitStore } from "../domain/policyEngine";
import { isLoopbackHostname } from "../../../clients/shared/remoteProxyBackend";
import { ActorContext, CredentialPolicy, HttpMethod, T3nEnvironment, VaultError } from "../domain/types";
import { RedactedTokenSession, TokenSessionManager } from "../domain/tokenSessions";
import { ProfileRouter } from "../profiles/profileRouter";
import { VaultBackendRegistry } from "../profiles/vaultBackend";

export interface IsolatedDaemonOptions {
  vault: EnclaveVault;
  registry?: VaultBackendRegistry;
  profileRouter?: ProfileRouter;
  kernel?: AuthorityKernel;
  tokenManager?: TokenSessionManager;
  authorityId?: string;
  adminToken: string;
  agentToken: string;
  agentId?: string;
  allowedCorsOrigins?: string[];
  webDistDir?: string;
  injectLoopbackAdminToken?: boolean;
}

export type DaemonRole = "admin" | "agent";

export interface DaemonTlsOptions {
  certPath?: string;
  keyPath?: string;
  allowInsecureHttp?: boolean;
}

export function resolveDaemonServerTransport(
  host: string,
  tls: DaemonTlsOptions = {}
): { protocol: "http" | "https"; cert?: Buffer; key?: Buffer } {
  const hasCert = Boolean(tls.certPath && tls.keyPath);
  if (hasCert) {
    const cert = readFileSync(tls.certPath!);
    const key = readFileSync(tls.keyPath!);
    return { protocol: "https", cert, key };
  }

  if (isLoopbackHostname(host)) {
    return { protocol: "http" };
  }

  if (tls.allowInsecureHttp) {
    return { protocol: "http" };
  }

  throw new Error(
    `Refusing to start plaintext HTTP daemon on non-loopback host "${host}". Supply AGENT_VAULT_TLS_CERT and AGENT_VAULT_TLS_KEY, or bind 127.0.0.1.`
  );
}

async function readJsonBody(req: IncomingMessage, maxBytes = 2_097_152): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.from(chunk);
    total += buf.byteLength;
    if (total > maxBytes) {
      throw new Error("Request body exceeds daemon limit");
    }
    chunks.push(buf);
  }
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) return {};
  return JSON.parse(raw) as Record<string, unknown>;
}

function sendJson(res: ServerResponse, statusCode: number, body: unknown): void {
  res.statusCode = statusCode;
  res.setHeader("Content-Type", "application/json");
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.end(JSON.stringify(body));
}

function isOriginAllowedForDaemon(origin: string, allowList: string[]): boolean {
  if (allowList.includes(origin)) return true;
  try {
    const u = new URL(origin);
    if (
      (u.protocol === "http:" || u.protocol === "https:") &&
      (u.hostname === "127.0.0.1" || u.hostname === "localhost")
    ) {
      return true;
    }
  } catch {
    return false;
  }
  return false;
}

const STATIC_MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".wasm": "application/wasm",
};

function resolveDefaultWebDistDir(): string | undefined {
  const candidates = [
    process.env.AGENT_VAULT_WEB_DIR,
    resolve(process.cwd(), "dist/web"),
    resolve(process.cwd(), "dist"),
  ].filter((p): p is string => Boolean(p));

  for (const dir of candidates) {
    if (existsSync(join(dir, "index.html"))) {
      return dir;
    }
  }
  return undefined;
}

function tryServeWebUi(
  reqPath: string,
  res: ServerResponse,
  webDistDir: string | undefined,
  adminToken: string,
  injectLoopbackAdminToken: boolean
): boolean {
  if (!webDistDir) return false;

  const cleanPath = reqPath === "/" ? "/index.html" : reqPath;
  const relPath = normalize(cleanPath).replace(/^(\.\.[/\\])+/, "").replace(/^[/\\]+/, "");
  const fullPath = resolve(webDistDir, relPath);
  const rootResolved = resolve(webDistDir);
  if (fullPath !== rootResolved && !fullPath.startsWith(`${rootResolved}/`) && !fullPath.startsWith(`${rootResolved}\\`)) {
    return false;
  }

  const targetFile = existsSync(fullPath) ? fullPath : cleanPath === "/index.html" ? join(rootResolved, "index.html") : null;
  if (!targetFile || !existsSync(targetFile)) {
    return false;
  }

  const ext = extname(targetFile).toLowerCase();
  res.statusCode = 200;
  res.setHeader("Content-Type", STATIC_MIME_TYPES[ext] || "application/octet-stream");
  res.setHeader("X-Content-Type-Options", "nosniff");

  if (ext === ".html") {
    res.setHeader("Cache-Control", "no-store");
    let html = readFileSync(targetFile, "utf8");
    if (injectLoopbackAdminToken) {
      html = html.replace(
        "</head>",
        `  <meta name="x-vaultd-admin-token" content="${adminToken}" />\n  </head>`
      );
    }
    res.end(html);
    return true;
  }

  res.setHeader("Cache-Control", "public, max-age=31536000, immutable");
  res.end(readFileSync(targetFile));
  return true;
}

export function createIsolatedDaemonHandler(options: IsolatedDaemonOptions) {
  const {
    vault,
    adminToken,
    agentToken,
    allowedCorsOrigins = [],
    webDistDir,
    injectLoopbackAdminToken = false,
  } = options;
  const registry = options.registry ?? new VaultBackendRegistry(vault);
  const profileRouter = options.profileRouter;
  const kernel = options.kernel ?? new AuthorityKernel();
  const authorityId = options.authorityId || `vaultd:${process.pid}`;
  const tokenManager = options.tokenManager ?? new TokenSessionManager();
  const identityMod = new IdentityModule(tokenManager);
  const lifecycleMod = new LifecycleModule(vault, kernel);
  const credentialsMod = new CredentialsModule(vault);
  const executionMod = new ExecutionModule(kernel);
  const auditMod = new AuditModule(vault.ledger);
  const profilesMod = profileRouter ? new ProfilesModule(profileRouter) : undefined;
  const migrationMod = new MigrationModule(vault, kernel);
  if (profileRouter) {
    for (const provider of profileRouter.listProfiles()) {
      const candidatePort = (provider as unknown as { storePort?: VaultStorePort }).storePort;
      if (candidatePort) {
        migrationMod.registerRemoteStore(provider.manifest.profileId, candidatePort);
      }
    }
  }
  tokenManager.registerBootstrapToken({
    token: adminToken,
    scope: "admin",
    label: "bootstrap-admin",
  });
  tokenManager.registerBootstrapToken({
    token: agentToken,
    scope: "agent",
    label: "bootstrap-agent",
  });
  const seenDelegationTokens = new Set<string>();

  const authenticate = (req: IncomingMessage): RedactedTokenSession | null =>
    identityMod.authenticateBearer(req.headers.authorization);

  return async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const rawHostHeader = typeof req.headers.host === "string" ? req.headers.host : undefined;
    if (injectLoopbackAdminToken && rawHostHeader) {
      let hostValid = false;
      try {
        const parsedHost = new URL(`http://${rawHostHeader}`);
        hostValid =
          isLoopbackHostname(parsedHost.hostname) ||
          allowedCorsOrigins.some((o) => {
            try {
              return new URL(o).host === rawHostHeader;
            } catch {
              return false;
            }
          });
      } catch {
        hostValid = false;
      }
      if (!hostValid) {
        sendJson(res, 403, { error: "Forbidden Host header", code: "DAEMON_FORBIDDEN_HOST" });
        return;
      }
    }

    const secFetchSite =
      typeof req.headers["sec-fetch-site"] === "string"
        ? req.headers["sec-fetch-site"].toLowerCase()
        : undefined;
    if (secFetchSite === "cross-site") {
      sendJson(res, 403, { error: "Cross-site requests blocked", code: "DAEMON_CROSS_SITE_BLOCKED" });
      return;
    }

    const origin = typeof req.headers.origin === "string" ? req.headers.origin : undefined;
    const originAllowed = origin ? isOriginAllowedForDaemon(origin, allowedCorsOrigins) : false;
    if (origin && !originAllowed) {
      sendJson(res, 403, { error: "Forbidden Origin", code: "DAEMON_FORBIDDEN_ORIGIN" });
      return;
    }
    if (origin && originAllowed) {
      res.setHeader("Access-Control-Allow-Origin", origin);
      res.setHeader("Vary", "Origin");
      res.setHeader("Access-Control-Allow-Headers", "Authorization, Content-Type");
      res.setHeader("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS");
    }

    if (req.method === "OPTIONS") {
      if (!origin || !originAllowed) {
        sendJson(res, 403, { error: "CORS preflight rejected", code: "DAEMON_FORBIDDEN_ORIGIN" });
        return;
      }
      res.statusCode = 204;
      res.end();
      return;
    }

    const parsedUrl = new URL(req.url || "/", "http://127.0.0.1");
    const path = parsedUrl.pathname;
    const method = (req.method || "GET").toUpperCase();

    if (method === "GET" && !path.startsWith("/v1/")) {
      if (tryServeWebUi(path, res, webDistDir, adminToken, injectLoopbackAdminToken)) {
        return;
      }
    }

    const authSession = authenticate(req);
    if (!authSession) {
      sendJson(res, 401, { error: "Unauthorized: valid Bearer token required", code: "DAEMON_UNAUTHORIZED" });
      return;
    }

    const role: DaemonRole = authSession.scope;
    const requestId = randomUUID();
    const sessionId = authSession.sessionId;
    const meta = { requestId, authorityId, sessionId };

    const requireAdmin = (): boolean => {
      if (role !== "admin") {
        sendJson(res, 403, {
          ...meta,
          error: "Forbidden: Agent token is scoped to execution/capabilities only; Admin token required.",
          code: "ADMIN_ROLE_REQUIRED",
        });
        return false;
      }
      return true;
    };

    try {
      if (method === "GET" && path === "/v1/health") {
        const lock = await vault.getStatus();
        sendJson(res, 200, {
          ...meta,
          ok: true,
          service: "agent-key-vault-isolated-daemon",
          role,
          initialized: lock.initialized,
          locked: lock.locked,
          authoritativeState: {
            initialized: lock.initialized,
            locked: lock.locked,
            secretCount: lock.secretCount,
            defaultProfileId: profileRouter?.getDefaultProfileId() ?? "local-vault",
          },
        });
        return;
      }

      if (method === "GET" && path === "/v1/setup/mcp") {
        if (!requireAdmin()) return;
        const mcpEntryPath = resolve(process.cwd(), "dist/mcp/server.mjs");
        const vaultFilePath = getDefaultVaultFilePath();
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
        sendJson(res, 200, {
          ...meta,
          mcpEntryPath,
          mcpBundleExists: existsSync(mcpEntryPath),
          vaultFilePath,
          configJson: JSON.stringify(config, null, 2),
          note: "Uses auto-discovered Agent-scoped token via .vaultd.json; Admin Token is never included.",
        });
        return;
      }

      if (method === "GET" && path === "/v1/status") {
        const status = await vault.getStatus();
        sendJson(res, 200, {
          ...meta,
          ...status,
          authoritativeState: {
            initialized: status.initialized,
            locked: status.locked,
            secretCount: status.secretCount,
            defaultProfileId: profileRouter?.getDefaultProfileId() ?? "local-vault",
          },
        });
        return;
      }

      if (method === "POST" && path === "/v1/init") {
        if (!requireAdmin()) return;
        const body = await readJsonBody(req);
        const status = await vault.initialize(body as Parameters<EnclaveVault["initialize"]>[0]);
        sendJson(res, 200, {
          ...meta,
          ...status,
          authoritativeState: {
            initialized: status.initialized,
            locked: status.locked,
            secretCount: status.secretCount,
          },
        });
        return;
      }

      if (method === "POST" && path === "/v1/unlock") {
        if (!requireAdmin()) return;
        const body = await readJsonBody(req);
        const status = await vault.unlock(typeof body.password === "string" ? body.password : undefined);
        sendJson(res, 200, {
          ...meta,
          ...status,
          authoritativeState: {
            initialized: status.initialized,
            locked: status.locked,
            secretCount: status.secretCount,
          },
        });
        return;
      }

      if (method === "POST" && path === "/v1/lock") {
        if (!requireAdmin()) return;
        const lockOutcome = await lockAuthorityWorkflow({
          lifecycle: lifecycleMod,
          audit: auditMod,
          actor: "owner:admin",
        });
        const status = await vault.getStatus();
        sendJson(res, 200, {
          ...meta,
          ...status,
          revokedPermits: lockOutcome.revokedPermits,
          authoritativeState: {
            initialized: status.initialized,
            locked: status.locked,
            secretCount: status.secretCount,
          },
        });
        return;
      }

      if (method === "POST" && path === "/v1/idle-timeout") {
        if (!requireAdmin()) return;
        const body = await readJsonBody(req);
        if (typeof body.ms !== "number" || !Number.isFinite(body.ms)) {
          sendJson(res, 400, { ...meta, error: "Missing numeric ms", code: "BAD_REQUEST" });
          return;
        }
        vault.setIdleTimeoutMs(body.ms);
        const status = await vault.getStatus();
        sendJson(res, 200, {
          ...meta,
          ...status,
          authoritativeState: {
            initialized: status.initialized,
            locked: status.locked,
            secretCount: status.secretCount,
          },
        });
        return;
      }

      if (method === "POST" && path === "/v1/password") {
        if (!requireAdmin()) return;
        const body = await readJsonBody(req);
        if (typeof body.oldPassword !== "string" || typeof body.newPassword !== "string") {
          sendJson(res, 400, { error: "Missing oldPassword or newPassword", code: "BAD_REQUEST" });
          return;
        }
        await vault.changeMasterPassword(body.oldPassword, body.newPassword);
        sendJson(res, 200, { ok: true });
        return;
      }

      if (method === "POST" && path === "/v1/rotate-dek") {
        if (!requireAdmin()) return;
        const body = await readJsonBody(req);
        await vault.rotateDek(typeof body.password === "string" ? body.password : undefined);
        sendJson(res, 200, { ok: true });
        return;
      }

      if (method === "GET" && path === "/v1/capabilities") {
        const capabilities = await vault.getPlannerCapabilities();
        sendJson(res, 200, { capabilities });
        return;
      }

      if (method === "GET" && path === "/v1/secrets") {
        if (!requireAdmin()) return;
        const secrets = await vault.listSecrets();
        sendJson(res, 200, { secrets });
        return;
      }

      if (method === "POST" && path === "/v1/secrets") {
        if (!requireAdmin()) return;
        const body = (await readJsonBody(req)) as Record<string, unknown>;
        const requestedProfileId =
          typeof body.profileId === "string" && body.profileId.trim()
            ? body.profileId.trim()
            : profileRouter?.getDefaultProfileId();
        const created = await vault.addSecret(
          {
            ...(body as unknown as Parameters<EnclaveVault["addSecret"]>[0]),
            profileId: requestedProfileId,
          },
          "remote-isolated-proxy"
        );
        sendJson(res, 201, { ...meta, secret: created });
        return;
      }

      if (method === "PUT" && path.startsWith("/v1/secrets/") && path.endsWith("/policy")) {
        if (!requireAdmin()) return;
        const id = decodeURIComponent(path.slice("/v1/secrets/".length, -"/policy".length));
        const body = await readJsonBody(req);
        const updated = await vault.updatePolicy(
          id,
          body.policy as CredentialPolicy,
          "remote-isolated-proxy"
        );
        sendJson(res, 200, { secret: updated });
        return;
      }

      if (method === "DELETE" && path.startsWith("/v1/secrets/")) {
        if (!requireAdmin()) return;
        const id = decodeURIComponent(path.slice("/v1/secrets/".length));
        await vault.deleteSecret(id, "remote-isolated-proxy");
        sendJson(res, 200, { ok: true });
        return;
      }

      if (method === "POST" && path === "/v1/proxy/execute") {
        const body = await readJsonBody(req);
        const nowMs = Date.now();
        // Authoritative actor is derived strictly from the authenticated token, never body.actor
        const actorId =
          role === "admin"
            ? "owner:admin"
            : options.agentId || `agent:${authSession.label || authSession.sessionId}`;
        const actorContext: ActorContext = {
          actorId,
          sessionId: authSession.sessionId,
          tokenId: authSession.sessionId,
          scope: role,
          issuedAtMs: authSession.createdAtMs,
          expiresAtMs: authSession.expiresAtMs,
          callerMetadata: typeof body.actor === "string" ? body.actor : undefined,
        };

        const credentialId = String(body.credentialId || "");
        const execMethod = String(body.method || "GET").toUpperCase() as HttpMethod;
        const execUrl = String(body.url || "");
        const execHeaders = (body.headers as Record<string, string> | undefined) ?? undefined;
        const execBody = typeof body.body === "string" ? body.body : undefined;
        const execTimeoutMs = typeof body.timeoutMs === "number" ? body.timeoutMs : undefined;
        const execDryRun = typeof body.dryRun === "boolean" ? body.dryRun : undefined;

        const rawDelegation =
          body.delegation && typeof body.delegation === "object"
            ? (body.delegation as {
                requestId: string;
                originAuthorityId: string;
                authorityChain: string[];
                hopCount: number;
                maxHops: number;
                delegationToken?: string;
              })
            : undefined;

        if (rawDelegation) {
          if (
            Array.isArray(rawDelegation.authorityChain) &&
            rawDelegation.authorityChain.includes(authorityId)
          ) {
            sendJson(res, 400, {
              ...meta,
              error: `Delegation loop detected: authority "${authorityId}" already in chain`,
              code: "DELEGATION_LOOP_DETECTED",
            });
            return;
          }
          if (
            typeof rawDelegation.hopCount === "number" &&
            typeof rawDelegation.maxHops === "number" &&
            rawDelegation.hopCount > rawDelegation.maxHops
          ) {
            sendJson(res, 400, {
              ...meta,
              error: `Delegation hopCount ${rawDelegation.hopCount} exceeds maxHops=${rawDelegation.maxHops}`,
              code: "DELEGATION_HOP_LIMIT",
            });
            return;
          }
          if (rawDelegation.delegationToken) {
            if (seenDelegationTokens.has(rawDelegation.delegationToken)) {
              sendJson(res, 400, {
                ...meta,
                error: "Delegation token replay rejected",
                code: "DELEGATION_TOKEN_REPLAYED",
              });
              return;
            }
            seenDelegationTokens.add(rawDelegation.delegationToken);
          }
        }

        if (profilesMod) {
          const idempotencyKey =
            typeof body.idempotencyKey === "string" ? body.idempotencyKey : undefined;
          const spiResult = await executeCredentialWorkflow(
            {
              kernel,
              lifecycle: lifecycleMod,
              credentials: credentialsMod,
              profiles: profilesMod,
              execution: executionMod,
            },
            {
              requestId,
              idempotencyKey,
              credentialId,
              method: execMethod,
              url: execUrl,
              headers: execHeaders,
              body: execBody,
              timeoutMs: execTimeoutMs,
              dryRun: execDryRun,
              actorContext,
              delegation: rawDelegation,
            }
          );
          const allowed = spiResult.headers?.["x-akv-allowed"] !== "false";
          const denyReason = spiResult.headers?.["x-akv-deny-reason"] || undefined;
          const outcome =
            spiResult.outcome ??
            spiResult.evidence.outcome ??
            (spiResult.headers?.["x-akv-outcome"] as
              | "succeeded"
              | "denied"
              | "failed-before-send"
              | "failed-after-send"
              | "unknown"
              | "validated-not-sent"
              | undefined) ??
            (allowed ? "succeeded" : "denied");
          const sent =
            spiResult.sent ??
            spiResult.evidence.sent ??
            (spiResult.headers?.["x-akv-sent"] !== undefined
              ? spiResult.headers["x-akv-sent"] === "true"
              : outcome === "succeeded");
          sendJson(res, 200, {
            ...meta,
            allowed,
            statusCode: spiResult.status,
            sanitizedBody: spiResult.body,
            denyReason,
            outcome,
            sent,
            retryDisposition:
              spiResult.retryDisposition ??
              spiResult.headers?.["x-akv-retry-disposition"],
            evidence: {
              ...spiResult.evidence,
              outcome,
              sent,
            },
            trace: {
              id: `trace_${nowMs}`,
              timestampMs: nowMs,
              stepTitle: String(body.stepTitle || "Profile SPI Execution"),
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
          });
          return;
        }

        const result = await registry.getBackend().executeProxy({
          credentialId,
          actor: actorContext.actorId,
          actorContext,
          stepTitle: String(body.stepTitle || "Remote Isolated Proxy Execution"),
          method: execMethod,
          url: execUrl,
          headers: execHeaders,
          body: execBody,
          followRedirects: typeof body.followRedirects === "boolean" ? body.followRedirects : undefined,
          maxRedirects: typeof body.maxRedirects === "number" ? body.maxRedirects : undefined,
          timeoutMs: execTimeoutMs,
          dryRun: execDryRun,
        });
        sendJson(res, 200, { ...meta, ...result });
        return;
      }

      if (method === "GET" && path === "/v1/backend/status") {
        sendJson(res, 200, {
          status: registry.getBackend().getStatus(),
          lastT3nProbeState: registry.getLastT3nProbeState(),
        });
        return;
      }

      if (method === "POST" && path === "/v1/backend/local") {
        if (!requireAdmin()) return;
        registry.switchToLocal();
        sendJson(res, 200, {
          status: registry.getBackend().getStatus(),
          lastT3nProbeState: registry.getLastT3nProbeState(),
        });
        return;
      }

      if (method === "POST" && path === "/v1/backend/t3/probe") {
        if (!requireAdmin()) return;
        const body = await readJsonBody(req);
        const env = (typeof body.env === "string" ? body.env : "testnet") as T3nEnvironment;
        const customUrl = typeof body.customUrl === "string" ? body.customUrl : undefined;
        const t3nState = await registry.probeT3n(env, customUrl);
        sendJson(res, 200, {
          t3nState,
          status: registry.getBackend().getStatus(),
        });
        return;
      }

      if (method === "POST" && path === "/v1/backend/t3/connect-eth") {
        if (!requireAdmin()) return;
        const body = await readJsonBody(req);
        const env = (typeof body.env === "string" ? body.env : "testnet") as T3nEnvironment;
        const ethPrivateKey = String(body.ethPrivateKey || "");
        const customUrl = typeof body.customUrl === "string" ? body.customUrl : undefined;
        const orgDid = typeof body.orgDid === "string" ? body.orgDid : undefined;
        const t3nState = await registry.connectT3nWithPrivateKey({
          env,
          ethPrivateKey,
          customUrl,
          orgDid,
        });
        sendJson(res, 200, {
          t3nState,
          status: registry.getBackend().getStatus(),
        });
        return;
      }

      if (method === "POST" && path === "/v1/backend/t3/connect-apikey") {
        if (!requireAdmin()) return;
        const body = await readJsonBody(req);
        const env = (typeof body.env === "string" ? body.env : "testnet") as T3nEnvironment;
        const apiKey = String(body.apiKey || "");
        const customUrl = typeof body.customUrl === "string" ? body.customUrl : undefined;
        const t3nState = await registry.connectT3nWithApiKey({
          env,
          apiKey,
          customUrl,
        });
        sendJson(res, 200, {
          t3nState,
          status: registry.getBackend().getStatus(),
        });
        return;
      }

      if (method === "POST" && path === "/v1/ui/session") {
        if (!requireAdmin()) return;
        const body = await readJsonBody(req);
        const requestedTtl =
          typeof body.ttlMs === "number" && Number.isFinite(body.ttlMs)
            ? Math.min(30 * 60_000, Math.max(60_000, body.ttlMs))
            : 15 * 60_000;
        const issued = tokenManager.issueSession({
          scope: "admin",
          label: typeof body.label === "string" ? body.label : "web-control-plane",
          ttlMs: requestedTtl,
        });
        sendJson(res, 201, { ...meta, ...issued });
        return;
      }

      if (method === "GET" && path === "/v1/tokens") {
        if (!requireAdmin()) return;
        sendJson(res, 200, { ...meta, sessions: tokenManager.listSessions() });
        return;
      }

      if (method === "POST" && path === "/v1/tokens") {
        if (!requireAdmin()) return;
        const body = await readJsonBody(req);
        const scope = body.scope === "admin" ? "admin" : "agent";
        const label = typeof body.label === "string" ? body.label : undefined;
        const ttlMs = typeof body.ttlMs === "number" ? body.ttlMs : undefined;
        const issued = tokenManager.issueSession({ scope, label, ttlMs });
        sendJson(res, 201, { ...meta, ...issued });
        return;
      }

      if (method === "POST" && path.startsWith("/v1/tokens/") && path.endsWith("/revoke")) {
        if (!requireAdmin()) return;
        const id = decodeURIComponent(path.slice("/v1/tokens/".length, -"/revoke".length));
        const revoked = tokenManager.revokeSession(id);
        if (!revoked) {
          sendJson(res, 404, { ...meta, error: "Token session not found", code: "NOT_FOUND" });
          return;
        }
        sendJson(res, 200, { ...meta, session: revoked });
        return;
      }

      if (method === "POST" && path.startsWith("/v1/tokens/") && path.endsWith("/rotate")) {
        if (!requireAdmin()) return;
        const id = decodeURIComponent(path.slice("/v1/tokens/".length, -"/rotate".length));
        const body = await readJsonBody(req);
        const ttlMs = typeof body.ttlMs === "number" ? body.ttlMs : undefined;
        const rotated = tokenManager.rotateSession(id, ttlMs);
        if (!rotated) {
          sendJson(res, 404, { ...meta, error: "Token session not found", code: "NOT_FOUND" });
          return;
        }
        sendJson(res, 200, { ...meta, ...rotated });
        return;
      }

      if (method === "GET" && path === "/v1/profiles") {
        if (!profileRouter) {
          sendJson(res, 200, { ...meta, profiles: [], defaultProfileId: "local-vault" });
          return;
        }
        const profiles = await profileRouter.listProfileStates();
        sendJson(res, 200, {
          ...meta,
          defaultProfileId: profileRouter.getDefaultProfileId(),
          profiles,
        });
        return;
      }

      if (method === "POST" && path === "/v1/profiles/default") {
        if (!requireAdmin()) return;
        if (!profileRouter) {
          sendJson(res, 400, { ...meta, error: "ProfileRouter not configured", code: "BAD_REQUEST" });
          return;
        }
        const body = await readJsonBody(req);
        const profileId = String(body.profileId || "");
        profileRouter.setDefaultProfileId(profileId);
        sendJson(res, 200, { ...meta, defaultProfileId: profileRouter.getDefaultProfileId() });
        return;
      }

      if (method === "POST" && path.startsWith("/v1/credentials/") && path.endsWith("/migrate")) {
        if (!requireAdmin()) return;
        if (!profilesMod) {
          sendJson(res, 400, { ...meta, error: "ProfileRouter not configured", code: "BAD_REQUEST" });
          return;
        }
        const credId = decodeURIComponent(path.slice("/v1/credentials/".length, -"/migrate".length));
        const body = await readJsonBody(req);
        const targetProfileId = String(body.targetProfileId || "");
        const outcome = await migrateCredentialWorkflow(
          {
            kernel,
            lifecycle: lifecycleMod,
            profiles: profilesMod,
            migration: migrationMod,
          },
          {
            requestId,
            credentialId: credId,
            targetProfileId,
            actor: "owner:admin",
          }
        );
        sendJson(res, 200, { ...meta, ...outcome });
        return;
      }

      if (method === "GET" && path === "/v1/audit") {
        if (!requireAdmin()) return;
        const limitParam = parsedUrl.searchParams.get("limit");
        const cursorParam = parsedUrl.searchParams.get("cursor") ?? undefined;
        const limit = limitParam ? Math.max(1, Number(limitParam)) : undefined;
        const page = await auditMod.queryAdminPage({ limit, cursor: cursorParam });
        sendJson(res, 200, {
          ...meta,
          ...page,
        });
        return;
      }

      if (method === "GET" && path === "/v1/audit/self") {
        const limitParam = parsedUrl.searchParams.get("limit");
        const cursorParam = parsedUrl.searchParams.get("cursor") ?? undefined;
        const limit = limitParam ? Math.max(1, Number(limitParam)) : 50;
        const callerActor = identityMod.buildActorContext({
          session: authSession,
          overrideAgentId: options.agentId,
        });
        const page = await auditMod.queryCallerScope(callerActor, { limit, cursor: cursorParam });
        sendJson(res, 200, {
          ...meta,
          callerActorId: callerActor.actorId,
          scope: authSession.scope,
          ...page,
        });
        return;
      }

      if (method === "POST" && path === "/v1/audit/verify") {
        if (!requireAdmin()) return;
        const verification = await vault.ledger.verifyChain();
        sendJson(res, 200, { ...meta, ...verification });
        return;
      }

      if (method === "POST" && path === "/v1/audit/simulate-tamper") {
        if (!requireAdmin()) return;
        const resTamper = await vault.ledger.simulateTamperDetection();
        sendJson(res, 200, resTamper);
        return;
      }

      sendJson(res, 404, { error: "Not found", code: "NOT_FOUND" });
    } catch (err) {
      if (err instanceof ProfileSpiError) {
        const status =
          err.code === "DELEGATION_LOOP_DETECTED" || err.code === "DELEGATION_HOP_LIMIT"
            ? 400
            : 503;
        sendJson(res, status, {
          ...meta,
          error: err.message,
          code: err.code,
          profileId: err.profileId,
        });
        return;
      }
      if (err instanceof VaultError) {
        const status =
          err.code === "VAULT_LOCKED"
            ? 423
            : err.code === "INVALID_MASTER_PASSWORD"
            ? 401
            : err.code === "VAULT_VERSION_CONFLICT"
            ? 409
            : err.code === "VAULT_CORRUPTED"
            ? 422
            : 400;
        sendJson(res, status, { error: err.message, code: err.code });
        return;
      }
      sendJson(res, 500, {
        error: err instanceof Error ? err.message : "Daemon internal error",
        code: "DAEMON_ERROR",
      });
    }
  };
}

export interface StartDaemonBootstrapOptions {
  createProfileRouter?: (vault: EnclaveVault, registry: VaultBackendRegistry) => ProfileRouter;
}

export async function startIsolatedDaemon(bootstrap: StartDaemonBootstrapOptions = {}) {
  const vaultPath = getDefaultVaultFilePath();
  if (isOfflineLockActive(vaultPath)) {
    throw new Error(
      `Refusing to start vaultd because an explicit offline process holds ${vaultPath}.offline.lock.`
    );
  }
  const store = new FileKeyValueStore(vaultPath);
  const keychain = createNodeKeychainProvider();
  const rateLimitStore = new PersistentRateLimitStore(
    new FileKeyValueStore(`${vaultPath}.ratelimits.json`)
  );
  const idleTimeoutMs = process.env.AGENT_VAULT_IDLE_MS
    ? Number(process.env.AGENT_VAULT_IDLE_MS)
    : undefined;

  const vault = new EnclaveVault(store, {
    keychain,
    idleTimeoutMs: Number.isFinite(idleTimeoutMs) ? idleTimeoutMs : undefined,
    dnsResolver: createNodeDnsResolver(),
    pinnedFetch: createNodePinnedFetch(),
    rateLimitStore,
  });

  const recovered = await vault.ledger.recoverDanglingIntents("vaultd:startup-recovery");
  if (recovered.length > 0) {
    console.error(`[agent-vault-daemon] Recovered ${recovered.length} dangling audit intent(s) as UNKNOWN`);
  }

  const registry = new VaultBackendRegistry(vault);
  const profileRouter = bootstrap.createProfileRouter?.(vault, registry);

  const status = await vault.getStatus();
  if (status.initialized) {
    if (status.kdfAlgorithm === "os-keychain") {
      await vault.unlock();
      console.error(`[agent-vault-daemon] Unlocked via system keychain (${vaultPath})`);
    } else if (process.env.AGENT_VAULT_PASSWORD) {
      await vault.unlock(process.env.AGENT_VAULT_PASSWORD);
      console.error(`[agent-vault-daemon] Unlocked via AGENT_VAULT_PASSWORD (${vaultPath})`);
    } else {
      console.error(`[agent-vault-daemon] Vault is locked (${vaultPath}). Unlock via Admin API or AGENT_VAULT_PASSWORD.`);
    }
  } else {
    console.error(`[agent-vault-daemon] Vault not initialized (${vaultPath}). Initialize via Admin API or CLI.`);
  }

  const adminToken = process.env.AGENT_VAULT_ADMIN_TOKEN || randomBytes(32).toString("base64url");
  const agentToken = process.env.AGENT_VAULT_AGENT_TOKEN || randomBytes(32).toString("base64url");
  const allowedCorsOrigins = (process.env.AGENT_VAULT_CORS_ORIGINS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  if (!process.env.AGENT_VAULT_ADMIN_TOKEN) {
    console.error(`[agent-vault-daemon] Generated Admin Token: ${adminToken}`);
  }
  if (!process.env.AGENT_VAULT_AGENT_TOKEN) {
    console.error(`[agent-vault-daemon] Generated Agent Token: ${agentToken}`);
  }

  const host = process.env.AGENT_VAULT_HOST || "127.0.0.1";
  const port = Number(process.env.AGENT_VAULT_PORT || "8787");
  const transport = resolveDaemonServerTransport(host, {
    certPath: process.env.AGENT_VAULT_TLS_CERT,
    keyPath: process.env.AGENT_VAULT_TLS_KEY,
    allowInsecureHttp: process.env.AGENT_VAULT_ALLOW_INSECURE_HTTP === "1",
  });

  const webDistDir = resolveDefaultWebDistDir();
  const handler = createIsolatedDaemonHandler({
    vault,
    registry,
    profileRouter,
    adminToken,
    agentToken,
    agentId: process.env.AGENT_VAULT_AGENT_ID,
    allowedCorsOrigins,
    webDistDir,
    injectLoopbackAdminToken: isLoopbackHostname(host),
  });

  const server =
    transport.protocol === "https"
      ? https.createServer({ cert: transport.cert, key: transport.key }, (req, res) => {
          void handler(req, res);
        })
      : http.createServer((req, res) => {
          void handler(req, res);
        });

  const discoveryPath = `${vaultPath}.vaultd.json`;
  const cleanupDiscovery = () => {
    try {
      unlinkSync(discoveryPath);
    } catch {
      // ignore
    }
  };

  await new Promise<void>((resolvePromise, rejectPromise) => {
    server.once("error", (err) => {
      cleanupDiscovery();
      rejectPromise(err);
    });
    server.listen(port, host, () => {
      const addr = server.address();
      const boundPort = addr && typeof addr !== "string" ? addr.port : port;
      const baseUrl = `${transport.protocol}://${host === "0.0.0.0" ? "127.0.0.1" : host}:${boundPort}`;
      try {
        writeFileSync(
          discoveryPath,
          JSON.stringify(
            {
              pid: process.pid,
              baseUrl,
              adminToken,
              agentToken,
              startedAtMs: Date.now(),
            },
            null,
            2
          ),
          { encoding: "utf8", mode: 0o600 }
        );
      } catch {
        // Ignore discovery write failure on read-only paths
      }
      console.error(`[agent-vault-daemon] Listening on ${baseUrl}`);
      resolvePromise();
    });
  });

  server.on("close", cleanupDiscovery);
  process.once("SIGINT", () => {
    cleanupDiscovery();
    process.exit(0);
  });
  process.once("SIGTERM", () => {
    cleanupDiscovery();
    process.exit(0);
  });

  return server;
}
