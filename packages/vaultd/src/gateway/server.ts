import { randomUUID } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import {
  assertValidAddSecretInput,
  assertValidExecuteProxyRequest,
  ClientApiError,
} from "@agent-key-vault/client-vaultd-api";
import { enforceHttpSecurityBoundary, sendJson } from "./authMiddleware";
import type { CoreAuthorityPort, CoreCommandRequest } from "./coreTransport";
import { tryServeWebUi } from "./staticUiHandler";

export interface GatewayOptions {
  core: CoreAuthorityPort;
  allowedCorsOrigins?: string[];
  webDistDir?: string;
  loopbackAdminToken?: string;
  injectLoopbackAdminToken?: boolean;
  agentId?: string;
}

async function readJsonBody(
  req: IncomingMessage,
  maxBytes = 2_097_152
): Promise<Record<string, unknown>> {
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

/**
 * Pure HTTP Gateway handler (`AR02` / `AR08`):
 * Translates authenticated HTTP/REST calls into serializable commands on `CoreAuthorityPort`.
 * Contains NO cryptography, storage, DEK/KEK references, or domain/module logic.
 */
export function createGatewayHandler(options: GatewayOptions) {
  const {
    core,
    allowedCorsOrigins = [],
    webDistDir,
    loopbackAdminToken,
    injectLoopbackAdminToken = false,
  } = options;
  const seenDelegationTokens = new Set<string>();

  return async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const secCheck = enforceHttpSecurityBoundary(req, res, {
      allowedCorsOrigins,
      injectLoopbackAdminToken,
    });
    if (!secCheck.allowed) {
      return;
    }

    const parsedUrl = new URL(req.url || "/", "http://127.0.0.1");
    const path = parsedUrl.pathname;
    const method = (req.method || "GET").toUpperCase();

    if (method === "GET" && !path.startsWith("/v1/")) {
      if (
        tryServeWebUi(path, res, webDistDir, loopbackAdminToken, injectLoopbackAdminToken)
      ) {
        return;
      }
    }

    const authSession = await core.authenticateBearer(req.headers.authorization);
    if (!authSession) {
      sendJson(res, 401, {
        error: "Unauthorized: valid Bearer token required",
        code: "DAEMON_UNAUTHORIZED",
      });
      return;
    }

    const requestId = randomUUID();
    const meta = {
      requestId,
      authorityId: core.authorityId,
      sessionId: authSession.sessionId,
    };

    const requireAdmin = (): boolean => {
      if (authSession.scope !== "admin") {
        sendJson(res, 403, {
          ...meta,
          error:
            "Forbidden: Agent token is scoped to execution/capabilities only; Admin token required.",
          code: "ADMIN_ROLE_REQUIRED",
        });
        return false;
      }
      return true;
    };

    const dispatchAction = async (
      action: CoreCommandRequest["action"],
      params?: Record<string, unknown>,
      defaultStatus = 200
    ): Promise<void> => {
      const result = await core.dispatch({
        action,
        ctx: {
          requestId,
          session: authSession,
          authorityId: core.authorityId,
          agentIdOverride: options.agentId,
        },
        params,
      });
      if (!result.ok) {
        sendJson(res, result.error.statusCode, {
          ...meta,
          error: result.error.message,
          code: result.error.code,
          ...(result.error.profileId ? { profileId: result.error.profileId } : {}),
        });
        return;
      }
      sendJson(res, result.statusCode ?? defaultStatus, {
        ...meta,
        ...result.data,
      });
    };

    try {
      if (method === "GET" && path === "/v1/health") {
        await dispatchAction("health");
        return;
      }

      if (method === "GET" && path === "/v1/setup/mcp") {
        if (!requireAdmin()) return;
        await dispatchAction("setupMcp");
        return;
      }

      if (method === "GET" && path === "/v1/status") {
        await dispatchAction("status");
        return;
      }

      if (method === "POST" && path === "/v1/init") {
        if (!requireAdmin()) return;
        await dispatchAction("init", await readJsonBody(req));
        return;
      }

      if (method === "POST" && path === "/v1/unlock") {
        if (!requireAdmin()) return;
        await dispatchAction("unlock", await readJsonBody(req));
        return;
      }

      if (method === "POST" && path === "/v1/lock") {
        if (!requireAdmin()) return;
        await dispatchAction("lock");
        return;
      }

      if (method === "POST" && path === "/v1/idle-timeout") {
        if (!requireAdmin()) return;
        const body = await readJsonBody(req);
        if (typeof body.ms !== "number" || !Number.isFinite(body.ms)) {
          sendJson(res, 400, { ...meta, error: "Missing numeric ms", code: "BAD_REQUEST" });
          return;
        }
        await dispatchAction("setIdleTimeout", body);
        return;
      }

      if (method === "POST" && path === "/v1/password") {
        if (!requireAdmin()) return;
        const body = await readJsonBody(req);
        if (typeof body.oldPassword !== "string" || typeof body.newPassword !== "string") {
          sendJson(res, 400, {
            ...meta,
            error: "Missing oldPassword or newPassword",
            code: "BAD_REQUEST",
          });
          return;
        }
        await dispatchAction("changePassword", body);
        return;
      }

      if (method === "POST" && path === "/v1/rotate-dek") {
        if (!requireAdmin()) return;
        await dispatchAction("rotateDek", await readJsonBody(req));
        return;
      }

      if (method === "GET" && path === "/v1/capabilities") {
        await dispatchAction("capabilities");
        return;
      }

      if (method === "GET" && path === "/v1/secrets") {
        if (!requireAdmin()) return;
        await dispatchAction("listSecrets");
        return;
      }

      if (method === "POST" && path === "/v1/secrets") {
        if (!requireAdmin()) return;
        const rawBody = await readJsonBody(req);
        try {
          assertValidAddSecretInput(rawBody);
        } catch (err) {
          sendJson(res, 400, {
            ...meta,
            error: err instanceof Error ? err.message : "Invalid AddSecretInput",
            code: err instanceof ClientApiError ? err.code : "CONTRACT_VALIDATION_ERROR",
          });
          return;
        }
        await dispatchAction("addSecret", rawBody, 201);
        return;
      }

      if (method === "PUT" && path.startsWith("/v1/secrets/") && path.endsWith("/policy")) {
        if (!requireAdmin()) return;
        const id = decodeURIComponent(path.slice("/v1/secrets/".length, -"/policy".length));
        const body = await readJsonBody(req);
        await dispatchAction("updatePolicy", { credentialId: id, policy: body.policy });
        return;
      }

      if (method === "DELETE" && path.startsWith("/v1/secrets/")) {
        if (!requireAdmin()) return;
        const id = decodeURIComponent(path.slice("/v1/secrets/".length));
        await dispatchAction("deleteSecret", { credentialId: id });
        return;
      }

      if (method === "POST" && path === "/v1/proxy/execute") {
        const body = await readJsonBody(req);
        try {
          assertValidExecuteProxyRequest(body);
        } catch (err) {
          sendJson(res, 400, {
            ...meta,
            error: err instanceof Error ? err.message : "Invalid ExecuteProxyRequest",
            code: err instanceof ClientApiError ? err.code : "CONTRACT_VALIDATION_ERROR",
          });
          return;
        }
        const rawDelegation =
          body.delegation && typeof body.delegation === "object"
            ? (body.delegation as {
                authorityChain?: string[];
                hopCount?: number;
                maxHops?: number;
                delegationToken?: string;
              })
            : undefined;
        if (rawDelegation) {
          if (
            Array.isArray(rawDelegation.authorityChain) &&
            rawDelegation.authorityChain.includes(core.authorityId)
          ) {
            sendJson(res, 400, {
              ...meta,
              error: `Delegation loop detected: authority "${core.authorityId}" already in chain`,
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
        await dispatchAction("executeProxy", body);
        return;
      }

      if (method === "GET" && path === "/v1/profiles") {
        await dispatchAction("profilesList");
        return;
      }

      if (method === "POST" && path === "/v1/profiles/default") {
        if (!requireAdmin()) return;
        await dispatchAction("profilesSetDefault", await readJsonBody(req));
        return;
      }

      if (method === "GET" && path === "/v1/profiles/t3/status") {
        await dispatchAction("profilesT3Status");
        return;
      }

      if (method === "POST" && path === "/v1/profiles/t3/probe") {
        if (!requireAdmin()) return;
        await dispatchAction("profilesT3Probe", await readJsonBody(req));
        return;
      }

      if (method === "POST" && path === "/v1/profiles/t3/connect-eth") {
        if (!requireAdmin()) return;
        await dispatchAction("profilesT3ConnectEth", await readJsonBody(req));
        return;
      }

      if (method === "POST" && path === "/v1/profiles/t3/connect-apikey") {
        if (!requireAdmin()) return;
        await dispatchAction("profilesT3ConnectApiKey", await readJsonBody(req));
        return;
      }

      if (method === "POST" && path === "/v1/profiles/t3/disconnect") {
        if (!requireAdmin()) return;
        await dispatchAction("profilesT3Disconnect");
        return;
      }

      if (method === "POST" && path.startsWith("/v1/credentials/") && path.endsWith("/migrate")) {
        if (!requireAdmin()) return;
        const credentialId = decodeURIComponent(
          path.slice("/v1/credentials/".length, -"/migrate".length)
        );
        const body = await readJsonBody(req);
        await dispatchAction("migrateCredential", {
          credentialId,
          targetProfileId: String(body.targetProfileId || ""),
        });
        return;
      }

      if (method === "POST" && path === "/v1/ui/session") {
        if (!requireAdmin()) return;
        await dispatchAction("uiSession", await readJsonBody(req), 201);
        return;
      }

      if (method === "GET" && path === "/v1/tokens") {
        if (!requireAdmin()) return;
        await dispatchAction("tokensList");
        return;
      }

      if (method === "POST" && path === "/v1/tokens") {
        if (!requireAdmin()) return;
        await dispatchAction("tokensIssue", await readJsonBody(req), 201);
        return;
      }

      if (method === "POST" && path.startsWith("/v1/tokens/") && path.endsWith("/revoke")) {
        if (!requireAdmin()) return;
        const sessionId = decodeURIComponent(path.slice("/v1/tokens/".length, -"/revoke".length));
        await dispatchAction("tokensRevoke", { sessionId });
        return;
      }

      if (method === "POST" && path.startsWith("/v1/tokens/") && path.endsWith("/rotate")) {
        if (!requireAdmin()) return;
        const sessionId = decodeURIComponent(path.slice("/v1/tokens/".length, -"/rotate".length));
        const body = await readJsonBody(req);
        await dispatchAction("tokensRotate", { sessionId, ttlMs: body.ttlMs });
        return;
      }

      if (method === "GET" && path === "/v1/audit") {
        if (!requireAdmin()) return;
        const limitParam = parsedUrl.searchParams.get("limit");
        const cursorParam = parsedUrl.searchParams.get("cursor") ?? undefined;
        await dispatchAction("auditAdminPage", {
          limit: limitParam ? Math.max(1, Number(limitParam)) : undefined,
          cursor: cursorParam,
        });
        return;
      }

      if (method === "GET" && path === "/v1/audit/self") {
        const limitParam = parsedUrl.searchParams.get("limit");
        const cursorParam = parsedUrl.searchParams.get("cursor") ?? undefined;
        await dispatchAction("auditCallerScope", {
          limit: limitParam ? Math.max(1, Number(limitParam)) : 50,
          cursor: cursorParam,
        });
        return;
      }

      if (method === "POST" && path === "/v1/audit/verify") {
        if (!requireAdmin()) return;
        await dispatchAction("auditVerify");
        return;
      }

      if (method === "POST" && path === "/v1/audit/simulate-tamper") {
        if (!requireAdmin()) return;
        await dispatchAction("auditSimulateTamper");
        return;
      }

      sendJson(res, 404, { ...meta, error: "Not found", code: "NOT_FOUND" });
    } catch (err) {
      sendJson(res, 500, {
        ...meta,
        error: err instanceof Error ? err.message : "Daemon internal error",
        code: "DAEMON_ERROR",
      });
    }
  };
}
