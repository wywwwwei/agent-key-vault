import { readFileSync } from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";
import { isLoopbackHostname } from "@agent-key-vault/client-vaultd-api";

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

export function sendJson(res: ServerResponse, statusCode: number, body: unknown): void {
  res.statusCode = statusCode;
  res.setHeader("Content-Type", "application/json");
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.end(JSON.stringify(body));
}

export function isOriginAllowedForDaemon(origin: string, allowList: string[]): boolean {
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

export function enforceHttpSecurityBoundary(
  req: IncomingMessage,
  res: ServerResponse,
  options: {
    allowedCorsOrigins: string[];
    injectLoopbackAdminToken: boolean;
  }
): { allowed: true } | { allowed: false; handled: true } {
  const rawHostHeader = typeof req.headers.host === "string" ? req.headers.host : undefined;
  if (options.injectLoopbackAdminToken && rawHostHeader) {
    let hostValid = false;
    try {
      const parsedHost = new URL(`http://${rawHostHeader}`);
      hostValid =
        isLoopbackHostname(parsedHost.hostname) ||
        options.allowedCorsOrigins.some((o) => {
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
      return { allowed: false, handled: true };
    }
  }

  const secFetchSite =
    typeof req.headers["sec-fetch-site"] === "string"
      ? req.headers["sec-fetch-site"].toLowerCase()
      : undefined;
  if (secFetchSite === "cross-site") {
    sendJson(res, 403, { error: "Cross-site requests blocked", code: "DAEMON_CROSS_SITE_BLOCKED" });
    return { allowed: false, handled: true };
  }

  const origin = typeof req.headers.origin === "string" ? req.headers.origin : undefined;
  const originAllowed = origin
    ? isOriginAllowedForDaemon(origin, options.allowedCorsOrigins)
    : false;
  if (origin && !originAllowed) {
    sendJson(res, 403, { error: "Forbidden Origin", code: "DAEMON_FORBIDDEN_ORIGIN" });
    return { allowed: false, handled: true };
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
      return { allowed: false, handled: true };
    }
    res.statusCode = 204;
    res.end();
    return { allowed: false, handled: true };
  }

  return { allowed: true };
}
