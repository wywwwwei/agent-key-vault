import { randomBytes, timingSafeEqual } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { FileKeyValueStore } from "./fileStore";
import type { KeychainProvider } from "./keychainTypes";
import { VaultError } from "../domain/types";

export interface LocalBridgeOptions {
  store?: FileKeyValueStore;
  keychain: KeychainProvider;
  /** Optional override for tests; defaults to 256-bit random token per startup */
  authToken?: string;
}

export interface LocalBridgeHandler {
  readonly authToken: string;
  handleVaultStore(req: IncomingMessage, res: ServerResponse): Promise<void>;
  handleKeychain(req: IncomingMessage, res: ServerResponse): Promise<void>;
}

function constantTimeTokenEquals(actual: string | undefined, expected: string): boolean {
  if (!actual) return false;
  const a = Buffer.from(actual, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

function isAllowedLoopbackHost(hostHeader: string | undefined): boolean {
  if (!hostHeader) return false;
  const lower = hostHeader.trim().toLowerCase();
  return /^(127\.0\.0\.1|localhost)(:\d{1,5})?$/.test(lower);
}

function isAllowedOrigin(originHeader: string | undefined, hostHeader: string | undefined): boolean {
  if (!originHeader) return true;
  if (originHeader === "null") return false;
  let parsed: URL;
  try {
    parsed = new URL(originHeader);
  } catch {
    return false;
  }
  if (parsed.protocol !== "http:") return false;
  const originHost = parsed.host.toLowerCase();
  if (!isAllowedLoopbackHost(originHost)) return false;
  if (hostHeader) {
    const reqHost = hostHeader.trim().toLowerCase();
    // Require exact host:port match (allowing localhost <-> 127.0.0.1 equivalence on same port)
    const originPort = parsed.port || "80";
    const reqHostname = reqHost.split(":")[0];
    const reqPort = reqHost.includes(":") ? reqHost.split(":")[1] : "80";
    if (originPort !== reqPort) return false;
    if (
      parsed.hostname.toLowerCase() !== reqHostname &&
      !(
        (parsed.hostname.toLowerCase() === "127.0.0.1" || parsed.hostname.toLowerCase() === "localhost") &&
        (reqHostname === "127.0.0.1" || reqHostname === "localhost")
      )
    ) {
      return false;
    }
  }
  return true;
}

async function readJsonBody(req: IncomingMessage, maxBytes = 2_097_152): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.from(chunk);
    total += buf.byteLength;
    if (total > maxBytes) {
      throw new Error("Bridge request body exceeds limit");
    }
    chunks.push(buf);
  }
  const raw = Buffer.concat(chunks).toString("utf8");
  return JSON.parse(raw) as Record<string, unknown>;
}

function sendJson(res: ServerResponse, statusCode: number, body: unknown): void {
  res.statusCode = statusCode;
  res.setHeader("Content-Type", "application/json");
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.end(JSON.stringify(body));
}

function mapErrorStatus(err: unknown): { status: number; code: string; message: string } {
  if (err instanceof VaultError) {
    switch (err.code) {
      case "VAULT_VERSION_CONFLICT":
        return { status: 409, code: err.code, message: err.message };
      case "VAULT_CORRUPTED":
        return { status: 422, code: err.code, message: "Vault file is corrupted or malformed JSON." };
      case "VAULT_PERMISSION_ERROR":
        return { status: 403, code: err.code, message: "Permission denied accessing vault storage." };
      case "VAULT_READ_ERROR":
        return { status: 500, code: err.code, message: "Failed to read vault storage." };
      default:
        return { status: 400, code: err.code, message: err.message };
    }
  }
  return {
    status: 500,
    code: "BRIDGE_ERROR",
    message: err instanceof Error ? err.message : "Local bridge error",
  };
}

export function createLocalBridgeHandler(options: LocalBridgeOptions): LocalBridgeHandler {
  const store = options.store ?? new FileKeyValueStore();
  const keychain = options.keychain;
  const authToken = options.authToken ?? randomBytes(32).toString("base64url");

  const authorizeRequest = (req: IncomingMessage, res: ServerResponse): boolean => {
    res.setHeader("X-T3-Vault-Bridge", "1");

    const hostHeader = req.headers.host;
    if (!isAllowedLoopbackHost(hostHeader)) {
      sendJson(res, 403, { error: "Forbidden host header", code: "BRIDGE_FORBIDDEN_HOST" });
      return false;
    }

    const secFetchSite = req.headers["sec-fetch-site"];
    if (typeof secFetchSite === "string" && secFetchSite.toLowerCase() === "cross-site") {
      sendJson(res, 403, { error: "Cross-site request rejected", code: "BRIDGE_CROSS_SITE" });
      return false;
    }

    const originHeader = req.headers.origin;
    if (!isAllowedOrigin(typeof originHeader === "string" ? originHeader : undefined, hostHeader)) {
      sendJson(res, 403, { error: "Cross-origin request rejected", code: "BRIDGE_FORBIDDEN_ORIGIN" });
      return false;
    }

    if (req.method === "OPTIONS") {
      sendJson(res, 403, { error: "Preflight rejected", code: "BRIDGE_PREFLIGHT_REJECTED" });
      return false;
    }

    const tokenHeader = req.headers["x-vault-bridge-token"];
    const suppliedToken = Array.isArray(tokenHeader) ? tokenHeader[0] : tokenHeader;
    if (!constantTimeTokenEquals(suppliedToken, authToken)) {
      sendJson(res, 401, { error: "Missing or invalid bridge auth token", code: "BRIDGE_UNAUTHORIZED" });
      return false;
    }

    if (req.method === "POST" || req.method === "DELETE") {
      const csrfHeader = req.headers["x-vault-csrf"];
      if (csrfHeader !== "1") {
        sendJson(res, 403, { error: "Missing CSRF protection header", code: "BRIDGE_CSRF_REQUIRED" });
        return false;
      }
    }

    return true;
  };

  return {
    authToken,

    async handleVaultStore(req, res) {
      if (!authorizeRequest(req, res)) return;
      const parsedUrl = new URL(req.url || "/", "http://127.0.0.1");
      const key = parsedUrl.searchParams.get("key");

      try {
        if (req.method === "GET") {
          if (parsedUrl.searchParams.get("recovery") === "1") {
            const inspection = await store.inspectRecovery();
            sendJson(res, 200, inspection);
            return;
          }
          if (!key) {
            sendJson(res, 200, { ok: true, bridge: "file" });
            return;
          }
          const value = await store.getItem(key);
          sendJson(res, 200, { value });
          return;
        }

        if (req.method === "POST") {
          const body = await readJsonBody(req);
          if (typeof body.key !== "string" || typeof body.value !== "string") {
            sendJson(res, 400, { error: "Missing key or value", code: "BAD_REQUEST" });
            return;
          }
          await store.setItem(body.key, body.value);
          sendJson(res, 200, { ok: true });
          return;
        }

        if (req.method === "DELETE" && key) {
          await store.removeItem(key);
          sendJson(res, 200, { ok: true });
          return;
        }

        sendJson(res, 405, { error: "Method not allowed", code: "METHOD_NOT_ALLOWED" });
      } catch (err) {
        const mapped = mapErrorStatus(err);
        sendJson(res, mapped.status, { error: mapped.message, code: mapped.code });
      }
    },

    async handleKeychain(req, res) {
      if (!authorizeRequest(req, res)) return;
      const parsedUrl = new URL(req.url || "/", "http://127.0.0.1");

      try {
        if (req.method === "GET" && parsedUrl.pathname === "/status") {
          const avail = await keychain.checkAvailability();
          sendJson(res, 200, avail);
          return;
        }

        if (req.method === "GET") {
          const account = parsedUrl.searchParams.get("account") || "";
          const kekB64 = account ? await keychain.getKek(account) : null;
          sendJson(res, 200, { kekB64 });
          return;
        }

        if (req.method === "POST") {
          const body = await readJsonBody(req);
          if (typeof body.account !== "string" || typeof body.kekB64 !== "string") {
            sendJson(res, 400, { error: "Missing account or kekB64", code: "BAD_REQUEST" });
            return;
          }
          await keychain.setKek(body.account, body.kekB64);
          sendJson(res, 200, { ok: true });
          return;
        }

        if (req.method === "DELETE") {
          const account = parsedUrl.searchParams.get("account") || "";
          if (account) await keychain.deleteKek(account);
          sendJson(res, 200, { ok: true });
          return;
        }

        sendJson(res, 405, { error: "Method not allowed", code: "METHOD_NOT_ALLOWED" });
      } catch (err) {
        const mapped = mapErrorStatus(err);
        sendJson(res, mapped.status, { error: mapped.message, code: mapped.code });
      }
    },
  };
}
