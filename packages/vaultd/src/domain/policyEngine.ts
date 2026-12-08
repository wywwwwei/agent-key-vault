import { checkHostnameSsrf } from "./ssrfGuard";
import type { KeyValueStore } from "../infrastructure/storage";
import {
  CredentialPolicy,
  HttpMethod,
  PolicyEvaluationResult,
  ServiceKind,
  VaultCorruptedError,
} from "./types";

const rateWindowMap = new Map<string, number[]>();

export interface RateLimitStore {
  consume(credentialId: string, limitPerMinute: number, nowMs?: number): Promise<boolean>;
  clear(credentialId?: string): Promise<void>;
}

export class InMemoryRateLimitStore implements RateLimitStore {
  private readonly windows = new Map<string, number[]>();

  async consume(credentialId: string, limitPerMinute: number, nowMs = Date.now()): Promise<boolean> {
    const recent = (this.windows.get(credentialId) ?? []).filter((t) => nowMs - t < 60_000);
    if (recent.length >= limitPerMinute) {
      this.windows.set(credentialId, recent);
      return false;
    }
    recent.push(nowMs);
    this.windows.set(credentialId, recent);
    return true;
  }

  async clear(credentialId?: string): Promise<void> {
    if (credentialId) {
      this.windows.delete(credentialId);
    } else {
      this.windows.clear();
    }
  }
}

export const RATE_LIMIT_STORAGE_KEY = "agent_key_vault_rate_limits_v1";

/**
 * Atomic, Fail-Closed persistent sliding-window rate limiter backed by `KeyValueStore`:
 * - Serializes concurrent `consume()` calls via in-process queue + `store.updateItem` file lock.
 * - Fails closed (`VaultCorruptedError`) if persisted state is malformed/corrupted.
 */
export class PersistentRateLimitStore implements RateLimitStore {
  private readonly store: KeyValueStore;
  private readonly storageKey: string;
  private queue: Promise<void> = Promise.resolve();

  constructor(store: KeyValueStore, storageKey: string = RATE_LIMIT_STORAGE_KEY) {
    this.store = store;
    this.storageKey = storageKey;
  }

  private withMutex<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.queue.then(fn, fn);
    this.queue = run.then(
      () => undefined,
      () => undefined
    );
    return run;
  }

  private parseMapStrict(raw: string | null): Record<string, number[]> {
    if (!raw) return {};
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      throw new VaultCorruptedError(
        `Rate-limit state is corrupted (fail-closed): ${err instanceof Error ? err.message : String(err)}`
      );
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new VaultCorruptedError("Rate-limit state root must be a JSON object (fail-closed).");
    }
    return parsed as Record<string, number[]>;
  }

  async consume(credentialId: string, limitPerMinute: number, nowMs = Date.now()): Promise<boolean> {
    return this.withMutex(async () => {
      let allowed = false;
      if (this.store.updateItem) {
        await this.store.updateItem(this.storageKey, (raw) => {
          const map = this.parseMapStrict(raw);
          const recent = (Array.isArray(map[credentialId]) ? map[credentialId] : []).filter(
            (t) => typeof t === "number" && nowMs - t < 60_000
          );
          if (recent.length >= limitPerMinute) {
            map[credentialId] = recent;
            allowed = false;
            return JSON.stringify(map);
          }
          recent.push(nowMs);
          map[credentialId] = recent;
          allowed = true;
          return JSON.stringify(map);
        });
        return allowed;
      }

      const raw = await this.store.getItem(this.storageKey);
      const map = this.parseMapStrict(raw);
      const recent = (Array.isArray(map[credentialId]) ? map[credentialId] : []).filter(
        (t) => typeof t === "number" && nowMs - t < 60_000
      );
      if (recent.length >= limitPerMinute) {
        map[credentialId] = recent;
        await this.store.setItem(this.storageKey, JSON.stringify(map));
        return false;
      }
      recent.push(nowMs);
      map[credentialId] = recent;
      await this.store.setItem(this.storageKey, JSON.stringify(map));
      return true;
    });
  }

  async clear(credentialId?: string): Promise<void> {
    return this.withMutex(async () => {
      if (!credentialId) {
        await this.store.removeItem(this.storageKey);
        return;
      }
      const raw = await this.store.getItem(this.storageKey);
      const map = this.parseMapStrict(raw);
      delete map[credentialId];
      await this.store.setItem(this.storageKey, JSON.stringify(map));
    });
  }
}

export function defaultPolicyForService(service: ServiceKind): CredentialPolicy {
  switch (service) {
    case "github":
      return {
        flags: {
          readOnly: true,
          allowRead: true,
          allowCommentOrLabel: false,
          allowWrite: false,
          blockDelete: true,
          enforceEgressAllowlist: true,
        },
        allowedHosts: ["api.github.com"],
        allowedPathPrefixes: ["/repos/", "/user", "/search/issues"],
        blockedPathPatterns: ["/settings", "/keys", "/hooks", "/delete", "/transfer"],
        rateLimitPerMinute: 30,
      };
    case "email":
      return {
        flags: {
          readOnly: true,
          allowRead: true,
          allowCommentOrLabel: false,
          allowWrite: false,
          blockDelete: true,
          enforceEgressAllowlist: true,
        },
        allowedHosts: ["gmail.googleapis.com", "graph.microsoft.com"],
        allowedPathPrefixes: ["/gmail/v1/users/me/messages", "/gmail/v1/users/me/threads", "/v1.0/me/messages"],
        blockedPathPatterns: ["/send", "/trash", "/delete", "/batchdelete", "/settings"],
        rateLimitPerMinute: 20,
      };
    case "llm":
      return {
        flags: {
          readOnly: false,
          allowRead: true,
          allowCommentOrLabel: false,
          allowWrite: true,
          blockDelete: true,
          enforceEgressAllowlist: true,
        },
        allowedHosts: ["api.openai.com", "openrouter.ai", "api.deepseek.com"],
        allowedPathPrefixes: ["/v1/chat/completions", "/api/v1/chat/completions", "/chat/completions"],
        blockedPathPatterns: ["/files", "/assistants", "/fine_tuning", "/delete"],
        rateLimitPerMinute: 15,
      };
    case "slack":
      return {
        flags: {
          readOnly: true,
          allowRead: true,
          allowCommentOrLabel: false,
          allowWrite: false,
          blockDelete: true,
          enforceEgressAllowlist: true,
        },
        allowedHosts: ["slack.com"],
        allowedPathPrefixes: ["/api/conversations.", "/api/users."],
        blockedPathPatterns: ["/api/chat.delete", "/api/admin.", "/api/files.delete"],
        rateLimitPerMinute: 20,
      };
    default:
      return {
        flags: {
          readOnly: true,
          allowRead: true,
          allowCommentOrLabel: false,
          allowWrite: false,
          blockDelete: true,
          enforceEgressAllowlist: true,
        },
        allowedHosts: ["api.example.com"],
        allowedPathPrefixes: ["/v1/"],
        blockedPathPatterns: ["/delete", "/admin"],
        rateLimitPerMinute: 20,
      };
  }
}

export function summarizePolicy(policy: CredentialPolicy): string {
  const modes: string[] = [];
  if (policy.flags.readOnly) {
    modes.push("Read-Only / No-Delete (GET-only)");
  } else {
    if (policy.flags.allowRead) modes.push("READ");
    if (policy.flags.allowCommentOrLabel) modes.push("COMMENT/LABEL");
    if (policy.flags.allowWrite) modes.push("WRITE");
    if (policy.flags.blockDelete) modes.push("NO-DELETE");
  }
  if (policy.flags.enforceEgressAllowlist) {
    modes.push(`Egress:[${policy.allowedHosts.join(",")}]`);
  }
  return modes.join(" · ");
}

function isCommentOrLabelPath(pathname: string): boolean {
  const lower = pathname.toLowerCase();
  return (
    /\/issues\/\d+\/comments$/.test(lower) ||
    /\/issues\/\d+\/labels$/.test(lower) ||
    /\/pulls\/\d+\/comments$/.test(lower)
  );
}

function normalizeAllowedHost(rawHost: string): string {
  const trimmed = rawHost.trim();
  if (!trimmed) return "";
  try {
    return new URL(`https://${trimmed}`).hostname.toLowerCase();
  } catch {
    return trimmed.toLowerCase();
  }
}

function hasDangerousPathEncoding(rawPath: string): boolean {
  // Reject encoded dots (%2e), slashes (%2f / %5c), null bytes (%00), and double-encoding (%25...)
  return /%(?:25)*(?:2e|2f|5c|00)/i.test(rawPath);
}

function normalizePathForPolicy(rawPath: string): string {
  let decoded = rawPath;
  for (let i = 0; i < 3; i++) {
    try {
      const next = decodeURIComponent(decoded);
      if (next === decoded) break;
      decoded = next;
    } catch {
      break;
    }
  }
  const segments = decoded.split("/");
  const stack: string[] = [];
  for (const seg of segments) {
    if (!seg || seg === ".") continue;
    if (seg === "..") {
      stack.pop();
    } else {
      stack.push(seg);
    }
  }
  return `/${stack.join("/")}${decoded.endsWith("/") && stack.length > 0 ? "/" : ""}`;
}

export function clearRateLimitWindow(credentialId?: string): void {
  if (credentialId) {
    rateWindowMap.delete(credentialId);
  } else {
    rateWindowMap.clear();
  }
}

export interface EvaluatePolicyOptions {
  skipRateLimit?: boolean;
  /** Only for explicit local dev/test opt-in; never overrides cloud metadata */
  allowPrivateNetwork?: boolean;
}

export function evaluatePolicy(
  credentialId: string,
  policy: CredentialPolicy,
  methodInput: HttpMethod,
  targetUrl: string,
  nowMs: number = Date.now(),
  options: EvaluatePolicyOptions = {}
): PolicyEvaluationResult {
  const method = methodInput.toUpperCase() as HttpMethod;

  let parsed: URL;
  try {
    parsed = new URL(targetUrl);
  } catch {
    return {
      allowed: false,
      reason: "Invalid target URL rejected by Policy Engine",
      ruleMatched: "URL_VALIDATION",
      method,
      host: "invalid",
      path: "/",
    };
  }

  const host = parsed.hostname.toLowerCase();
  const path = parsed.pathname;

  if (parsed.username || parsed.password) {
    return {
      allowed: false,
      reason: "Embedded URL credentials (userinfo) are rejected by Policy Engine",
      ruleMatched: "URL_USERINFO_BLOCKED",
      method,
      host,
      path,
    };
  }

  const ssrfHostCheck = checkHostnameSsrf(host);
  if (!ssrfHostCheck.allowed && (ssrfHostCheck.unconditional || !options.allowPrivateNetwork)) {
    return {
      allowed: false,
      reason: ssrfHostCheck.reason ?? `SSRF Blocked: Target host "${host}" is denied`,
      ruleMatched: ssrfHostCheck.ruleMatched ?? "SSRF_BLOCKED_HOST",
      method,
      host,
      path,
    };
  }

  if (host.endsWith(".")) {
    return {
      allowed: false,
      reason: `Trailing-dot FQDN hostname "${host}" is rejected to prevent allowlist bypass`,
      ruleMatched: "HOST_TRAILING_DOT_BLOCKED",
      method,
      host,
      path,
    };
  }

  if (hasDangerousPathEncoding(path)) {
    return {
      allowed: false,
      reason: `Encoded traversal or delimiter sequence rejected in path "${path}"`,
      ruleMatched: "PATH_ENCODING_BYPASS_BLOCKED",
      method,
      host,
      path,
    };
  }

  const normalizedPath = normalizePathForPolicy(path);

  if (parsed.protocol !== "https:") {
    return {
      allowed: false,
      reason: `Plaintext transport (${parsed.protocol}) rejected to prevent credential exposure`,
      ruleMatched: "HTTPS_REQUIRED",
      method,
      host,
      path: normalizedPath,
    };
  }

  if (policy.expiresAtMs && nowMs > policy.expiresAtMs) {
    return {
      allowed: false,
      reason: "Credential grant window has expired (TTL Expired)",
      ruleMatched: "EXPIRY_CHECK",
      method,
      host,
      path: normalizedPath,
    };
  }

  if (policy.flags.enforceEgressAllowlist) {
    const normalizedHosts = policy.allowedHosts.map(normalizeAllowedHost).filter(Boolean);
    if (!normalizedHosts.includes(host)) {
      return {
        allowed: false,
        reason: `Egress Firewall: Target host "${host}" is not in allowlist [${normalizedHosts.join(", ") || "empty"}]; token exfiltration blocked`,
        ruleMatched: "EGRESS_ALLOWLIST",
        method,
        host,
        path: normalizedPath,
      };
    }
  }

  if (policy.flags.blockDelete) {
    if (method === "DELETE") {
      return {
        allowed: false,
        reason: "Policy Blocked (No-Delete): Hard DELETE prohibition is enabled on this credential",
        ruleMatched: "BLOCK_DELETE_METHOD",
        method,
        host,
        path: normalizedPath,
      };
    }
    const lowerRawPath = path.toLowerCase();
    const lowerNormPath = normalizedPath.toLowerCase();
    const matchedDanger = policy.blockedPathPatterns.find((p) => {
      const needle = p.trim().toLowerCase();
      return needle ? lowerRawPath.includes(needle) || lowerNormPath.includes(needle) : false;
    });
    if (matchedDanger) {
      return {
        allowed: false,
        reason: `High-Risk Path Blocked: Path "${normalizedPath}" matched blocked pattern "${matchedDanger}"`,
        ruleMatched: "BLOCKED_PATH_PATTERN",
        method,
        host,
        path: normalizedPath,
      };
    }
  }

  if (policy.flags.readOnly) {
    if (method !== "GET" && method !== "HEAD") {
      return {
        allowed: false,
        reason: `Read-Only Guard: Credential permits GET/HEAD only; rejected ${method} ${path}`,
        ruleMatched: "READ_ONLY_GUARD",
        method,
        host,
        path,
      };
    }
  } else {
    if (method === "GET" || method === "HEAD") {
      if (!policy.flags.allowRead) {
        return {
          allowed: false,
          reason: "Read permission is unchecked (allowRead=false)",
          ruleMatched: "READ_PERMISSION_MISSING",
          method,
          host,
          path,
        };
      }
    } else if (method === "POST" || method === "PATCH" || method === "PUT") {
      const commentPath = isCommentOrLabelPath(path);
      if (commentPath) {
        if (!policy.flags.allowCommentOrLabel && !policy.flags.allowWrite) {
          return {
            allowed: false,
            reason: `Comment/Label permission is unchecked; rejected ${method} ${path}`,
            ruleMatched: "COMMENT_PERMISSION_MISSING",
            method,
            host,
            path,
          };
        }
      } else if (!policy.flags.allowWrite) {
        return {
          allowed: false,
          reason: `General write permission is unchecked (allowWrite=false); rejected ${method} ${path}`,
          ruleMatched: "WRITE_PERMISSION_MISSING",
          method,
          host,
          path,
        };
      }
    }
  }

  if (policy.allowedPathPrefixes.length > 0) {
    const lowerNorm = normalizedPath.toLowerCase();
    const allowed = policy.allowedPathPrefixes.some((prefix) =>
      lowerNorm.startsWith(prefix.trim().toLowerCase())
    );
    if (!allowed) {
      return {
        allowed: false,
        reason: `Scope Denied: Path "${normalizedPath}" is outside allowed prefixes [${policy.allowedPathPrefixes.join(", ")}]`,
        ruleMatched: "PATH_PREFIX_ALLOWLIST",
        method,
        host,
        path: normalizedPath,
      };
    }
  }

  if (!options.skipRateLimit) {
    const timestamps = (rateWindowMap.get(credentialId) ?? []).filter((t) => nowMs - t < 60_000);
    if (timestamps.length >= policy.rateLimitPerMinute) {
      return {
        allowed: false,
        reason: `Rate Limit Exceeded: Over ${policy.rateLimitPerMinute} proxy calls/min`,
        ruleMatched: "RATE_LIMIT",
        method,
        host,
        path,
      };
    }
    timestamps.push(nowMs);
    rateWindowMap.set(credentialId, timestamps);
  }

  return {
    allowed: true,
    ruleMatched: policy.flags.readOnly ? "PASS_READ_ONLY" : "PASS_SCOPED_POLICY",
    method,
    host,
    path,
  };
}

export function slugifyPlaceholder(name: string, service: ServiceKind): string {
  const clean = name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "");
  return `{{vault.${clean || `${service}_token`}}}`;
}
