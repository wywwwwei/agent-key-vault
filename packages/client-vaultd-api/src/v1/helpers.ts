import type { CredentialPolicy, ServiceKind } from "./types";

export const MIN_MASTER_PASSWORD_LENGTH = 12;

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

export function slugifyPlaceholder(name: string, service: ServiceKind): string {
  const clean = name
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "");
  return `{{vault.${clean || service || "credential"}}}`;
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
        allowedPathPrefixes: ["/repos/", "/user"],
        blockedPathPatterns: ["/delete", "/admin", "/settings", "/keys"],
        rateLimitPerMinute: 30,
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
        allowedHosts: ["slack.com", "api.slack.com"],
        allowedPathPrefixes: ["/api/conversations.", "/api/users."],
        blockedPathPatterns: ["/api/chat.delete", "/api/admin.", "/delete"],
        rateLimitPerMinute: 30,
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
        allowedHosts: ["api.openai.com", "api.anthropic.com", "api.deepseek.com"],
        allowedPathPrefixes: ["/v1/"],
        blockedPathPatterns: ["/v1/organization", "/v1/admin", "/delete"],
        rateLimitPerMinute: 20,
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
        allowedPathPrefixes: ["/gmail/v1/users/me/messages", "/v1.0/me/messages"],
        blockedPathPatterns: ["/delete", "/trash", "/send"],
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

export class ClientVaultError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "ClientVaultError";
    this.code = code;
  }
}
