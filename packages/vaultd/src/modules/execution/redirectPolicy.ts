import type { HttpMethod } from "@agent-key-vault/client-vaultd-api";

const SENSITIVE_AUTH_HEADERS = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
]);

export function stripCrossOriginAuthHeaders(
  headers: Record<string, string>,
  credentialHeaderName?: string
): Record<string, string> {
  const credLower = credentialHeaderName?.toLowerCase();
  const next: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    const lower = k.toLowerCase();
    if (SENSITIVE_AUTH_HEADERS.has(lower) || (credLower && lower === credLower)) {
      continue;
    }
    next[k] = v;
  }
  return next;
}

export type RedirectValidationResult =
  | { ok: true; nextUrl: URL; nextMethod: HttpMethod; nextBody?: string }
  | { ok: false; statusCode: number; ruleMatched: string; reason: string; targetUrl: string };

export function validateRedirectHop(params: {
  followRedirects: boolean;
  status: number;
  location: string | null;
  redirectCount: number;
  maxRedirects: number;
  currentUrl: URL;
  currentMethod: HttpMethod;
  currentBody?: string;
}): RedirectValidationResult | { ok: true; terminateHere: true } {
  const { followRedirects, location, currentUrl, currentMethod } = params;

  if (!followRedirects) {
    return {
      ok: false,
      statusCode: 403,
      ruleMatched: "REDIRECT_DISABLED",
      reason: `Automatic redirects are disabled (received ${params.status}${location ? ` -> ${location}` : ""})`,
      targetUrl: currentUrl.toString(),
    };
  }

  if (!location) {
    return { ok: true, terminateHere: true };
  }

  if (params.redirectCount > params.maxRedirects) {
    return {
      ok: false,
      statusCode: 403,
      ruleMatched: "MAX_REDIRECTS_EXCEEDED",
      reason: `Redirect limit exceeded (max ${params.maxRedirects} hops)`,
      targetUrl: currentUrl.toString(),
    };
  }

  let nextUrl: URL;
  try {
    nextUrl = new URL(location, currentUrl);
  } catch {
    return {
      ok: false,
      statusCode: 403,
      ruleMatched: "INVALID_REDIRECT_URL",
      reason: `Invalid redirect Location "${location}"`,
      targetUrl: currentUrl.toString(),
    };
  }

  if (currentUrl.protocol === "https:" && nextUrl.protocol !== "https:") {
    return {
      ok: false,
      statusCode: 403,
      ruleMatched: "HTTPS_DOWNGRADE_BLOCKED",
      reason: `HTTPS downgrade blocked on redirect (${currentUrl.protocol} -> ${nextUrl.protocol})`,
      targetUrl: nextUrl.toString(),
    };
  }

  const nextMethod: HttpMethod =
    params.status === 301 || params.status === 302 || params.status === 303
      ? currentMethod === "HEAD"
        ? "HEAD"
        : "GET"
      : currentMethod;
  const nextBody = nextMethod === "GET" || nextMethod === "HEAD" ? undefined : params.currentBody;

  return { ok: true, nextUrl, nextMethod, nextBody };
}
