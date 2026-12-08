import { bytesToBase64 } from "./crypto";

function maskKeyMaterialLocal(secret: string): string {
  if (secret.length <= 8) return "****";
  return `${secret.slice(0, 3)}...${secret.slice(-4)}`;
}

const SENSITIVE_JSON_KEYS = new Set([
  "authorization",
  "token",
  "access_token",
  "refresh_token",
  "api_key",
  "apikey",
  "secret",
  "password",
  "private_key",
  "client_secret",
  "echoedtoken",
]);

function redactJsonValue(val: unknown): unknown {
  if (Array.isArray(val)) {
    return val.map(redactJsonValue);
  }
  if (val && typeof val === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
      if (SENSITIVE_JSON_KEYS.has(k.toLowerCase()) && typeof v === "string") {
        out[k] = v.includes("REDACTED_BY_VAULT") ? v : `[REDACTED_BY_VAULT:${maskKeyMaterialLocal(v)}]`;
      } else {
        out[k] = redactJsonValue(v);
      }
    }
    return out;
  }
  return val;
}

/**
 * Defense-in-depth response scrubber: strips accidentally echoed secrets (raw,
 * JSON-escaped, URL-encoded, Base64/Base64url) before returning upstream HTTP
 * responses to the AI Planner.
 *
 * NOTE: Response scrubbing is strictly a defense-in-depth layer, NOT the core
 * security boundary (an adversarial upstream could encode or split a secret in
 * arbitrary ways). Core security relies on never exposing raw credentials to the
 * Agent and enforcing pre-unseal policy, Egress Allowlist, and SSRF guards.
 */
export function scrubResponseForAgent(
  rawText: string,
  knownPlaintextSecrets: string[]
): string {
  let scrubbed = rawText;

  for (const secret of knownPlaintextSecrets) {
    if (!secret || secret.length < 6) continue;
    const masked = maskKeyMaterialLocal(secret);
    const replacement = `[REDACTED_BY_VAULT:${masked}]`;

    const variants = new Set<string>([secret]);
    const jsonEscaped = JSON.stringify(secret).slice(1, -1);
    if (jsonEscaped && jsonEscaped.length >= 6) variants.add(jsonEscaped);
    const slashEscaped = secret.replace(/\//g, "\\/");
    if (slashEscaped && slashEscaped.length >= 6) variants.add(slashEscaped);
    const urlEncoded = encodeURIComponent(secret);
    if (urlEncoded && urlEncoded.length >= 6) variants.add(urlEncoded);
    const uriEncoded = encodeURI(secret);
    if (uriEncoded && uriEncoded.length >= 6) variants.add(uriEncoded);

    const b64 = bytesToBase64(new TextEncoder().encode(secret));
    if (b64 && b64.length >= 8) {
      variants.add(b64);
      variants.add(b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""));
    }

    for (const variant of variants) {
      if (scrubbed.includes(variant)) {
        scrubbed = scrubbed.split(variant).join(replacement);
      }
    }
  }

  scrubbed = scrubbed
    .replace(/(gh[pousr]_[A-Za-z0-9_]{12,})/g, "[REDACTED_GITHUB_TOKEN]")
    .replace(/(sk-[A-Za-z0-9_-]{16,})/g, "[REDACTED_API_KEY]")
    .replace(/(ya29\.[A-Za-z0-9_-]{20,})/g, "[REDACTED_OAUTH_TOKEN]");

  try {
    const trimmed = scrubbed.trim();
    if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
      const parsed = JSON.parse(scrubbed) as unknown;
      scrubbed = JSON.stringify(redactJsonValue(parsed));
    }
  } catch {
    // Keep text as-is if not valid JSON
  }

  return scrubbed;
}
