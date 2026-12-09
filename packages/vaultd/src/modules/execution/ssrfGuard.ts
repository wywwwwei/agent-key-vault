export {
  checkHostnameSsrf,
  checkIpAddressSsrf,
  checkIpv4IntSsrf,
  isIpLiteral,
  parseIpv4ToInt,
  parseIpv6ToHextets,
  type SsrfCheckResult,
} from "../../infrastructure/netAddressCheck";
export {
  DEFAULT_MAX_REDIRECTS,
  DEFAULT_MAX_REQUEST_BODY_BYTES,
  DEFAULT_MAX_RESPONSE_BODY_BYTES,
  DEFAULT_REQUEST_TIMEOUT_MS,
  ResponseTooLargeError,
  type DnsLookupResult,
  type DnsResolver,
  type PinnedFetch,
  type PinnedFetchRequestInit,
} from "../../infrastructure/networkTypes";
import { checkHostnameSsrf, checkIpAddressSsrf, parseIpv4ToInt, parseIpv6ToHextets } from "../../infrastructure/netAddressCheck";
import { ResponseTooLargeError, type DnsLookupResult, type DnsResolver } from "../../infrastructure/networkTypes";

export async function resolveAndValidateDns(
  hostname: string,
  dnsResolver: DnsResolver
): Promise<
  | { ok: true; pinnedAddress?: DnsLookupResult; allAddresses: DnsLookupResult[] }
  | { ok: false; ruleMatched: string; reason: string }
> {
  const hostCheck = checkHostnameSsrf(hostname);
  if (!hostCheck.allowed) {
    return {
      ok: false,
      ruleMatched: hostCheck.ruleMatched ?? "SSRF_BLOCKED_HOST",
      reason: hostCheck.reason ?? `SSRF Blocked: Host "${hostname}" is denied`,
    };
  }

  const cleaned = hostname.trim().replace(/^\[|\]$/g, "");
  const v4 = parseIpv4ToInt(cleaned);
  if (v4 !== null) {
    return {
      ok: true,
      pinnedAddress: { address: cleaned, family: 4 },
      allAddresses: [{ address: cleaned, family: 4 }],
    };
  }
  if (parseIpv6ToHextets(cleaned) !== null) {
    return {
      ok: true,
      pinnedAddress: { address: cleaned, family: 6 },
      allAddresses: [{ address: cleaned, family: 6 }],
    };
  }

  let resolved: DnsLookupResult[];
  try {
    resolved = await dnsResolver(hostname);
  } catch (err) {
    return {
      ok: false,
      ruleMatched: "DNS_RESOLUTION_FAILED",
      reason: `DNS Fail-Closed: Failed to resolve "${hostname}": ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  if (!Array.isArray(resolved) || resolved.length === 0) {
    return {
      ok: false,
      ruleMatched: "DNS_RESOLUTION_FAILED",
      reason: `DNS Fail-Closed: No IP addresses returned for "${hostname}"`,
    };
  }

  for (const entry of resolved) {
    const ipCheck = checkIpAddressSsrf(entry.address);
    if (!ipCheck.allowed) {
      return {
        ok: false,
        ruleMatched: ipCheck.ruleMatched ?? "SSRF_DNS_RESOLVED_PRIVATE_IP",
        reason: `DNS SSRF Blocked: "${hostname}" resolved to blocked IP ${entry.address} (${ipCheck.reason})`,
      };
    }
  }

  return {
    ok: true,
    pinnedAddress: resolved[0],
    allAddresses: resolved,
  };
}

export function getUtf8ByteLength(text: string): number {
  return new TextEncoder().encode(text).byteLength;
}

export async function readResponseTextWithLimit(
  resp: Response,
  maxBytes: number
): Promise<string> {
  const contentLengthHeader = resp.headers.get("content-length");
  if (contentLengthHeader !== null) {
    const declared = Number(contentLengthHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      try {
        await resp.body?.cancel();
      } catch {
        // ignore cancel error
      }
      throw new ResponseTooLargeError(
        `Response Content-Length (${declared} bytes) exceeds maximum allowed ${maxBytes} bytes`
      );
    }
  }

  if (!resp.body) {
    const text = await resp.text();
    const bytes = getUtf8ByteLength(text);
    if (bytes > maxBytes) {
      throw new ResponseTooLargeError(
        `Response body (${bytes} bytes) exceeds maximum allowed ${maxBytes} bytes`
      );
    }
    return text;
  }

  const reader = resp.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      total += value.byteLength;
      if (total > maxBytes) {
        try {
          await reader.cancel();
        } catch {
          // ignore cancel error
        }
        throw new ResponseTooLargeError(
          `Response body exceeded maximum allowed ${maxBytes} bytes`
        );
      }
      chunks.push(value);
    }
  }

  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(combined);
}
