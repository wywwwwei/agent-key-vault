export const DEFAULT_REQUEST_TIMEOUT_MS = 15_000;
export const DEFAULT_MAX_REQUEST_BODY_BYTES = 1_048_576; // 1 MiB
export const DEFAULT_MAX_RESPONSE_BODY_BYTES = 2_097_152; // 2 MiB
export const DEFAULT_MAX_REDIRECTS = 5;

export interface DnsLookupResult {
  address: string;
  family: 4 | 6;
}

export type DnsResolver = (hostname: string) => Promise<DnsLookupResult[]>;

export interface PinnedFetchRequestInit extends RequestInit {
  pinnedAddress?: DnsLookupResult;
  timeoutMs?: number;
  maxResponseBodyBytes?: number;
}

export type PinnedFetch = (
  url: string,
  init?: PinnedFetchRequestInit
) => Promise<Response>;

export interface SsrfCheckResult {
  allowed: boolean;
  ruleMatched?: string;
  reason?: string;
  unconditional?: boolean;
}

const CLOUD_METADATA_HOSTNAMES = new Set([
  "metadata.google.internal",
  "metadata.goog",
  "metadata.aws.internal",
  "instance-data",
  "169.254.169.254",
  "169.254.170.2",
  "100.100.100.200",
  "fd00:ec2::254",
]);

const SENSITIVE_AUTH_HEADERS = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
]);

export function parseIpv4ToInt(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let result = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith("0")) return null;
    const octet = Number(part);
    if (octet < 0 || octet > 255) return null;
    result = ((result << 8) | octet) >>> 0;
  }
  return result;
}

function ipv4InCidr(ipInt: number, baseStr: string, prefixLen: number): boolean {
  const baseInt = parseIpv4ToInt(baseStr);
  if (baseInt === null) return false;
  const mask = prefixLen === 0 ? 0 : (0xffffffff << (32 - prefixLen)) >>> 0;
  return (ipInt & mask) === (baseInt & mask);
}

export function checkIpv4IntSsrf(ipInt: number, rawIp: string): SsrfCheckResult {
  // Unconditional cloud metadata IPs (cannot be overridden)
  if (
    ipv4InCidr(ipInt, "169.254.169.254", 32) ||
    ipv4InCidr(ipInt, "169.254.170.2", 32) ||
    ipv4InCidr(ipInt, "100.100.100.200", 32)
  ) {
    return {
      allowed: false,
      unconditional: true,
      ruleMatched: "SSRF_CLOUD_METADATA",
      reason: `SSRF Blocked: Cloud metadata IP "${rawIp}" is unconditionally denied`,
    };
  }

  if (ipv4InCidr(ipInt, "127.0.0.0", 8)) {
    return {
      allowed: false,
      ruleMatched: "SSRF_LOOPBACK_IPV4",
      reason: `SSRF Blocked: IPv4 loopback address "${rawIp}" (127.0.0.0/8) is denied by default`,
    };
  }

  if (ipv4InCidr(ipInt, "0.0.0.0", 8)) {
    return {
      allowed: false,
      ruleMatched: "SSRF_UNSPECIFIED_IPV4",
      reason: `SSRF Blocked: Unspecified IPv4 address "${rawIp}" (0.0.0.0/8) is denied`,
    };
  }

  if (
    ipv4InCidr(ipInt, "10.0.0.0", 8) ||
    ipv4InCidr(ipInt, "172.16.0.0", 12) ||
    ipv4InCidr(ipInt, "192.168.0.0", 16)
  ) {
    return {
      allowed: false,
      ruleMatched: "SSRF_RFC1918_PRIVATE",
      reason: `SSRF Blocked: RFC1918 private network address "${rawIp}" is denied by default`,
    };
  }

  if (ipv4InCidr(ipInt, "169.254.0.0", 16)) {
    return {
      allowed: false,
      ruleMatched: "SSRF_LINK_LOCAL_IPV4",
      reason: `SSRF Blocked: IPv4 link-local address "${rawIp}" (169.254.0.0/16) is denied by default`,
    };
  }

  if (ipv4InCidr(ipInt, "100.64.0.0", 10)) {
    return {
      allowed: false,
      ruleMatched: "SSRF_CGNAT_IPV4",
      reason: `SSRF Blocked: Carrier-Grade NAT address "${rawIp}" (100.64.0.0/10) is denied by default`,
    };
  }

  if (
    ipv4InCidr(ipInt, "192.0.0.0", 24) ||
    ipv4InCidr(ipInt, "192.0.2.0", 24) ||
    ipv4InCidr(ipInt, "198.18.0.0", 15) ||
    ipv4InCidr(ipInt, "198.51.100.0", 24) ||
    ipv4InCidr(ipInt, "203.0.113.0", 24) ||
    ipv4InCidr(ipInt, "224.0.0.0", 4) ||
    ipv4InCidr(ipInt, "240.0.0.0", 4)
  ) {
    return {
      allowed: false,
      ruleMatched: "SSRF_RESERVED_IPV4",
      reason: `SSRF Blocked: Reserved/multicast IPv4 address "${rawIp}" is denied`,
    };
  }

  return { allowed: true };
}

export function parseIpv6ToHextets(raw: string): number[] | null {
  let addr = raw.trim().toLowerCase();
  if (addr.startsWith("[") && addr.endsWith("]")) {
    addr = addr.slice(1, -1);
  }
  const zoneIdx = addr.indexOf("%");
  if (zoneIdx !== -1) {
    addr = addr.slice(0, zoneIdx);
  }
  if (!addr || !addr.includes(":")) return null;

  const doubleColonParts = addr.split("::");
  if (doubleColonParts.length > 2) return null;

  const parseSegmentList = (segStr: string): number[] | null => {
    if (!segStr) return [];
    const tokens = segStr.split(":");
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (tok.includes(".")) {
        // Embedded IPv4 must be the last token
        if (i !== tokens.length - 1) return null;
        const v4 = parseIpv4ToInt(tok);
        if (v4 === null) return null;
        out.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
        out.push(parseInt(tok, 16));
      }
    }
    return out;
  };

  if (doubleColonParts.length === 1) {
    const groups = parseSegmentList(addr);
    if (!groups || groups.length !== 8) return null;
    return groups;
  }

  const left = parseSegmentList(doubleColonParts[0]);
  const right = parseSegmentList(doubleColonParts[1]);
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array(missing).fill(0), ...right];
}

export function checkIpAddressSsrf(rawIp: string): SsrfCheckResult {
  const cleaned = rawIp.trim().replace(/^\[|\]$/g, "");

  const ipv4Int = parseIpv4ToInt(cleaned);
  if (ipv4Int !== null) {
    return checkIpv4IntSsrf(ipv4Int, cleaned);
  }

  const h = parseIpv6ToHextets(cleaned);
  if (!h) {
    return { allowed: true };
  }

  // AWS IPv6 IMDS: fd00:ec2::254
  if (
    h[0] === 0xfd00 &&
    h[1] === 0x0ec2 &&
    h[2] === 0 &&
    h[3] === 0 &&
    h[4] === 0 &&
    h[5] === 0 &&
    h[6] === 0 &&
    h[7] === 0x0254
  ) {
    return {
      allowed: false,
      unconditional: true,
      ruleMatched: "SSRF_CLOUD_METADATA",
      reason: `SSRF Blocked: Cloud metadata IPv6 address "${cleaned}" is unconditionally denied`,
    };
  }

  // Unspecified ::
  if (h.every((g) => g === 0)) {
    return {
      allowed: false,
      ruleMatched: "SSRF_UNSPECIFIED_IPV6",
      reason: `SSRF Blocked: IPv6 unspecified address "${cleaned}" (::) is denied`,
    };
  }

  // Loopback ::1
  if (
    h[0] === 0 &&
    h[1] === 0 &&
    h[2] === 0 &&
    h[3] === 0 &&
    h[4] === 0 &&
    h[5] === 0 &&
    h[6] === 0 &&
    h[7] === 1
  ) {
    return {
      allowed: false,
      ruleMatched: "SSRF_LOOPBACK_IPV6",
      reason: `SSRF Blocked: IPv6 loopback address "${cleaned}" (::1) is denied by default`,
    };
  }

  // IPv4-mapped ::ffff:0:0/96 or IPv4-compatible ::/96 or NAT64 64:ff9b::/96
  const isIpv4Mapped =
    h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0xffff;
  const isIpv4Compat =
    h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0;
  const isNat64 =
    h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0;

  if (isIpv4Mapped || isIpv4Compat || isNat64) {
    const embeddedV4 = ((h[6] << 16) | h[7]) >>> 0;
    const v4Check = checkIpv4IntSsrf(embeddedV4, cleaned);
    if (!v4Check.allowed) {
      return v4Check;
    }
  }

  // 6to4 2002::/16 (embedded IPv4 in h[1], h[2])
  if (h[0] === 0x2002) {
    const embeddedV4 = ((h[1] << 16) | h[2]) >>> 0;
    const v4Check = checkIpv4IntSsrf(embeddedV4, cleaned);
    if (!v4Check.allowed) {
      return v4Check;
    }
  }

  // IPv6 Link-Local fe80::/10 (0xfe80..0xfebf)
  if ((h[0] & 0xffc0) === 0xfe80) {
    return {
      allowed: false,
      ruleMatched: "SSRF_LINK_LOCAL_IPV6",
      reason: `SSRF Blocked: IPv6 link-local address "${cleaned}" (fe80::/10) is denied by default`,
    };
  }

  // IPv6 Unique Local Address (ULA) fc00::/7 (0xfc00..0xfdff)
  if ((h[0] & 0xfe00) === 0xfc00) {
    return {
      allowed: false,
      ruleMatched: "SSRF_ULA_IPV6",
      reason: `SSRF Blocked: IPv6 Unique Local Address "${cleaned}" (fc00::/7) is denied by default`,
    };
  }

  // IPv6 Multicast ff00::/8
  if ((h[0] & 0xff00) === 0xff00) {
    return {
      allowed: false,
      ruleMatched: "SSRF_RESERVED_IPV6",
      reason: `SSRF Blocked: IPv6 multicast address "${cleaned}" (ff00::/8) is denied`,
    };
  }

  return { allowed: true };
}

export function isIpLiteral(hostname: string): boolean {
  const cleaned = hostname.trim().replace(/^\[|\]$/g, "");
  return parseIpv4ToInt(cleaned) !== null || parseIpv6ToHextets(cleaned) !== null;
}

export function checkHostnameSsrf(rawHostname: string): SsrfCheckResult {
  const host = rawHostname
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/\.+$/, "");
  if (!host) {
    return {
      allowed: false,
      ruleMatched: "SSRF_INVALID_HOST",
      reason: "SSRF Blocked: Empty target hostname",
    };
  }

  if (CLOUD_METADATA_HOSTNAMES.has(host)) {
    return {
      allowed: false,
      unconditional: true,
      ruleMatched: "SSRF_CLOUD_METADATA",
      reason: `SSRF Blocked: Cloud metadata host "${host}" is unconditionally denied`,
    };
  }

  if (
    host === "localhost" ||
    host === "localhost.localdomain" ||
    host.endsWith(".localhost") ||
    host.endsWith(".internal")
  ) {
    return {
      allowed: false,
      ruleMatched: "SSRF_LOCALHOST_HOSTNAME",
      reason: `SSRF Blocked: Local/internal hostname "${host}" is denied by default`,
    };
  }

  return checkIpAddressSsrf(host);
}

export async function resolveAndValidateDns(
  hostname: string,
  dnsResolver: DnsResolver
): Promise<{ ok: true; pinnedAddress?: DnsLookupResult; allAddresses: DnsLookupResult[] } | { ok: false; ruleMatched: string; reason: string }> {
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

export class ResponseTooLargeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ResponseTooLargeError";
  }
}
