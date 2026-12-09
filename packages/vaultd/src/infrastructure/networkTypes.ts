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

export class ResponseTooLargeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ResponseTooLargeError";
  }
}
