import { lookup as dnsLookup } from "node:dns/promises";
import * as http from "node:http";
import * as https from "node:https";
import {
  DEFAULT_MAX_RESPONSE_BODY_BYTES,
  DEFAULT_REQUEST_TIMEOUT_MS,
  DnsLookupResult,
  DnsResolver,
  PinnedFetch,
  PinnedFetchRequestInit,
  ResponseTooLargeError,
} from "../domain/ssrfGuard";

/**
 * Node.js DNS resolver using OS resolver (`all: true`, `verbatim: true`).
 * Used with `resolveAndValidateDns()` to fail closed and validate every returned IP.
 */
export function createNodeDnsResolver(): DnsResolver {
  return async (hostname: string): Promise<DnsLookupResult[]> => {
    const records = await dnsLookup(hostname, { all: true, verbatim: true });
    return records.map((r) => ({
      address: r.address,
      family: r.family === 6 ? 6 : 4,
    }));
  };
}

/**
 * Node.js IP-pinned HTTP/HTTPS transport:
 * - Pins the TCP connection to the pre-validated `pinnedAddress` via custom `lookup`,
 *   preventing DNS Rebinding / TOCTOU between DNS check and socket connect.
 * - Preserves TLS SNI (`servername: parsed.hostname`) and certificate validation.
 * - Never auto-follows redirects (`3xx` is returned raw to the caller's redirect guard).
 * - Enforces request timeout and streaming response size limits.
 */
export function createNodePinnedFetch(): PinnedFetch {
  return (url: string, init: PinnedFetchRequestInit = {}): Promise<Response> => {
    return new Promise((resolve, reject) => {
      const parsed = new URL(url);
      const isHttps = parsed.protocol === "https:";
      const transport = isHttps ? https : http;
      const timeoutMs = init.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
      const maxResponseBodyBytes =
        init.maxResponseBodyBytes ?? DEFAULT_MAX_RESPONSE_BODY_BYTES;

      const headers: Record<string, string> = {};
      if (init.headers) {
        if (init.headers instanceof Headers) {
          init.headers.forEach((v, k) => {
            headers[k] = v;
          });
        } else if (Array.isArray(init.headers)) {
          for (const [k, v] of init.headers) {
            headers[k] = v;
          }
        } else {
          Object.assign(headers, init.headers as Record<string, string>);
        }
      }

      const pinned = init.pinnedAddress;
      const customLookup = pinned
        ? ((
            _hostname: string,
            options: unknown,
            callback: (err: NodeJS.ErrnoException | null, address: unknown, family?: number) => void
          ) => {
            const opts =
              typeof options === "object" && options !== null
                ? (options as { all?: boolean })
                : {};
            if (opts.all) {
              callback(null, [{ address: pinned.address, family: pinned.family }]);
            } else {
              callback(null, pinned.address, pinned.family);
            }
          })
        : undefined;

      let settled = false;
      const finishError = (err: unknown) => {
        if (settled) return;
        settled = true;
        reject(err instanceof Error ? err : new Error(String(err)));
      };

      const reqOptions: https.RequestOptions = {
        protocol: parsed.protocol,
        hostname: parsed.hostname,
        port: parsed.port ? Number(parsed.port) : isHttps ? 443 : 80,
        path: `${parsed.pathname}${parsed.search}`,
        method: (init.method ?? "GET").toUpperCase(),
        headers,
        lookup: customLookup as unknown as https.RequestOptions["lookup"],
        servername: isHttps ? parsed.hostname : undefined,
      };

      const req = transport.request(reqOptions, (res) => {
        const contentLength = res.headers["content-length"];
        if (contentLength) {
          const declared = Number(Array.isArray(contentLength) ? contentLength[0] : contentLength);
          if (Number.isFinite(declared) && declared > maxResponseBodyBytes) {
            req.destroy();
            res.destroy();
            finishError(
              new ResponseTooLargeError(
                `Response Content-Length (${declared} bytes) exceeds maximum allowed ${maxResponseBodyBytes} bytes`
              )
            );
            return;
          }
        }

        const chunks: Buffer[] = [];
        let totalBytes = 0;

        res.on("data", (chunk: Buffer) => {
          totalBytes += chunk.byteLength;
          if (totalBytes > maxResponseBodyBytes) {
            req.destroy();
            res.destroy();
            finishError(
              new ResponseTooLargeError(
                `Response body exceeded maximum allowed ${maxResponseBodyBytes} bytes`
              )
            );
            return;
          }
          chunks.push(chunk);
        });

        res.on("end", () => {
          if (settled) return;
          settled = true;
          const respHeaders = new Headers();
          for (const [k, v] of Object.entries(res.headers)) {
            if (Array.isArray(v)) {
              for (const item of v) respHeaders.append(k, item);
            } else if (typeof v === "string") {
              respHeaders.set(k, v);
            }
          }
          const bodyBuffer = Buffer.concat(chunks);
          const status = res.statusCode ?? 502;
          // Statuses like 301/302/303/307/308/204/304: Web Response constructor handles them cleanly
          const nullBodyStatus = status === 204 || status === 205 || status === 304;
          resolve(
            new Response(nullBodyStatus ? null : bodyBuffer, {
              status,
              statusText: res.statusMessage ?? "",
              headers: respHeaders,
            })
          );
        });

        res.on("error", finishError);
      });

      req.setTimeout(timeoutMs, () => {
        const timeoutErr = new Error(`Request timed out after ${timeoutMs}ms`);
        timeoutErr.name = "TimeoutError";
        req.destroy(timeoutErr);
      });

      if (init.signal) {
        if (init.signal.aborted) {
          req.destroy(new Error("Request aborted"));
          return;
        }
        init.signal.addEventListener(
          "abort",
          () => {
            req.destroy(new Error("Request aborted"));
          },
          { once: true }
        );
      }

      req.on("error", finishError);

      if (typeof init.body === "string" && init.body.length > 0) {
        req.write(init.body);
      } else if (init.body instanceof Uint8Array) {
        req.write(Buffer.from(init.body));
      }
      req.end();
    });
  };
}
