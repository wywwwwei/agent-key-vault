import type { AuditLedger } from "../domain/auditLedger";
import { unsealWithAesGcm } from "../domain/crypto";
import { evaluatePolicy, RateLimitStore, summarizePolicy } from "../domain/policyEngine";
import { scrubResponseForAgent } from "../domain/responseScrubber";
import {
  DEFAULT_MAX_REDIRECTS,
  DEFAULT_MAX_REQUEST_BODY_BYTES,
  DEFAULT_MAX_RESPONSE_BODY_BYTES,
  DEFAULT_REQUEST_TIMEOUT_MS,
  DnsLookupResult,
  DnsResolver,
  getUtf8ByteLength,
  PinnedFetch,
  PinnedFetchRequestInit,
  readResponseTextWithLimit,
  resolveAndValidateDns,
  ResponseTooLargeError,
  stripCrossOriginAuthHeaders,
} from "../domain/ssrfGuard";
import type { RemoteProxyExecutor } from "../profiles/t3nAdapter";
import type { ExecutionOutcome, RetryDisposition } from "@agent-key-vault/profile-spi";
import {
  ActorContext,
  EnclaveExecutionTrace,
  ExecutionMode,
  HttpMethod,
  PolicyEvaluationResult,
  SealedSecretRecord,
  VaultCorruptedError,
} from "../domain/types";

export interface HttpProxyRequest {
  credentialId: string;
  actor: string;
  actorContext?: ActorContext;
  stepTitle: string;
  method: HttpMethod;
  url: string;
  headers?: Record<string, string>;
  body?: string;
  executionMode?: ExecutionMode;
  attestationIdentity?: string;
  fetchImpl?: typeof fetch;
  dnsResolver?: DnsResolver;
  remoteExecutor?: RemoteProxyExecutor;
  timeoutMs?: number;
  maxRequestBodyBytes?: number;
  maxResponseBodyBytes?: number;
  maxRedirects?: number;
  followRedirects?: boolean;
  dryRun?: boolean;
  sandboxResponder?: (req: {
    method: HttpMethod;
    url: string;
    headers: Record<string, string>;
    body?: string;
  }) => Promise<{ status: number; body: string }>;
}

export interface HttpProxyResponse {
  allowed: boolean;
  statusCode: number;
  sanitizedBody: string;
  denyReason?: string;
  outcome: ExecutionOutcome;
  sent: boolean;
  retryDisposition: RetryDisposition;
  trace: EnclaveExecutionTrace;
}

export interface HttpProxyContext {
  dekKey: CryptoKey;
  record: SealedSecretRecord;
  ledger: AuditLedger;
  defaultDnsResolver?: DnsResolver;
  defaultPinnedFetch?: PinnedFetch;
  rateLimitStore?: RateLimitStore;
}

export async function executeHttpProxy(
  ctx: HttpProxyContext,
  req: HttpProxyRequest
): Promise<HttpProxyResponse> {
  const { dekKey, record, ledger } = ctx;
  const startMs = Date.now();
  const executionMode = req.executionMode ?? "local-vault";
  const authenticatedActor = req.actorContext?.actorId ?? req.actor;
  const callerMetadata = req.actorContext?.callerMetadata;
  const auditActorFields = {
    actor: authenticatedActor,
    sessionId: req.actorContext?.sessionId,
    tokenId: req.actorContext?.tokenId,
    actorScope: req.actorContext?.scope,
    callerMetadata,
  };

  const plannerHeaders: Record<string, string> = {
    ...(req.headers ?? {}),
    [record.headerName]: `${record.headerPrefix}${record.placeholder}`,
  };
  const policySummary = summarizePolicy(record.policy);

  const recordDenied = async (
    statusCode: number,
    verdictEval: PolicyEvaluationResult,
    targetUrl: string,
    intentSeq?: number,
    sent = false
  ): Promise<HttpProxyResponse> => {
    const reason = verdictEval.reason ?? "Blocked by Vault Policy";
    const phase = statusCode === 504 ? "UNKNOWN" : statusCode >= 500 ? "FAILED" : "DENIED";
    const outcome: ExecutionOutcome =
      statusCode === 504
        ? "unknown"
        : statusCode >= 500
        ? sent
          ? "failed-after-send"
          : "failed-before-send"
        : "denied";
    const retryDisposition: RetryDisposition =
      statusCode === 403 || statusCode === 413
        ? "do-not-retry"
        : statusCode >= 500 && !sent
        ? "safe-to-retry"
        : "requires-manual-check";
    const audit = await ledger.append({
      executionMode,
      requestedProvider: executionMode,
      effectiveProvider: executionMode,
      attestationIdentity: req.attestationIdentity,
      phase,
      intentSeq,
      ...auditActorFields,
      credentialId: record.id,
      credentialName: record.name,
      placeholder: record.placeholder,
      method: verdictEval.method,
      targetUrl,
      egressHost: verdictEval.host,
      verdict: "DENIED",
      statusCode,
      outcome,
      sent,
      denyReason: reason,
      policySummary,
      requestPayloadForDigest: {
        method: verdictEval.method,
        url: targetUrl,
        headers: plannerHeaders,
      },
    });

    const trace: EnclaveExecutionTrace = {
      id: `trace_${startMs}_${Math.random().toString(36).slice(2, 6)}`,
      timestampMs: startMs,
      stepTitle: req.stepTitle,
      plannerPayload: {
        method: req.method,
        url: req.url,
        headers: plannerHeaders,
        bodyPreview: req.body ? req.body.slice(0, 200) : undefined,
      },
      enclaveVerdict: verdictEval,
      sanitizedOutputPreview: `[POLICY BLOCKED ${statusCode}] ${reason}`,
      statusCode,
      outcome,
      sent,
      retryDisposition,
      latencyMs: Date.now() - startMs,
      auditHash: audit.entryHash,
      auditSeq: audit.seq,
    };

    return {
      allowed: false,
      statusCode,
      sanitizedBody: "",
      denyReason: reason,
      outcome,
      sent,
      retryDisposition,
      trace,
    };
  };

  const maxRequestBodyBytes = req.maxRequestBodyBytes ?? DEFAULT_MAX_REQUEST_BODY_BYTES;
  if (req.body && getUtf8ByteLength(req.body) > maxRequestBodyBytes) {
    let host = "invalid";
    let path = "/";
    try {
      const u = new URL(req.url);
      host = u.hostname.toLowerCase();
      path = u.pathname;
    } catch {
      // ignore URL parse error
    }
    return recordDenied(
      413,
      {
        allowed: false,
        ruleMatched: "REQUEST_BODY_TOO_LARGE",
        reason: `Request body exceeds maximum allowed size of ${maxRequestBodyBytes} bytes`,
        method: req.method,
        host,
        path,
      },
      req.url
    );
  }

  const evaluation = evaluatePolicy(
    record.id,
    record.policy,
    req.method,
    req.url,
    startMs,
    { skipRateLimit: Boolean(ctx.rateLimitStore) || Boolean(req.dryRun) }
  );

  if (!evaluation.allowed) {
    return recordDenied(403, evaluation, req.url);
  }

  if (ctx.rateLimitStore && !req.dryRun) {
    const withinLimit = await ctx.rateLimitStore.consume(
      record.id,
      record.policy.rateLimitPerMinute,
      startMs
    );
    if (!withinLimit) {
      return recordDenied(
        403,
        {
          allowed: false,
          ruleMatched: "RATE_LIMIT",
          reason: `Rate Limit Exceeded: Over ${record.policy.rateLimitPerMinute} proxy calls/min`,
          method: evaluation.method,
          host: evaluation.host,
          path: evaluation.path,
        },
        req.url
      );
    }
  }

  // Fail-closed guard: T3 modes must never silently fall back to local secret unsealing
  if (
    (executionMode === "t3-hardware-tee" || executionMode === "t3-remote-unattested") &&
    !req.remoteExecutor &&
    !req.sandboxResponder
  ) {
    return recordDenied(
      503,
      {
        allowed: false,
        ruleMatched: "T3_SESSION_OR_EXECUTOR_MISSING",
        reason:
          "T3 remote session, attestation, or executor is unavailable; refusing silent fallback to local execution (fail-closed).",
        method: evaluation.method,
        host: evaluation.host,
        path: evaluation.path,
      },
      req.url
    );
  }

  // Hard Dry-Run Gate (N08 / T04 / UI-P0-02):
  // Validate policy & URL ONLY; never unseal DEK/secret, never resolve DNS, never invoke network transport.
  if (req.dryRun) {
    const dryRunIntent = await ledger.append({
      executionMode,
      requestedProvider: executionMode,
      effectiveProvider: executionMode,
      attestationIdentity: req.attestationIdentity,
      phase: "REQUEST_INTENT",
      ...auditActorFields,
      credentialId: record.id,
      credentialName: record.name,
      placeholder: record.placeholder,
      method: req.method,
      targetUrl: req.url,
      egressHost: evaluation.host,
      verdict: "ALLOWED",
      outcome: "validated-not-sent",
      sent: false,
      policySummary,
      requestPayloadForDigest: {
        method: req.method,
        url: req.url,
        headers: plannerHeaders,
        dryRun: true,
      },
    });
    const dryRunAudit = await ledger.append({
      executionMode,
      requestedProvider: executionMode,
      effectiveProvider: executionMode,
      attestationIdentity: req.attestationIdentity,
      phase: "COMPLETED",
      intentSeq: dryRunIntent.seq,
      ...auditActorFields,
      credentialId: record.id,
      credentialName: record.name,
      placeholder: record.placeholder,
      method: req.method,
      targetUrl: req.url,
      egressHost: evaluation.host,
      verdict: "ALLOWED",
      statusCode: 0,
      outcome: "validated-not-sent",
      sent: false,
      policySummary,
      requestPayloadForDigest: {
        method: req.method,
        url: req.url,
        headers: plannerHeaders,
        dryRun: true,
      },
    });
    const preview =
      "[DRY-RUN VALIDATED-NOT-SENT] Policy and URL passed; secret not unsealed and no outbound request sent.";
    return {
      allowed: true,
      statusCode: 0,
      sanitizedBody: preview,
      outcome: "validated-not-sent",
      sent: false,
      retryDisposition: "safe-to-retry",
      trace: {
        id: `trace_${startMs}_${Math.random().toString(36).slice(2, 6)}`,
        timestampMs: startMs,
        stepTitle: req.stepTitle,
        plannerPayload: {
          method: req.method,
          url: req.url,
          headers: plannerHeaders,
          bodyPreview: req.body ? req.body.slice(0, 200) : undefined,
        },
        enclaveVerdict: evaluation,
        sanitizedOutputPreview: preview,
        statusCode: 0,
        outcome: "validated-not-sent",
        sent: false,
        retryDisposition: "safe-to-retry",
        latencyMs: Date.now() - startMs,
        auditHash: dryRunAudit.entryHash,
        auditSeq: dryRunAudit.seq,
        simulatedUpstream: false,
      },
    };
  }

  // Two-phase audit: commit REQUEST_INTENT before any remote or upstream side effect
  const intentEntry = await ledger.append({
    executionMode,
    requestedProvider: executionMode,
    effectiveProvider: executionMode,
    attestationIdentity: req.attestationIdentity,
    phase: "REQUEST_INTENT",
    ...auditActorFields,
    credentialId: record.id,
    credentialName: record.name,
    placeholder: record.placeholder,
    method: req.method,
    targetUrl: req.url,
    egressHost: evaluation.host,
    verdict: "ALLOWED",
    policySummary,
    requestPayloadForDigest: {
      method: req.method,
      url: req.url,
      headers: plannerHeaders,
    },
  });

  // Remote TEE execution path: secret is NOT unsealed locally when remoteExecutor handles it
  if (req.remoteExecutor && !req.sandboxResponder) {
    await ledger.append({
      executionMode,
      requestedProvider: executionMode,
      effectiveProvider: executionMode,
      attestationIdentity: req.attestationIdentity,
      phase: "REQUEST_STARTED",
      intentSeq: intentEntry.seq,
      ...auditActorFields,
      credentialId: record.id,
      credentialName: record.name,
      placeholder: record.placeholder,
      method: req.method,
      targetUrl: req.url,
      egressHost: evaluation.host,
      verdict: "ALLOWED",
      policySummary,
      requestPayloadForDigest: {
        method: req.method,
        url: req.url,
        headers: plannerHeaders,
      },
    });

    let statusCode = 200;
    let rawResponseBody = "";
    try {
      const remoteRes = await req.remoteExecutor({
        credentialId: record.id,
        credentialName: record.name,
        placeholder: record.placeholder,
        method: req.method,
        url: req.url,
        headers: plannerHeaders,
        body: req.method !== "GET" && req.method !== "HEAD" ? req.body : undefined,
        policy: record.policy,
      });
      statusCode = remoteRes.status;
      rawResponseBody = remoteRes.body;
    } catch (err) {
      return recordDenied(
        502,
        {
          allowed: false,
          ruleMatched: "REMOTE_TEE_ERROR",
          reason: `Remote TEE execution failed: ${err instanceof Error ? err.message : String(err)}`,
          method: evaluation.method,
          host: evaluation.host,
          path: evaluation.path,
        },
        req.url,
        intentEntry.seq,
        true
      );
    }

    const sanitizedBody = scrubResponseForAgent(rawResponseBody, []);
    const audit = await ledger.append({
      executionMode,
      requestedProvider: executionMode,
      effectiveProvider: executionMode,
      attestationIdentity: req.attestationIdentity,
      phase: "COMPLETED",
      intentSeq: intentEntry.seq,
      ...auditActorFields,
      credentialId: record.id,
      credentialName: record.name,
      placeholder: record.placeholder,
      method: req.method,
      targetUrl: req.url,
      egressHost: evaluation.host,
      verdict: "ALLOWED",
      statusCode,
      outcome: "succeeded",
      sent: true,
      policySummary,
      requestPayloadForDigest: {
        method: req.method,
        url: req.url,
        headers: plannerHeaders,
      },
    });

    return {
      allowed: true,
      statusCode,
      sanitizedBody,
      outcome: "succeeded",
      sent: true,
      retryDisposition: "do-not-retry",
      trace: {
        id: `trace_${startMs}_${Math.random().toString(36).slice(2, 6)}`,
        timestampMs: startMs,
        stepTitle: req.stepTitle,
        plannerPayload: {
          method: req.method,
          url: req.url,
          headers: plannerHeaders,
          bodyPreview: req.body ? req.body.slice(0, 200) : undefined,
        },
        enclaveVerdict: evaluation,
        sanitizedOutputPreview: sanitizedBody.slice(0, 500),
        statusCode,
        outcome: "succeeded",
        sent: true,
        retryDisposition: "do-not-retry",
        latencyMs: Date.now() - startMs,
        auditHash: audit.entryHash,
        auditSeq: audit.seq,
        simulatedUpstream: false,
      },
    };
  }

  const activeDnsResolver = req.dnsResolver ?? ctx.defaultDnsResolver;
  let currentPinnedAddress: DnsLookupResult | undefined;
  if (activeDnsResolver) {
    const dnsCheck = await resolveAndValidateDns(evaluation.host, activeDnsResolver);
    if (!dnsCheck.ok) {
      return recordDenied(
        403,
        {
          allowed: false,
          ruleMatched: dnsCheck.ruleMatched,
          reason: dnsCheck.reason,
          method: evaluation.method,
          host: evaluation.host,
          path: evaluation.path,
        },
        req.url,
        intentEntry.seq,
        false
      );
    }
    currentPinnedAddress = dnsCheck.pinnedAddress;
  }

  await ledger.append({
    executionMode,
    requestedProvider: executionMode,
    effectiveProvider: executionMode,
    phase: "REQUEST_STARTED",
    intentSeq: intentEntry.seq,
    ...auditActorFields,
    credentialId: record.id,
    credentialName: record.name,
    placeholder: record.placeholder,
    method: req.method,
    targetUrl: req.url,
    egressHost: evaluation.host,
    verdict: "ALLOWED",
    policySummary,
    requestPayloadForDigest: {
      method: req.method,
      url: req.url,
      headers: plannerHeaders,
    },
  });

  // Allowed: unseal AES-GCM inside the local proxy execution path ONLY
  let plaintextSecret: string;
  try {
    plaintextSecret = await unsealWithAesGcm(dekKey, record.ciphertextB64, record.nonceB64);
  } catch {
    throw new VaultCorruptedError(
      `Failed to decrypt credential "${record.name}": ciphertext or nonce is corrupted.`
    );
  }

  const injectedHeaders: Record<string, string> = {};
  for (const [k, v] of Object.entries(plannerHeaders)) {
    injectedHeaders[k] = v.split(record.placeholder).join(plaintextSecret);
  }

  const timeoutMs = req.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
  const maxResponseBodyBytes = req.maxResponseBodyBytes ?? DEFAULT_MAX_RESPONSE_BODY_BYTES;
  const maxRedirects = req.maxRedirects ?? DEFAULT_MAX_REDIRECTS;
  const followRedirects = req.followRedirects ?? false;

  let statusCode = 200;
  let rawResponseBody = "";
  let simulatedUpstream = false;

  try {
    if (req.sandboxResponder && plaintextSecret.startsWith("demo_")) {
      simulatedUpstream = true;
      const sim = await req.sandboxResponder({
        method: req.method,
        url: req.url,
        headers: injectedHeaders,
        body: req.body,
      });
      statusCode = sim.status;
      rawResponseBody = sim.body;
    } else {
      const fetchFn: PinnedFetch =
        req.fetchImpl ?? ctx.defaultPinnedFetch ?? (globalThis.fetch as PinnedFetch);

      let currentUrl = new URL(req.url);
      let currentMethod: HttpMethod = req.method;
      let currentBody: string | undefined =
        currentMethod !== "GET" && currentMethod !== "HEAD" ? req.body : undefined;
      let currentHeaders: Record<string, string> = { ...injectedHeaders };
      let redirectCount = 0;

      while (true) {
        const controller = new AbortController();
        const timer = setTimeout(() => {
          const timeoutErr = new Error(`Request timed out after ${timeoutMs}ms`);
          timeoutErr.name = "TimeoutError";
          controller.abort(timeoutErr);
        }, timeoutMs);

        let resp: Response;
        try {
          const fetchInit: PinnedFetchRequestInit = {
            method: currentMethod,
            headers: currentHeaders,
            body: currentMethod !== "GET" && currentMethod !== "HEAD" ? currentBody : undefined,
            redirect: "manual",
            signal: controller.signal,
            pinnedAddress: currentPinnedAddress,
            timeoutMs,
            maxResponseBodyBytes,
          };
          resp = await fetchFn(currentUrl.toString(), fetchInit);
        } catch (err) {
          clearTimeout(timer);
          const isTimeout =
            controller.signal.aborted ||
            (err instanceof Error &&
              (err.name === "TimeoutError" ||
                err.name === "AbortError" ||
                err.message.toLowerCase().includes("timed out")));
          if (isTimeout) {
            return recordDenied(
              504,
              {
                allowed: false,
                ruleMatched: "REQUEST_TIMEOUT",
                reason: `Upstream request timed out after ${timeoutMs}ms`,
                method: currentMethod,
                host: currentUrl.hostname.toLowerCase(),
                path: currentUrl.pathname,
              },
              currentUrl.toString(),
              intentEntry.seq,
              true
            );
          }
          if (err instanceof ResponseTooLargeError) {
            return recordDenied(
              502,
              {
                allowed: false,
                ruleMatched: "RESPONSE_BODY_TOO_LARGE",
                reason: err.message,
                method: currentMethod,
                host: currentUrl.hostname.toLowerCase(),
                path: currentUrl.pathname,
              },
              currentUrl.toString(),
              intentEntry.seq,
              true
            );
          }
          throw err;
        } finally {
          clearTimeout(timer);
        }

        const isRedirect =
          resp.status === 301 ||
          resp.status === 302 ||
          resp.status === 303 ||
          resp.status === 307 ||
          resp.status === 308;

        if (isRedirect) {
          const location = resp.headers.get("location");
          try {
            await resp.body?.cancel();
          } catch {
            // ignore cancel error
          }

          if (!followRedirects) {
            return recordDenied(
              403,
              {
                allowed: false,
                ruleMatched: "REDIRECT_DISABLED",
                reason: `Automatic redirects are disabled (received ${resp.status}${location ? ` -> ${location}` : ""})`,
                method: currentMethod,
                host: currentUrl.hostname.toLowerCase(),
                path: currentUrl.pathname,
              },
              currentUrl.toString(),
              intentEntry.seq,
              true
            );
          }

          if (!location) {
            statusCode = resp.status;
            rawResponseBody = "";
            break;
          }

          redirectCount += 1;
          if (redirectCount > maxRedirects) {
            return recordDenied(
              403,
              {
                allowed: false,
                ruleMatched: "MAX_REDIRECTS_EXCEEDED",
                reason: `Redirect limit exceeded (max ${maxRedirects} hops)`,
                method: currentMethod,
                host: currentUrl.hostname.toLowerCase(),
                path: currentUrl.pathname,
              },
              currentUrl.toString(),
              intentEntry.seq,
              true
            );
          }

          let nextUrl: URL;
          try {
            nextUrl = new URL(location, currentUrl);
          } catch {
            return recordDenied(
              403,
              {
                allowed: false,
                ruleMatched: "INVALID_REDIRECT_URL",
                reason: `Invalid redirect Location "${location}"`,
                method: currentMethod,
                host: currentUrl.hostname.toLowerCase(),
                path: currentUrl.pathname,
              },
              currentUrl.toString(),
              intentEntry.seq,
              true
            );
          }

          if (currentUrl.protocol === "https:" && nextUrl.protocol !== "https:") {
            return recordDenied(
              403,
              {
                allowed: false,
                ruleMatched: "HTTPS_DOWNGRADE_BLOCKED",
                reason: `HTTPS downgrade blocked on redirect (${currentUrl.protocol} -> ${nextUrl.protocol})`,
                method: currentMethod,
                host: nextUrl.hostname.toLowerCase(),
                path: nextUrl.pathname,
              },
              nextUrl.toString(),
              intentEntry.seq,
              true
            );
          }

          const nextMethod: HttpMethod =
            resp.status === 301 || resp.status === 302 || resp.status === 303
              ? currentMethod === "HEAD"
                ? "HEAD"
                : "GET"
              : currentMethod;
          const nextBody =
            nextMethod === "GET" || nextMethod === "HEAD" ? undefined : currentBody;

          const hopEval = evaluatePolicy(
            record.id,
            record.policy,
            nextMethod,
            nextUrl.toString(),
            Date.now(),
            { skipRateLimit: true }
          );
          if (!hopEval.allowed) {
            return recordDenied(
              403,
              {
                ...hopEval,
                reason: `Redirect blocked (${hopEval.ruleMatched}): ${hopEval.reason}`,
              },
              nextUrl.toString(),
              intentEntry.seq,
              true
            );
          }

          if (activeDnsResolver) {
            const hopDns = await resolveAndValidateDns(
              nextUrl.hostname.toLowerCase(),
              activeDnsResolver
            );
            if (!hopDns.ok) {
              return recordDenied(
                403,
                {
                  allowed: false,
                  ruleMatched: hopDns.ruleMatched,
                  reason: `Redirect ${hopDns.reason}`,
                  method: nextMethod,
                  host: nextUrl.hostname.toLowerCase(),
                  path: nextUrl.pathname,
                },
                nextUrl.toString(),
                intentEntry.seq,
                true
              );
            }
            currentPinnedAddress = hopDns.pinnedAddress;
          }

          if (nextUrl.origin !== currentUrl.origin) {
            currentHeaders = stripCrossOriginAuthHeaders(currentHeaders, record.headerName);
          }

          currentUrl = nextUrl;
          currentMethod = nextMethod;
          currentBody = nextBody;
          continue;
        }

        statusCode = resp.status;
        try {
          rawResponseBody = await readResponseTextWithLimit(resp, maxResponseBodyBytes);
        } catch (err) {
          if (err instanceof ResponseTooLargeError) {
            return recordDenied(
              502,
              {
                allowed: false,
                ruleMatched: "RESPONSE_BODY_TOO_LARGE",
                reason: err.message,
                method: currentMethod,
                host: currentUrl.hostname.toLowerCase(),
                path: currentUrl.pathname,
              },
              currentUrl.toString(),
              intentEntry.seq,
              true
            );
          }
          throw err;
        }
        break;
      }
    }
  } catch (err) {
    return recordDenied(
      502,
      {
        allowed: false,
        ruleMatched: "UPSTREAM_NETWORK_ERROR",
        reason: err instanceof Error ? err.message : "Upstream network error",
        method: evaluation.method,
        host: evaluation.host,
        path: evaluation.path,
      },
      req.url,
      intentEntry.seq,
      true
    );
  }

  const sanitizedBody = scrubResponseForAgent(rawResponseBody, [plaintextSecret]);

  const audit = await ledger.append({
    executionMode,
    requestedProvider: executionMode,
    effectiveProvider: executionMode,
    phase: "COMPLETED",
    intentSeq: intentEntry.seq,
    ...auditActorFields,
    credentialId: record.id,
    credentialName: record.name,
    placeholder: record.placeholder,
    method: req.method,
    targetUrl: req.url,
    egressHost: evaluation.host,
    verdict: "ALLOWED",
    statusCode,
    outcome: "succeeded",
    sent: !simulatedUpstream,
    policySummary,
    requestPayloadForDigest: {
      method: req.method,
      url: req.url,
      headers: plannerHeaders,
    },
  });

  const trace: EnclaveExecutionTrace = {
    id: `trace_${startMs}_${Math.random().toString(36).slice(2, 6)}`,
    timestampMs: startMs,
    stepTitle: req.stepTitle,
    plannerPayload: {
      method: req.method,
      url: req.url,
      headers: plannerHeaders,
      bodyPreview: req.body ? req.body.slice(0, 200) : undefined,
    },
    enclaveVerdict: evaluation,
    sanitizedOutputPreview: sanitizedBody.slice(0, 500),
    statusCode,
    outcome: "succeeded",
    sent: !simulatedUpstream,
    retryDisposition: "do-not-retry",
    latencyMs: Date.now() - startMs,
    auditHash: audit.entryHash,
    auditSeq: audit.seq,
    simulatedUpstream,
  };

  return {
    allowed: true,
    statusCode,
    sanitizedBody,
    outcome: "succeeded",
    sent: !simulatedUpstream,
    retryDisposition: "do-not-retry",
    trace,
  };
}
