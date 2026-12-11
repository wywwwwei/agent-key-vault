import type {
  AuditPhase,
  AuditVerdict,
  CredentialPolicy,
  EnclaveExecutionTrace,
  ExecutionMode,
  HttpMethod,
  PolicyEvaluationResult,
} from "@agent-key-vault/client-vaultd-api";
import type { ExecutionOutcome, RemoteEnvelopeV1, RetryDisposition } from "@agent-key-vault/profile-spi";
import {
  buildRemoteEnvelopeAadBytes,
  computeRemoteEnvelopeAadDigest,
  importAesKeyFromRawBytes,
  unsealWithAesGcm,
  verifyHexDigestSignature,
  zeroizeBytes,
} from "../../infrastructure/cryptoPrimitives";
import { VaultCorruptedError } from "../../infrastructure/errors";
import {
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
import type { ActorContext, SealedSecretRecord } from "../../infrastructure/vaultTypes";
import { stripCrossOriginAuthHeaders, validateRedirectHop } from "./redirectPolicy";
import { scrubResponseForAgent } from "./responseScrubber";
import { getUtf8ByteLength, readResponseTextWithLimit, resolveAndValidateDns } from "./ssrfGuard";

export interface RemoteProxyExecParams {
  credentialId: string;
  credentialName: string;
  placeholder: string;
  method: HttpMethod;
  url: string;
  headers: Record<string, string>;
  body?: string;
  policy: CredentialPolicy;
}

export type RemoteProxyExecutor = (
  req: RemoteProxyExecParams
) => Promise<{ status: number; body: string }>;

export interface ExecutionAuditAppendInput {
  executionMode: ExecutionMode;
  actor: string;
  sessionId?: string;
  tokenId?: string;
  actorScope?: "admin" | "agent";
  credentialId: string;
  credentialName: string;
  placeholder: string;
  method: string;
  targetUrl: string;
  egressHost: string;
  verdict: AuditVerdict;
  phase?: AuditPhase;
  intentSeq?: number;
  requestedProvider?: ExecutionMode;
  effectiveProvider?: ExecutionMode;
  attestationIdentity?: string;
  callerMetadata?: string;
  statusCode?: number;
  outcome?: ExecutionOutcome;
  sent?: boolean;
  denyReason?: string;
  policySummary: string;
  requestPayloadForDigest: unknown;
  timestampMs?: number;
}

export interface ExecutionAuditPort {
  append(params: ExecutionAuditAppendInput): Promise<{ seq: number; entryHash: string }>;
}

export interface ExecutionPolicyPort {
  evaluate(
    credentialId: string,
    policy: CredentialPolicy,
    method: HttpMethod,
    targetUrl: string,
    nowMs?: number,
    options?: { skipRateLimit?: boolean; allowPrivateNetwork?: boolean }
  ): PolicyEvaluationResult;
  summarize(policy: CredentialPolicy): string;
  consumeRateLimit?(
    credentialId: string,
    limitPerMinute: number,
    nowMs?: number
  ): Promise<boolean>;
}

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
  audit: ExecutionAuditPort;
  policy: ExecutionPolicyPort;
  defaultDnsResolver?: DnsResolver;
  defaultPinnedFetch?: PinnedFetch;
  resolveRemoteEnvelope?: (
    storageRef: NonNullable<SealedSecretRecord["credentialBinding"]>["storageRef"]
  ) => Promise<{ envelope: RemoteEnvelopeV1; verifyPublicKeyJwk?: JsonWebKey } | null>;
}

export async function executeHttpProxy(
  ctx: HttpProxyContext,
  req: HttpProxyRequest
): Promise<HttpProxyResponse> {
  const { dekKey, record, audit: ledger, policy: policyPort } = ctx;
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

  const protectedHeaderName = record.headerName.toLowerCase();
  const conflictingHeaderKey = Object.keys(req.headers ?? {}).find(
    (k) => k.trim().toLowerCase() === protectedHeaderName
  );
  const sanitizedReqHeaders = Object.fromEntries(
    Object.entries(req.headers ?? {}).filter(([k]) => k.trim().toLowerCase() !== protectedHeaderName)
  );
  const plannerHeaders: Record<string, string> = {
    ...sanitizedReqHeaders,
    [record.headerName]: `${record.headerPrefix}${record.placeholder}`,
  };
  const policySummary = policyPort.summarize(record.policy);

  const recordDenied = async (
    statusCode: number,
    verdictEval: PolicyEvaluationResult,
    targetUrl: string,
    intentSeq?: number,
    sent = false
  ): Promise<HttpProxyResponse> => {
    const reason = verdictEval.reason ?? "Blocked by Vault Policy";
    const phase: AuditPhase =
      statusCode === 504 ? "UNKNOWN" : statusCode >= 500 ? "FAILED" : "DENIED";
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

  if (conflictingHeaderKey) {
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
      403,
      {
        allowed: false,
        ruleMatched: "PROTECTED_HEADER_OVERRIDE",
        reason: `PROTECTED_HEADER_OVERRIDE: client cannot supply protected header "${record.headerName}"`,
        method: req.method,
        host,
        path,
      },
      req.url
    );
  }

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

  const evaluation = policyPort.evaluate(
    record.id,
    record.policy,
    req.method,
    req.url,
    startMs,
    { skipRateLimit: Boolean(policyPort.consumeRateLimit) || Boolean(req.dryRun) }
  );

  if (!evaluation.allowed) {
    return recordDenied(403, evaluation, req.url);
  }

  if (policyPort.consumeRateLimit && !req.dryRun) {
    const withinLimit = await policyPort.consumeRateLimit(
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

  // Hard Dry-Run Gate (N08 / T04): validate policy & URL only; never unseal, resolve DNS, or send.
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

  // F09: Resolve, verify, and unseal credential material BEFORE writing REQUEST_STARTED
  // so any missing/tampered/corrupted material produces a single failed-before-send (sent=false) terminal.
  let plaintextSecret: string;
  try {
    const storageRef = record.credentialBinding?.storageRef;
    if (storageRef?.providerId === "remote-storage" && ctx.resolveRemoteEnvelope) {
      const resolved = await ctx.resolveRemoteEnvelope(storageRef);
      if (!resolved) {
        throw new VaultCorruptedError(
          `Remote envelope missing for credential "${record.id}" (objectId=${storageRef.objectId}); refusing local fallback.`
        );
      }
      const { envelope, verifyPublicKeyJwk } = resolved;
      if (
        envelope.formatVersion !== 1 ||
        envelope.algorithm !== "AES-256-GCM" ||
        envelope.storeId !== storageRef.storeId ||
        envelope.objectId !== storageRef.objectId ||
        envelope.version !== storageRef.version ||
        envelope.etag !== storageRef.etag
      ) {
        throw new VaultCorruptedError(
          `Remote envelope metadata mismatch for "${record.id}" (version/storeId/objectId/etag); failing closed.`
        );
      }
      const expectedAadDigest = await computeRemoteEnvelopeAadDigest({
        credentialId: record.id,
        version: envelope.version,
        storeId: envelope.storeId,
        objectId: envelope.objectId,
      });
      if (envelope.aadDigest !== expectedAadDigest) {
        throw new VaultCorruptedError(
          `Remote envelope AAD digest mismatch for "${record.id}"; possible cross-credential or store swap.`
        );
      }
      if (verifyPublicKeyJwk) {
        const sigOk = await verifyHexDigestSignature(
          verifyPublicKeyJwk,
          envelope.aadDigest,
          envelope.manifestSignature
        );
        if (!sigOk) {
          throw new VaultCorruptedError(
            `Remote envelope manifest signature verification failed for "${record.id}".`
          );
        }
      }
      const aadBytes = buildRemoteEnvelopeAadBytes({
        credentialId: record.id,
        version: envelope.version,
        storeId: envelope.storeId,
        objectId: envelope.objectId,
      });
      if (envelope.wrappedDek && envelope.wrappedDek.nonceB64 !== "bound") {
        let credDekBytes: Uint8Array | null = null;
        try {
          const credDekB64 = await unsealWithAesGcm(
            dekKey,
            envelope.wrappedDek.ciphertextB64,
            envelope.wrappedDek.nonceB64
          );
          credDekBytes = new Uint8Array(Buffer.from(credDekB64, "base64"));
          const credDekKey = await importAesKeyFromRawBytes(credDekBytes);
          plaintextSecret = await unsealWithAesGcm(
            credDekKey,
            envelope.ciphertextB64,
            envelope.nonceB64,
            aadBytes
          );
        } finally {
          zeroizeBytes(credDekBytes);
        }
      } else {
        plaintextSecret = await unsealWithAesGcm(
          dekKey,
          envelope.ciphertextB64,
          envelope.nonceB64,
          aadBytes
        );
      }
    } else {
      plaintextSecret = await unsealWithAesGcm(dekKey, record.ciphertextB64, record.nonceB64);
    }
  } catch (err) {
    return recordDenied(
      502,
      {
        allowed: false,
        ruleMatched: "MATERIAL_UNAVAILABLE",
        reason: err instanceof Error ? err.message : String(err),
        method: evaluation.method,
        host: evaluation.host,
        path: evaluation.path,
      },
      req.url,
      intentEntry.seq,
      false
    );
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

          redirectCount += 1;
          const hopDecision = validateRedirectHop({
            followRedirects,
            status: resp.status,
            location,
            redirectCount,
            maxRedirects,
            currentUrl,
            currentMethod,
            currentBody,
          });
          if (!hopDecision.ok) {
            return recordDenied(
              hopDecision.statusCode,
              {
                allowed: false,
                ruleMatched: hopDecision.ruleMatched,
                reason: hopDecision.reason,
                method: currentMethod,
                host: currentUrl.hostname.toLowerCase(),
                path: currentUrl.pathname,
              },
              hopDecision.targetUrl,
              intentEntry.seq,
              true
            );
          }
          if ("terminateHere" in hopDecision) {
            statusCode = resp.status;
            rawResponseBody = "";
            break;
          }

          const hopEval = policyPort.evaluate(
            record.id,
            record.policy,
            hopDecision.nextMethod,
            hopDecision.nextUrl.toString(),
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
              hopDecision.nextUrl.toString(),
              intentEntry.seq,
              true
            );
          }

          if (activeDnsResolver) {
            const hopDns = await resolveAndValidateDns(
              hopDecision.nextUrl.hostname.toLowerCase(),
              activeDnsResolver
            );
            if (!hopDns.ok) {
              return recordDenied(
                403,
                {
                  allowed: false,
                  ruleMatched: hopDns.ruleMatched,
                  reason: `Redirect ${hopDns.reason}`,
                  method: hopDecision.nextMethod,
                  host: hopDecision.nextUrl.hostname.toLowerCase(),
                  path: hopDecision.nextUrl.pathname,
                },
                hopDecision.nextUrl.toString(),
                intentEntry.seq,
                true
              );
            }
            currentPinnedAddress = hopDns.pinnedAddress;
          }

          if (hopDecision.nextUrl.origin !== currentUrl.origin) {
            currentHeaders = stripCrossOriginAuthHeaders(currentHeaders, record.headerName);
          }

          currentUrl = hopDecision.nextUrl;
          currentMethod = hopDecision.nextMethod;
          currentBody = hopDecision.nextBody;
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
