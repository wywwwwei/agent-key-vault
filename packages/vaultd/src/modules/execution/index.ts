import type {
  ExecutionOutcome,
  ProfileExecutionRequest,
  ProfileExecutionResult,
  RetryDisposition,
} from "@agent-key-vault/profile-spi";
import type { AuthorityKernel } from "../../kernel/authorityKernel";
import { ExecutionRepository, type ExecutionRecord } from "./executionRepository";
import {
  executeHttpProxy,
  type ExecutionAuditAppendInput,
  type ExecutionAuditPort,
  type ExecutionPolicyPort,
  type HttpProxyContext,
  type HttpProxyRequest,
  type HttpProxyResponse,
  type RemoteProxyExecParams,
  type RemoteProxyExecutor,
} from "./httpExecutor";
import { stripCrossOriginAuthHeaders, validateRedirectHop } from "./redirectPolicy";
import { scrubResponseForAgent } from "./responseScrubber";
import {
  checkHostnameSsrf,
  checkIpAddressSsrf,
  getUtf8ByteLength,
  readResponseTextWithLimit,
  resolveAndValidateDns,
} from "./ssrfGuard";

export type {
  ExecutionAuditAppendInput,
  ExecutionAuditPort,
  ExecutionOutcome,
  ExecutionPolicyPort,
  ExecutionRecord,
  HttpProxyContext,
  HttpProxyRequest,
  HttpProxyResponse,
  RemoteProxyExecParams,
  RemoteProxyExecutor,
  RetryDisposition,
};
export {
  checkHostnameSsrf,
  checkIpAddressSsrf,
  executeHttpProxy,
  ExecutionRepository,
  getUtf8ByteLength,
  readResponseTextWithLimit,
  resolveAndValidateDns,
  scrubResponseForAgent,
  stripCrossOriginAuthHeaders,
  validateRedirectHop,
};

/**
 * Execution capability owner: Permit-gated request normalization, dry-run gate,
 * SSRF/DNS pinning, response scrubbing, and structured execution outcome.
 */
export class ExecutionModule {
  readonly repository = new ExecutionRepository();

  constructor(private readonly kernel?: AuthorityKernel) {}

  async executeWithPermit(params: {
    permitId?: string;
    currentBindingRevision?: number;
    run: () => Promise<ProfileExecutionResult>;
    request?: ProfileExecutionRequest;
  }): Promise<ProfileExecutionResult> {
    if (this.kernel && params.permitId !== undefined && params.currentBindingRevision !== undefined) {
      this.kernel.permits.consumeExecutionPermit(params.permitId, params.currentBindingRevision);
    }
    const result = await params.run();
    if (this.kernel) {
      this.kernel.invariants.verifyAll({
        dryRun: params.request?.dryRun,
        sent: Boolean(result.sent ?? result.evidence.sent),
        profileId: result.evidence.effectiveProfileId,
        requiresAttestation: result.evidence.effectiveProfileId === "t3-cloud",
        attested: result.evidence.attested,
      });
    }
    if (params.request?.idempotencyKey && params.request.credential.credentialId) {
      this.repository.save({
        idempotencyKey: params.request.idempotencyKey,
        requestId: params.request.requestId,
        credentialId: params.request.credential.credentialId,
        outcome: result.outcome ?? result.evidence.outcome ?? "unknown",
        statusCode: result.status,
        sent: Boolean(result.sent ?? result.evidence.sent),
        retryDisposition:
          result.retryDisposition ?? result.evidence.retryDisposition ?? "requires-manual-check",
        updatedAtMs: Date.now(),
      });
    }
    return result;
  }
}
