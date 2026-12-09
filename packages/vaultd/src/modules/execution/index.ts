import type {
  ExecutionOutcome,
  ProfileExecutionRequest,
  ProfileExecutionResult,
  RetryDisposition,
} from "@agent-key-vault/profile-spi";
import {
  executeHttpProxy,
  type HttpProxyContext,
  type HttpProxyRequest,
  type HttpProxyResponse,
} from "../../application/httpProxyExecutor";
import type { AuthorityKernel } from "../../kernel/authorityKernel";

export type {
  ExecutionOutcome,
  HttpProxyContext,
  HttpProxyRequest,
  HttpProxyResponse,
  RetryDisposition,
};
export { executeHttpProxy };

/**
 * Execution capability owner: Permit-gated request normalization, dry-run gate,
 * SSRF/DNS pinning, response scrubbing, and structured execution outcome.
 */
export class ExecutionModule {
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
        sent: result.sent ?? result.evidence.sent,
        profileId: result.evidence.effectiveProfileId,
        requiresAttestation: result.evidence.effectiveProfileId === "t3-cloud",
        attested: result.evidence.attested,
      });
    }
    return result;
  }
}
