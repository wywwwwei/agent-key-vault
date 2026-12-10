import type { ProfileExecutionRequest, ProfileExecutionResult } from "@agent-key-vault/profile-spi";
import { VaultLockedError } from "../infrastructure/errors";
import type { AuthorityKernel } from "../kernel/authorityKernel";
import type { CredentialsModule } from "../modules/credentials";
import type { ExecutionModule } from "../modules/execution";
import type { LifecycleModule } from "../modules/lifecycle";
import type { ProfilesModule } from "../modules/profiles";

export interface ExecuteCredentialWorkflowDeps {
  kernel: AuthorityKernel;
  lifecycle: LifecycleModule;
  credentials: CredentialsModule;
  profiles: ProfilesModule;
  execution: ExecutionModule;
}

export interface ExecuteCredentialWorkflowInput {
  requestId: string;
  idempotencyKey?: string;
  credentialId: string;
  method: ProfileExecutionRequest["method"];
  url: string;
  headers?: Record<string, string>;
  body?: string;
  timeoutMs?: number;
  dryRun?: boolean;
  actorContext?: ProfileExecutionRequest["actorContext"];
  delegation?: ProfileExecutionRequest["delegation"];
}

/**
 * Cross-module workflow orchestrating outbound credential execution:
 * Lifecycle -> Credentials -> Kernel Permit & Invariants -> Profiles -> Execution (single-use Permit consumption).
 */
export async function executeCredentialWorkflow(
  deps: ExecuteCredentialWorkflowDeps,
  input: ExecuteCredentialWorkflowInput
): Promise<ProfileExecutionResult> {
  return deps.kernel.executeCommand(
    {
      requestId: input.requestId,
      actorId: input.actorContext?.actorId ?? "system",
      idempotencyKey: input.idempotencyKey,
      startedAtMs: Date.now(),
    },
    async () => {
      if (deps.lifecycle.isLocked()) {
        throw new VaultLockedError("Authority Vault is locked; execution denied.");
      }

      const descriptor = await deps.credentials.getExecutionDescriptor(input.credentialId);
      const profileId = descriptor.credentialBinding?.profileId || "local-vault";
      const bindingRevision = descriptor.credentialBinding?.bindingRevision ?? 1;

      const permit = deps.kernel.permits.issueExecutionPermit({
        requestId: input.requestId,
        credentialId: descriptor.id,
        bindingRevision,
        profileId,
        actorId: input.actorContext?.actorId ?? "system",
      });

      const spiRequest: ProfileExecutionRequest = {
        requestId: input.requestId,
        idempotencyKey: input.idempotencyKey,
        credential: {
          credentialId: descriptor.id,
          placeholder: descriptor.placeholder,
          headerName: descriptor.headerName,
          headerPrefix: descriptor.headerPrefix,
          storageRef: descriptor.credentialBinding?.storageRef,
          materialRef: descriptor.credentialBinding?.materialRef,
          executionRef: descriptor.credentialBinding?.executionRef,
        },
        method: input.method,
        url: input.url,
        headers: input.headers,
        body: input.body,
        timeoutMs: input.timeoutMs,
        dryRun: input.dryRun,
        actorContext: input.actorContext,
        delegation: input.delegation,
      };

      return deps.execution.executeWithPermit({
        permitId: permit.permitId,
        currentBindingRevision: bindingRevision,
        request: spiRequest,
        run: () => deps.profiles.executeForCredential(descriptor, spiRequest),
      });
    }
  );
}
