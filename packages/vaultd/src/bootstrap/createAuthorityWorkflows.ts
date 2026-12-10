import type { AuthorityKernel } from "../kernel/authorityKernel";
import type { ProfilesModule } from "../modules/profiles";
import {
  executeCredentialWorkflow,
  type ExecuteCredentialWorkflowInput,
  lockAuthorityWorkflow,
  migrateCredentialWorkflow,
} from "../workflows";
import type { CapabilityModulesBundle } from "./createCapabilityModules";

export interface AuthorityWorkflowsBundle {
  executeCredential: (input: ExecuteCredentialWorkflowInput) => ReturnType<typeof executeCredentialWorkflow>;
  migrateCredential: (params: {
    requestId: string;
    credentialId: string;
    targetProfileId: string;
    actor?: string;
  }) => ReturnType<typeof migrateCredentialWorkflow>;
  lockAuthority: (actor?: string) => ReturnType<typeof lockAuthorityWorkflow>;
}

export function createAuthorityWorkflows(params: {
  kernel: AuthorityKernel;
  modules: CapabilityModulesBundle;
  profiles: ProfilesModule;
}): AuthorityWorkflowsBundle {
  const { kernel, modules, profiles } = params;
  return {
    executeCredential: (input) =>
      executeCredentialWorkflow(
        {
          kernel,
          lifecycle: modules.lifecycle,
          credentials: modules.credentials,
          profiles,
          execution: modules.execution,
        },
        input
      ),
    migrateCredential: (migParams) =>
      migrateCredentialWorkflow(
        {
          kernel,
          lifecycle: modules.lifecycle,
          credentials: modules.credentials,
          profiles,
          migration: modules.migration,
          audit: modules.audit,
        },
        migParams
      ),
    lockAuthority: (actor) =>
      lockAuthorityWorkflow({
        lifecycle: modules.lifecycle,
        audit: modules.audit,
        actor,
      }),
  };
}
