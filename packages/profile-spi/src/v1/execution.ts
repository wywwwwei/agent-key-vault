import type { ProfileExecutionRequest } from "./request";
import type { ProfileExecutionResult } from "./result";

/** Outbound policy-checked execution port */
export interface ExecutionPort {
  execute(req: ProfileExecutionRequest): Promise<ProfileExecutionResult>;
}
