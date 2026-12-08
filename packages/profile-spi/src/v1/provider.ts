import type { ProfileCapabilities, ProfileHealth } from "./capability";
import type { ProfileManifest } from "./manifest";
import type { ProfileExecutionRequest } from "./request";
import type { ProfileExecutionResult } from "./result";

export interface ProfileProvider {
  readonly manifest: ProfileManifest;
  getCapabilities(): ProfileCapabilities;
  healthCheck(): Promise<ProfileHealth>;
  execute(req: ProfileExecutionRequest): Promise<ProfileExecutionResult>;
}
