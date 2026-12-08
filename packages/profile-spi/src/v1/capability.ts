import type { ProfileLifecycleState } from "./manifest";

export interface ProfileCapabilities {
  supportsExecuteProxy: boolean;
  supportsMigration: boolean;
  supportsAttestation: boolean;
}

export interface ProfileHealth {
  profileId: string;
  lifecycleState: ProfileLifecycleState;
  ready: boolean;
  attested: boolean;
  reason?: string;
  checkedAtMs: number;
}
