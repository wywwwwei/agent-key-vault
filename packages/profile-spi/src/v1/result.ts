export type ExecutionOutcome =
  | "succeeded"
  | "denied"
  | "failed-before-send"
  | "failed-after-send"
  | "unknown"
  | "validated-not-sent";

export type RetryDisposition =
  | "do-not-retry"
  | "safe-to-retry"
  | "requires-manual-check";

export interface ProfileEvidence {
  effectiveProfileId: string;
  executionMode:
    | "local-vault"
    | "remote-isolated-proxy"
    | "t3-remote-unattested"
    | "t3-hardware-tee";
  attested: boolean;
  attestationIdentity?: string;
  storageProviderId?: string;
  materialProviderId?: string;
  executionProviderId?: string;
  delegationHopCount?: number;
  outcome?: ExecutionOutcome;
  sent?: boolean;
  retryDisposition?: RetryDisposition;
}

export interface ProfileExecutionResult {
  status: number;
  body: string;
  headers?: Record<string, string>;
  outcome?: ExecutionOutcome;
  sent?: boolean;
  retryDisposition?: RetryDisposition;
  evidence: ProfileEvidence;
}
