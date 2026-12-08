export interface ProfileEvidence {
  effectiveProfileId: string;
  executionMode:
    | "local-vault"
    | "remote-isolated-proxy"
    | "t3-remote-unattested"
    | "t3-hardware-tee";
  attested: boolean;
  attestationIdentity?: string;
  delegationHopCount?: number;
}

export interface ProfileExecutionResult {
  status: number;
  body: string;
  headers?: Record<string, string>;
  evidence: ProfileEvidence;
}
