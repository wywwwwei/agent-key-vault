import type { RemoteProxyExecutor } from "../profiles/t3nAdapter";
import {
  ActorContext,
  CredentialPolicy,
  ExecutionMode,
  HttpMethod,
  ProviderLifecycleState,
  VaultError,
} from "../domain/types";

export interface ExecutionRequest {
  requestId: string;
  credentialId: string;
  credentialName: string;
  placeholder: string;
  actorContext: ActorContext;
  policySnapshot: CredentialPolicy;
  method: HttpMethod;
  url: string;
  headersWithoutSecret: Record<string, string>;
  body?: string;
  deadlineMs: number;
}

export interface ExecutionResult {
  requestId: string;
  requestedProvider: ExecutionMode;
  effectiveProvider: ExecutionMode;
  statusCode: number;
  sanitizedBody: string;
  attestationIdentity?: string;
  startedAtMs: number;
  completedAtMs: number;
}

export class ProviderUnavailableError extends VaultError {
  constructor(code: string, message: string) {
    super(code, message);
    this.name = "ProviderUnavailableError";
  }
}

export interface ExecutionProvider {
  readonly kind: ExecutionMode;
  readonly lifecycleState: ProviderLifecycleState;
  readonly attestationIdentity?: string;
  isReady(): boolean;
}

/**
 * Explicit T3 provider guard:
 * - Probe only reaches `discovered` or `connected`.
 * - Execution is strictly forbidden unless `authenticated` + `attested` + `active`
 *   with a live `RemoteProxyExecutor`. Never silently falls back to Local Vault.
 */
export function assertT3ProviderReady(params: {
  connected: boolean;
  attestationVerified: boolean;
  hasActiveSession: boolean;
  remoteExecutor?: RemoteProxyExecutor;
  did?: string;
}): { lifecycleState: ProviderLifecycleState; attestationIdentity?: string } {
  if (!params.connected) {
    throw new ProviderUnavailableError(
      "T3_NOT_CONNECTED",
      "T3 provider is not connected. Probe only discovers availability; authenticate and attest before activating T3."
    );
  }
  if (!params.hasActiveSession || !params.remoteExecutor) {
    throw new ProviderUnavailableError(
      "T3_SESSION_OR_EXECUTOR_MISSING",
      "T3 active ML-KEM session or remote executor is missing; refusing to fall back to local execution (fail-closed)."
    );
  }
  if (!params.attestationVerified) {
    throw new ProviderUnavailableError(
      "T3_ATTESTATION_REQUIRED",
      "T3 hardware quote attestation is not verified; refusing to label or execute as TEE (fail-closed)."
    );
  }
  return {
    lifecycleState: "active",
    attestationIdentity: params.did ? `t3-tee:${params.did}` : "t3-tee:verified",
  };
}
