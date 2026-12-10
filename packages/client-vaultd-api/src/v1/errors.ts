export type ClientApiErrorCode =
  | "DAEMON_UNAUTHORIZED"
  | "ADMIN_ROLE_REQUIRED"
  | "VAULT_LOCKED"
  | "INVALID_MASTER_PASSWORD"
  | "VAULT_VERSION_CONFLICT"
  | "VAULT_CORRUPTED"
  | "PROFILE_UNAVAILABLE"
  | "DELEGATION_LOOP_DETECTED"
  | "DELEGATION_HOP_LIMIT"
  | "POLICY_DENIED"
  | "BAD_REQUEST"
  | "CONTRACT_VALIDATION_ERROR"
  | "NOT_FOUND"
  | "DAEMON_ERROR";

export class ClientApiError extends Error {
  readonly code: ClientApiErrorCode;
  readonly statusCode: number;
  readonly requestId?: string;

  constructor(
    code: ClientApiErrorCode,
    message: string,
    statusCode = 400,
    requestId?: string
  ) {
    super(message);
    this.name = "ClientApiError";
    this.code = code;
    this.statusCode = statusCode;
    this.requestId = requestId;
  }
}
