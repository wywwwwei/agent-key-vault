import { ClientApiError } from "./errors";
import type {
  AddSecretInput,
  EnclaveHttpRequest,
  ExecutionOutcome,
  HttpMethod,
  VaultLockStatus,
} from "./types";

const VALID_METHODS = new Set<HttpMethod>(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"]);
const VALID_OUTCOMES = new Set<ExecutionOutcome>([
  "succeeded",
  "denied",
  "failed-before-send",
  "failed-after-send",
  "unknown",
  "validated-not-sent",
]);

export function assertValidExecuteProxyRequest(raw: unknown): EnclaveHttpRequest {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new ClientApiError("CONTRACT_VALIDATION_ERROR", "ExecuteProxyRequest must be an object", 400);
  }
  const obj = raw as Record<string, unknown>;
  if (typeof obj.credentialId !== "string" || !obj.credentialId.trim()) {
    throw new ClientApiError("CONTRACT_VALIDATION_ERROR", "credentialId is required", 400);
  }
  const method = String(obj.method || "").toUpperCase() as HttpMethod;
  if (!VALID_METHODS.has(method)) {
    throw new ClientApiError("CONTRACT_VALIDATION_ERROR", `Unsupported HTTP method: ${String(obj.method)}`, 400);
  }
  if (typeof obj.url !== "string" || !obj.url.trim()) {
    throw new ClientApiError("CONTRACT_VALIDATION_ERROR", "url is required", 400);
  }
  return obj as unknown as EnclaveHttpRequest;
}

export function assertValidAddSecretInput(raw: unknown): AddSecretInput {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new ClientApiError("CONTRACT_VALIDATION_ERROR", "AddSecretInput must be an object", 400);
  }
  const obj = raw as Record<string, unknown>;
  if (typeof obj.name !== "string" || !obj.name.trim()) {
    throw new ClientApiError("CONTRACT_VALIDATION_ERROR", "Secret name is required", 400);
  }
  if (typeof obj.secretValue !== "string" || !obj.secretValue.trim()) {
    throw new ClientApiError("CONTRACT_VALIDATION_ERROR", "secretValue is required", 400);
  }
  return obj as unknown as AddSecretInput;
}

export function assertValidExecuteProxyResponse(raw: unknown): Record<string, unknown> {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new ClientApiError("CONTRACT_VALIDATION_ERROR", "ExecuteProxyResponse must be an object", 400);
  }
  const obj = raw as Record<string, unknown>;
  if (typeof obj.allowed !== "boolean" || typeof obj.statusCode !== "number") {
    throw new ClientApiError(
      "CONTRACT_VALIDATION_ERROR",
      "ExecuteProxyResponse missing boolean allowed or numeric statusCode",
      400
    );
  }
  if (obj.outcome !== undefined && !VALID_OUTCOMES.has(obj.outcome as ExecutionOutcome)) {
    throw new ClientApiError(
      "CONTRACT_VALIDATION_ERROR",
      `Unknown ExecutionOutcome enum: ${String(obj.outcome)}`,
      400
    );
  }
  return obj;
}

export function assertValidLockStatus(raw: unknown): VaultLockStatus {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new ClientApiError("CONTRACT_VALIDATION_ERROR", "VaultLockStatus must be an object", 400);
  }
  const obj = raw as Record<string, unknown>;
  if (typeof obj.initialized !== "boolean" || typeof obj.locked !== "boolean") {
    throw new ClientApiError(
      "CONTRACT_VALIDATION_ERROR",
      "VaultLockStatus missing boolean initialized/locked",
      400
    );
  }
  return obj as unknown as VaultLockStatus;
}
