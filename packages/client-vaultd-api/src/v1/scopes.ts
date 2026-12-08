export type TokenScope = "admin" | "agent";

export type ClientOperation =
  | "health:read"
  | "status:read"
  | "capabilities:read"
  | "proxy:execute"
  | "audit:read"
  | "audit:verify"
  | "vault:lifecycle"
  | "secrets:manage"
  | "profiles:manage"
  | "migrations:run";

export const SCOPE_PERMISSIONS: Record<TokenScope, readonly ClientOperation[]> = {
  admin: [
    "health:read",
    "status:read",
    "capabilities:read",
    "proxy:execute",
    "audit:read",
    "audit:verify",
    "vault:lifecycle",
    "secrets:manage",
    "profiles:manage",
    "migrations:run",
  ],
  agent: [
    "health:read",
    "status:read",
    "capabilities:read",
    "proxy:execute",
    "audit:read",
    "audit:verify",
  ],
};

export function hasScopePermission(scope: TokenScope, op: ClientOperation): boolean {
  return SCOPE_PERMISSIONS[scope].includes(op);
}
