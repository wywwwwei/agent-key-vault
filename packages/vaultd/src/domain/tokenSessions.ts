import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import type { TokenScope } from "@agent-key-vault/client-vaultd-api";

export interface TokenSessionRecord {
  sessionId: string;
  label: string;
  scope: TokenScope;
  tokenHash: string;
  createdAtMs: number;
  expiresAtMs?: number;
  revokedAtMs?: number;
  lastUsedAtMs?: number;
}

export type RedactedTokenSession = Omit<TokenSessionRecord, "tokenHash">;

export interface IssuedTokenSession {
  token: string;
  session: RedactedTokenSession;
}

function sha256(input: string): string {
  return createHash("sha256").update(input, "utf8").digest("hex");
}

function safeHexEquals(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

/**
 * Authoritative Token / Session / Scope manager for vaultd (AR-P1-02).
 * Supports issuance, TTL expiration, explicit revocation, rotation, and last-used tracking.
 */
export class TokenSessionManager {
  private readonly sessions = new Map<string, TokenSessionRecord>();

  registerBootstrapToken(params: {
    token: string;
    scope: TokenScope;
    label: string;
    expiresAtMs?: number;
  }): RedactedTokenSession {
    const nowMs = Date.now();
    const sessionId = `sess_${params.scope}_bootstrap_${nowMs.toString(36)}_${randomBytes(3).toString("hex")}`;
    const record: TokenSessionRecord = {
      sessionId,
      label: params.label,
      scope: params.scope,
      tokenHash: sha256(params.token),
      createdAtMs: nowMs,
      expiresAtMs: params.expiresAtMs,
    };
    this.sessions.set(sessionId, record);
    const { tokenHash: _h, ...redacted } = record;
    return redacted;
  }

  issueSession(params: {
    scope: TokenScope;
    label?: string;
    ttlMs?: number;
  }): IssuedTokenSession {
    const nowMs = Date.now();
    const token = `${params.scope === "admin" ? "adm" : "agt"}_${randomBytes(24).toString("base64url")}`;
    const sessionId = `sess_${params.scope}_${nowMs.toString(36)}_${randomBytes(4).toString("hex")}`;
    const record: TokenSessionRecord = {
      sessionId,
      label: params.label?.trim() || `${params.scope}-token`,
      scope: params.scope,
      tokenHash: sha256(token),
      createdAtMs: nowMs,
      expiresAtMs:
        typeof params.ttlMs === "number" && params.ttlMs > 0
          ? nowMs + params.ttlMs
          : undefined,
    };
    this.sessions.set(sessionId, record);
    const { tokenHash: _h, ...session } = record;
    return { token, session };
  }

  authenticate(rawToken: string, nowMs = Date.now()): RedactedTokenSession | null {
    if (!rawToken) return null;
    const candidateHash = sha256(rawToken);
    for (const record of this.sessions.values()) {
      if (!safeHexEquals(candidateHash, record.tokenHash)) continue;
      if (record.revokedAtMs !== undefined) return null;
      if (record.expiresAtMs !== undefined && nowMs > record.expiresAtMs) return null;
      record.lastUsedAtMs = nowMs;
      const { tokenHash: _h, ...session } = record;
      return session;
    }
    return null;
  }

  revokeSession(sessionId: string): RedactedTokenSession | null {
    const record = this.sessions.get(sessionId);
    if (!record) return null;
    if (record.revokedAtMs === undefined) {
      record.revokedAtMs = Date.now();
    }
    const { tokenHash: _h, ...session } = record;
    return session;
  }

  rotateSession(sessionId: string, ttlMs?: number): IssuedTokenSession | null {
    const old = this.sessions.get(sessionId);
    if (!old) return null;
    this.revokeSession(sessionId);
    return this.issueSession({
      scope: old.scope,
      label: old.label,
      ttlMs:
        ttlMs ??
        (old.expiresAtMs !== undefined
          ? Math.max(1000, old.expiresAtMs - old.createdAtMs)
          : undefined),
    });
  }

  listSessions(): RedactedTokenSession[] {
    return Array.from(this.sessions.values()).map(({ tokenHash: _h, ...rest }) => rest);
  }
}
