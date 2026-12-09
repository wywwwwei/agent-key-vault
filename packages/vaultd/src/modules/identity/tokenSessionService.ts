import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import type { TokenScope } from "@agent-key-vault/client-vaultd-api";
import { SessionRepository, type TokenSessionRecord } from "./sessionRepository";

export type { TokenSessionRecord };
export type RedactedTokenSession = Omit<TokenSessionRecord, "tokenHash" | "bootstrap">;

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

function toRedacted(record: TokenSessionRecord): RedactedTokenSession {
  const { tokenHash: _h, bootstrap: _b, ...rest } = record;
  return rest;
}

/**
 * Authoritative Token / Session / Scope service for vaultd (A05).
 * Supports persistent non-bootstrap sessions across daemon restarts,
 * TTL expiration, explicit revocation, rotation, and last-used tracking.
 */
export class TokenSessionManager {
  private readonly sessions = new Map<string, TokenSessionRecord>();
  private readonly repository: SessionRepository;

  constructor(repository: SessionRepository = new SessionRepository()) {
    this.repository = repository;
  }

  async loadPersistedSessions(): Promise<void> {
    const persisted = await this.repository.loadSessions();
    for (const rec of persisted) {
      if (!this.sessions.has(rec.sessionId)) {
        this.sessions.set(rec.sessionId, rec);
      }
    }
  }

  private schedulePersist(): void {
    void this.repository.saveSessions(Array.from(this.sessions.values()));
  }

  flushPersistence(): Promise<void> {
    return this.repository.flush();
  }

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
      bootstrap: true,
    };
    this.sessions.set(sessionId, record);
    return toRedacted(record);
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
    this.schedulePersist();
    return { token, session: toRedacted(record) };
  }

  authenticate(rawToken: string, nowMs = Date.now()): RedactedTokenSession | null {
    if (!rawToken) return null;
    const candidateHash = sha256(rawToken);
    for (const record of this.sessions.values()) {
      if (!safeHexEquals(candidateHash, record.tokenHash)) continue;
      if (record.revokedAtMs !== undefined) return null;
      if (record.expiresAtMs !== undefined && nowMs > record.expiresAtMs) return null;
      record.lastUsedAtMs = nowMs;
      if (!record.bootstrap) {
        this.schedulePersist();
      }
      return toRedacted(record);
    }
    return null;
  }

  revokeSession(sessionId: string): RedactedTokenSession | null {
    const record = this.sessions.get(sessionId);
    if (!record) return null;
    if (record.revokedAtMs === undefined) {
      record.revokedAtMs = Date.now();
      this.schedulePersist();
    }
    return toRedacted(record);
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
    return Array.from(this.sessions.values()).map(toRedacted);
  }
}
