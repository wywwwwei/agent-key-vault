import type { ActorContext } from "../../infrastructure/vaultTypes";
import { SessionRepository, type TokenSessionRecord } from "./sessionRepository";
import {
  TokenSessionManager,
  type IssuedTokenSession,
  type RedactedTokenSession,
} from "./tokenSessionService";

export type { ActorContext, IssuedTokenSession, RedactedTokenSession, TokenSessionRecord };
export { SessionRepository, TokenSessionManager };

export interface BuildActorContextInput {
  session: RedactedTokenSession;
  overrideAgentId?: string;
  callerMetadata?: string;
}

/**
 * Identity capability owner: Token sessions, scopes, revocation, and authoritative ActorContext.
 * Never reads secret plaintext or modifies credential bindings.
 */
export class IdentityModule {
  constructor(private readonly sessions = new TokenSessionManager()) {}

  static createPersistent(store: ConstructorParameters<typeof SessionRepository>[0]): IdentityModule {
    return new IdentityModule(new TokenSessionManager(new SessionRepository(store)));
  }

  get tokenManager(): TokenSessionManager {
    return this.sessions;
  }

  load(): Promise<void> {
    return this.sessions.loadPersistedSessions();
  }

  flush(): Promise<void> {
    return this.sessions.flushPersistence();
  }

  authenticateBearer(headerValue?: string): RedactedTokenSession | null {
    if (!headerValue || !headerValue.startsWith("Bearer ")) return null;
    return this.sessions.authenticate(headerValue.slice("Bearer ".length).trim());
  }

  buildActorContext(input: BuildActorContextInput): ActorContext {
    const { session } = input;
    const actorId =
      session.scope === "admin"
        ? "owner:admin"
        : input.overrideAgentId || `agent:${session.label || session.sessionId}`;
    return {
      actorId,
      sessionId: session.sessionId,
      tokenId: session.sessionId,
      scope: session.scope,
      issuedAtMs: session.createdAtMs,
      expiresAtMs: session.expiresAtMs,
      callerMetadata: input.callerMetadata,
    };
  }
}
