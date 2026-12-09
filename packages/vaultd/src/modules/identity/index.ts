import type { ActorContext } from "../../domain/types";
import {
  TokenSessionManager,
  type IssuedTokenSession,
  type RedactedTokenSession,
} from "../../domain/tokenSessions";

export type { ActorContext, IssuedTokenSession, RedactedTokenSession };
export { TokenSessionManager };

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

  get tokenManager(): TokenSessionManager {
    return this.sessions;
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
