import { CapabilityPermitIssuer } from "./capabilityPermit";
import { createDefaultInvariantRegistry, InvariantRegistry } from "./invariantRegistry";
import { UnitOfWork, type RollbackHook } from "./unitOfWork";

export interface CommandContext {
  requestId: string;
  actorId: string;
  idempotencyKey?: string;
  startedAtMs: number;
}

/**
 * Minimal Authority Kernel orchestrating single-authority commits, idempotency,
 * single-use ExecutionPermits, fenced MigrationLeases, and cross-module invariants.
 * Contains NO HTTP/UI/SDK/credential business logic.
 */
export class AuthorityKernel {
  readonly permits = new CapabilityPermitIssuer();
  readonly uow = new UnitOfWork();
  readonly invariants: InvariantRegistry;
  private readonly idempotencyCache = new Map<string, { expiresAtMs: number; result: unknown }>();

  constructor(invariants = createDefaultInvariantRegistry()) {
    this.invariants = invariants;
  }

  async executeCommand<T>(
    ctx: CommandContext,
    fn: (tools: { onRollback: (hook: RollbackHook) => void }) => Promise<T>
  ): Promise<T> {
    if (ctx.idempotencyKey) {
      const existing = this.idempotencyCache.get(ctx.idempotencyKey);
      if (existing && existing.expiresAtMs > Date.now()) {
        return existing.result as T;
      }
    }
    const result = await this.uow.run(fn);
    if (ctx.idempotencyKey) {
      this.idempotencyCache.set(ctx.idempotencyKey, {
        expiresAtMs: Date.now() + 5 * 60_000,
        result,
      });
    }
    return result;
  }
}
