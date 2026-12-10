import { CapabilityPermitIssuer } from "./capabilityPermit";
import type { DurableAuthorityStore } from "./durableAuthorityStore";
import { IdempotencyStore } from "./idempotencyStore";
import { createDefaultInvariantRegistry, InvariantRegistry } from "./invariantRegistry";
import { UnitOfWork, type UnitOfWorkTools } from "./unitOfWork";

export interface CommandContext {
  requestId: string;
  actorId: string;
  idempotencyKey?: string;
  startedAtMs: number;
}

/**
 * Minimal Authority Kernel orchestrating single-authority commits, durable idempotency,
 * single-use ExecutionPermits, fenced MigrationLeases, and cross-module invariants.
 * Depends strictly on `DurableAuthorityStore` — never on concrete File/SQLite drivers.
 */
export class AuthorityKernel {
  readonly permits = new CapabilityPermitIssuer();
  readonly uow: UnitOfWork;
  readonly invariants: InvariantRegistry;
  readonly idempotency: IdempotencyStore;
  readonly durableStore?: DurableAuthorityStore;

  constructor(
    invariantsOrOptions:
      | InvariantRegistry
      | { invariants?: InvariantRegistry; durableStore?: DurableAuthorityStore } = {}
  ) {
    if (invariantsOrOptions instanceof InvariantRegistry) {
      this.invariants = invariantsOrOptions;
      this.durableStore = undefined;
    } else {
      this.invariants = invariantsOrOptions.invariants ?? createDefaultInvariantRegistry();
      this.durableStore = invariantsOrOptions.durableStore;
    }
    this.uow = new UnitOfWork(this.durableStore);
    this.idempotency = new IdempotencyStore(this.durableStore);
  }

  async executeCommand<T>(
    ctx: CommandContext,
    fn: (tools: UnitOfWorkTools) => Promise<T>
  ): Promise<T> {
    if (ctx.idempotencyKey) {
      const existing = await this.idempotency.getValid(ctx.idempotencyKey);
      if (existing && existing.status === "committed") {
        return existing.result as T;
      }
    }
    const result = await this.uow.run(fn, {
      commandId: ctx.idempotencyKey ?? ctx.requestId,
      actorId: ctx.actorId,
      startedAtMs: ctx.startedAtMs,
    });
    if (ctx.idempotencyKey) {
      await this.idempotency.recordCommitted({
        commandId: ctx.idempotencyKey,
        actorId: ctx.actorId,
        result,
      });
    }
    return result;
  }
}
