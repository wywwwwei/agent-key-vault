import { AsyncLocalStorage } from "node:async_hooks";
import { CapabilityPermitIssuer } from "./capabilityPermit";
import type { AuthorityTransaction, DurableAuthorityStore } from "./durableAuthorityStore";
import {
  buildScopedIdempotencyKey,
  IdempotencyConflictError,
  IdempotencyStore,
} from "./idempotencyStore";
import { createDefaultInvariantRegistry, InvariantRegistry } from "./invariantRegistry";
import { UnitOfWork, type UnitOfWorkTools } from "./unitOfWork";

export interface CommandContext {
  requestId: string;
  actorId: string;
  idempotencyKey?: string;
  requestDigest?: string;
  authorizeReplay?: () => Promise<void> | void;
  startedAtMs: number;
}

/**
 * Minimal Authority Kernel orchestrating single-authority commits, durable scoped idempotency,
 * single-use ExecutionPermits, fenced MigrationLeases, and cross-module invariants.
 * Depends strictly on `DurableAuthorityStore` — never on concrete File/SQLite drivers.
 */
export class AuthorityKernel {
  readonly permits = new CapabilityPermitIssuer();
  readonly uow: UnitOfWork;
  readonly invariants: InvariantRegistry;
  readonly idempotency: IdempotencyStore;
  readonly durableStore?: DurableAuthorityStore;
  private readonly txStorage = new AsyncLocalStorage<AuthorityTransaction | undefined>();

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

  getActiveTransaction(): AuthorityTransaction | undefined {
    return this.txStorage.getStore();
  }

  async executeCommand<T>(
    ctx: CommandContext,
    fn: (tools: UnitOfWorkTools) => Promise<T>
  ): Promise<T> {
    if (!ctx.idempotencyKey) {
      return this.uow.run(
        (tools) => this.txStorage.run(tools.transaction, () => fn(tools)),
        {
          commandId: ctx.requestId,
          actorId: ctx.actorId,
          startedAtMs: ctx.startedAtMs,
        }
      );
    }

    const scopedKey = buildScopedIdempotencyKey(ctx.actorId, ctx.idempotencyKey);
    const inFlight = this.idempotency.getInFlight(scopedKey);
    if (inFlight) {
      if (ctx.authorizeReplay) {
        await ctx.authorizeReplay();
      }
      const existing = await this.idempotency.getValid(scopedKey);
      if (
        existing?.requestDigest &&
        ctx.requestDigest &&
        existing.requestDigest !== ctx.requestDigest
      ) {
        throw new IdempotencyConflictError(
          "IDEMPOTENCY_DIGEST_MISMATCH",
          `Idempotency key "${ctx.idempotencyKey}" reused with a different request payload.`
        );
      }
      return (await inFlight) as T;
    }

    const executionPromise = (async (): Promise<T> => {
      try {
        const existing = await this.idempotency.claimPending({
          scopedKey,
          actorId: ctx.actorId,
          requestDigest: ctx.requestDigest,
          nowMs: ctx.startedAtMs,
        });

        if (existing) {
          if (ctx.authorizeReplay) {
            await ctx.authorizeReplay();
          }
          if (existing.status === "committed") {
            return existing.result as T;
          }
          if (existing.status === "pending") {
            throw new IdempotencyConflictError(
              "IDEMPOTENCY_IN_PROGRESS",
              `Command "${ctx.idempotencyKey}" is pending recovery or in progress; refusing blind replay.`
            );
          }
          throw new IdempotencyConflictError(
            existing.errorCode || "IDEMPOTENCY_FAILED",
            `Command "${ctx.idempotencyKey}" previously failed (${existing.errorCode || "UNKNOWN"}).`
          );
        }

        const result = await this.uow.run(
          async (tools) =>
            this.txStorage.run(tools.transaction, async () => {
              const out = await fn(tools);
              const entry = this.idempotency.cacheCommitted({
                scopedKey,
                actorId: ctx.actorId,
                requestDigest: ctx.requestDigest,
                result: out,
              });
              tools.transaction?.recordIdempotency({
                commandId: entry.commandId,
                actorId: entry.actorId,
                requestDigest: entry.requestDigest,
                status: entry.status,
                result: entry.result,
                expiresAtMs: entry.expiresAtMs,
              });
              return out;
            }),
          {
            commandId: scopedKey,
            actorId: ctx.actorId,
            startedAtMs: ctx.startedAtMs,
          }
        );
        return result;
      } catch (err) {
        if (!(err instanceof IdempotencyConflictError)) {
          const code =
            err && typeof err === "object" && "code" in err && typeof (err as { code: unknown }).code === "string"
              ? (err as { code: string }).code
              : "COMMAND_FAILED";
          await this.idempotency.recordFailed({
            scopedKey,
            actorId: ctx.actorId,
            requestDigest: ctx.requestDigest,
            errorCode: code,
          });
        }
        throw err;
      } finally {
        this.idempotency.clearInFlight(scopedKey);
      }
    })();

    // Register synchronously before any await so same-tick concurrent callers join this flight
    this.idempotency.setInFlight(scopedKey, executionPromise);
    return executionPromise;
  }
}
