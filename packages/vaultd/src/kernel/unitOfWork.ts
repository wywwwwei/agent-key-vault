import type {
  AuthorityCommandContext,
  AuthorityTransaction,
  DurableAuthorityStore,
} from "./durableAuthorityStore";

export type RollbackHook = () => Promise<void> | void;

export interface UnitOfWorkTools {
  onRollback: (hook: RollbackHook) => void;
  transaction?: AuthorityTransaction;
}

/**
 * Serializes cross-module state changes, tracks LIFO rollback hooks, and
 * optionally binds execution to a `DurableAuthorityStore` transaction (`AO-P0-01`).
 */
export class UnitOfWork {
  private queue: Promise<void> = Promise.resolve();

  constructor(private readonly durableStore?: DurableAuthorityStore) {}

  async run<T>(
    fn: (uow: UnitOfWorkTools) => Promise<T>,
    command?: AuthorityCommandContext
  ): Promise<T> {
    let out!: T;
    const next = this.queue.then(async () => {
      const rollbacks: RollbackHook[] = [];
      const tx =
        this.durableStore && command
          ? await this.durableStore.begin(command)
          : undefined;
      try {
        out = await fn({
          onRollback: (hook) => rollbacks.push(hook),
          transaction: tx,
        });
        if (tx) {
          await tx.commit();
        }
      } catch (err) {
        if (tx) {
          try {
            await tx.abort(err instanceof Error ? err.message : String(err));
          } catch {
            // ignore abort error
          }
        }
        for (let i = rollbacks.length - 1; i >= 0; i--) {
          try {
            await rollbacks[i]();
          } catch {
            // Preserve primary failure while attempting remaining rollbacks
          }
        }
        throw err;
      }
    });
    this.queue = next.catch(() => {});
    await next;
    return out;
  }
}
