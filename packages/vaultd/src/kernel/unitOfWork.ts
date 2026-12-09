export type RollbackHook = () => Promise<void> | void;

/**
 * Serializes cross-module state changes and tracks LIFO rollback hooks
 * so failed workflows never leave partial state or dangling leases.
 */
export class UnitOfWork {
  private queue: Promise<void> = Promise.resolve();

  async run<T>(fn: (uow: { onRollback: (hook: RollbackHook) => void }) => Promise<T>): Promise<T> {
    let out!: T;
    const next = this.queue.then(async () => {
      const rollbacks: RollbackHook[] = [];
      try {
        out = await fn({
          onRollback: (hook) => rollbacks.push(hook),
        });
      } catch (err) {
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
