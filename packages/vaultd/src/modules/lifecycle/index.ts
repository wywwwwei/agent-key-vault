import type { EnclaveVault, VaultInitOptions } from "../../application/enclaveVault";
import type { VaultLockStatus } from "../../domain/types";
import type { AuthorityKernel } from "../../kernel/authorityKernel";

/**
 * Lifecycle capability owner: Init, Unlock, Lock, Idle timeout, Password/DEK rotation.
 * Automatically revokes all unconsumed ExecutionPermits upon locking.
 */
export class LifecycleModule {
  constructor(
    private readonly vault: EnclaveVault,
    private readonly kernel?: AuthorityKernel
  ) {}

  getStatus(): Promise<VaultLockStatus> {
    return this.vault.getStatus();
  }

  isLocked(): boolean {
    return this.vault.isLocked();
  }

  initialize(options?: VaultInitOptions): Promise<VaultLockStatus> {
    return this.vault.initialize(options);
  }

  unlock(password?: string): Promise<VaultLockStatus> {
    return this.vault.unlock(password);
  }

  lock(): { revokedPermits: number } {
    this.vault.lock();
    const revokedPermits = this.kernel?.permits.revokeAllForVaultLock() ?? 0;
    return { revokedPermits };
  }

  setIdleTimeoutMs(ms: number): void {
    this.vault.setIdleTimeoutMs(ms);
  }

  changeMasterPassword(oldPassword: string, newPassword: string): Promise<void> {
    return this.vault.changeMasterPassword(oldPassword, newPassword);
  }

  rotateDek(password?: string): Promise<void> {
    return this.vault.rotateDek(password);
  }
}
