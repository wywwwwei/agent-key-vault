import type { VaultInitOptions, VaultLockStatus } from "@agent-key-vault/client-vaultd-api";
import type { EnclaveSigningIdentity } from "../../infrastructure/cryptoPrimitives";
import type { KeyValueStore } from "../../infrastructure/storage";
import type { AuthorityKernel } from "../../kernel/authorityKernel";
import { assertValidEnvelope, LifecycleRepository } from "./lifecycleRepository";
import {
  DEFAULT_IDLE_TIMEOUT_MS,
  MIN_MASTER_PASSWORD_LENGTH,
  type LifecycleMutationAuditEvent,
  VaultLifecycleService,
  type VaultLifecycleOptions,
} from "./vaultLifecycleService";

export type { LifecycleMutationAuditEvent, VaultLifecycleOptions };
export {
  assertValidEnvelope,
  DEFAULT_IDLE_TIMEOUT_MS,
  LifecycleRepository,
  MIN_MASTER_PASSWORD_LENGTH,
  VaultLifecycleService,
};

/**
 * Lifecycle capability owner: Init, Unlock, Lock, Idle timeout, Password/DEK rotation.
 * Automatically revokes all unconsumed ExecutionPermits upon locking.
 */
export class LifecycleModule {
  readonly service: VaultLifecycleService;

  constructor(service: VaultLifecycleService, private readonly kernel?: AuthorityKernel) {
    this.service = service;
  }

  static create(
    store?: KeyValueStore,
    options: VaultLifecycleOptions = {},
    kernel?: AuthorityKernel
  ): LifecycleModule {
    return new LifecycleModule(new VaultLifecycleService(store, options), kernel);
  }

  getStatus(): Promise<VaultLockStatus> {
    return this.service.getStatus();
  }

  isLocked(): boolean {
    return this.service.isLocked();
  }

  requireUnlockedDek(): CryptoKey {
    return this.service.requireUnlockedDek();
  }

  requireSigningIdentity(): Promise<EnclaveSigningIdentity> {
    return this.service.requireSigningIdentity();
  }

  initialize(options?: VaultInitOptions & { account?: string }): Promise<VaultLockStatus> {
    return this.service.initialize(options);
  }

  unlock(password?: string): Promise<VaultLockStatus> {
    return this.service.unlock(password);
  }

  lock(): { revokedPermits: number } {
    const revokedBeforeLock = this.kernel?.permits.revokeAllForVaultLock() ?? 0;
    this.service.lock();
    const revokedAfterLock = this.kernel?.permits.revokeAllForVaultLock() ?? 0;
    return { revokedPermits: revokedBeforeLock + revokedAfterLock };
  }

  setIdleTimeoutMs(ms: number): void {
    this.service.setIdleTimeoutMs(ms);
  }

  changeMasterPassword(oldPassword: string, newPassword: string): Promise<void> {
    return this.service.changeMasterPassword(oldPassword, newPassword);
  }

  rotateDek(password?: string): Promise<void> {
    return this.service.rotateDek(password);
  }
}
