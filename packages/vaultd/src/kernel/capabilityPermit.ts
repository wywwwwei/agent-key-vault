import { randomUUID } from "node:crypto";

export interface ExecutionPermit {
  permitId: string;
  requestId: string;
  credentialId: string;
  bindingRevision: number;
  profileId: string;
  actorId: string;
  issuedAtMs: number;
  expiresAtMs: number;
  consumed: boolean;
  revoked: boolean;
}

export interface MigrationLease {
  leaseId: string;
  credentialId: string;
  fromProfileId: string;
  toProfileId: string;
  expectedBindingRevision: number;
  issuedAtMs: number;
  expiresAtMs: number;
  released: boolean;
}

/**
 * Issues single-use ExecutionPermits and fenced MigrationLeases inside the Authority Kernel.
 * Permits invalidate automatically on expiration, consumption, vault lock, or binding revision mismatch.
 */
export class CapabilityPermitIssuer {
  private readonly permits = new Map<string, ExecutionPermit>();
  private readonly leases = new Map<string, MigrationLease>();

  issueExecutionPermit(params: {
    requestId: string;
    credentialId: string;
    bindingRevision: number;
    profileId: string;
    actorId: string;
    ttlMs?: number;
  }): ExecutionPermit {
    const nowMs = Date.now();
    const permit: ExecutionPermit = {
      permitId: `perm_${randomUUID()}`,
      requestId: params.requestId,
      credentialId: params.credentialId,
      bindingRevision: params.bindingRevision,
      profileId: params.profileId,
      actorId: params.actorId,
      issuedAtMs: nowMs,
      expiresAtMs: nowMs + Math.max(1_000, params.ttlMs ?? 30_000),
      consumed: false,
      revoked: false,
    };
    this.permits.set(permit.permitId, permit);
    return { ...permit };
  }

  consumeExecutionPermit(permitId: string, currentBindingRevision: number): ExecutionPermit {
    const permit = this.permits.get(permitId);
    if (!permit) {
      throw new Error(`ExecutionPermit not found: ${permitId}`);
    }
    if (permit.revoked) {
      throw new Error(`ExecutionPermit revoked: ${permitId}`);
    }
    if (permit.consumed) {
      throw new Error(`ExecutionPermit already consumed (single-use): ${permitId}`);
    }
    if (Date.now() > permit.expiresAtMs) {
      permit.revoked = true;
      throw new Error(`ExecutionPermit expired: ${permitId}`);
    }
    if (permit.bindingRevision !== currentBindingRevision) {
      permit.revoked = true;
      throw new Error(
        `ExecutionPermit binding revision mismatch (expected ${permit.bindingRevision}, actual ${currentBindingRevision})`
      );
    }
    permit.consumed = true;
    return { ...permit };
  }

  revokeAllForVaultLock(): number {
    let count = 0;
    for (const permit of this.permits.values()) {
      if (!permit.consumed && !permit.revoked) {
        permit.revoked = true;
        count += 1;
      }
    }
    return count;
  }

  issueMigrationLease(params: {
    credentialId: string;
    fromProfileId: string;
    toProfileId: string;
    expectedBindingRevision: number;
    ttlMs?: number;
  }): MigrationLease {
    const nowMs = Date.now();
    for (const active of this.leases.values()) {
      if (!active.released && active.credentialId === params.credentialId && active.expiresAtMs > nowMs) {
        throw new Error(`Concurrent migration lease active for credential ${params.credentialId}`);
      }
    }
    const lease: MigrationLease = {
      leaseId: `lease_${randomUUID()}`,
      credentialId: params.credentialId,
      fromProfileId: params.fromProfileId,
      toProfileId: params.toProfileId,
      expectedBindingRevision: params.expectedBindingRevision,
      issuedAtMs: nowMs,
      expiresAtMs: nowMs + Math.max(5_000, params.ttlMs ?? 60_000),
      released: false,
    };
    this.leases.set(lease.leaseId, lease);
    return { ...lease };
  }

  releaseMigrationLease(leaseId: string): void {
    const lease = this.leases.get(leaseId);
    if (lease) {
      lease.released = true;
    }
  }
}
