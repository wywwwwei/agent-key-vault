export interface KernelInvariantCheck {
  name: string;
  description: string;
  assertValid: (ctx: Record<string, unknown>) => void;
}

/**
 * Registry of cross-module safety invariants enforced inside the Authority Kernel.
 */
export class InvariantRegistry {
  private readonly checks = new Map<string, KernelInvariantCheck>();

  register(check: KernelInvariantCheck): void {
    this.checks.set(check.name, check);
  }

  verifyAll(ctx: Record<string, unknown>): void {
    for (const check of this.checks.values()) {
      check.assertValid(ctx);
    }
  }

  listInvariantNames(): string[] {
    return Array.from(this.checks.keys());
  }
}

export function createDefaultInvariantRegistry(): InvariantRegistry {
  const registry = new InvariantRegistry();
  registry.register({
    name: "vault-unlocked-for-execution",
    description: "Authority vault must be unlocked before issuing an execution permit.",
    assertValid: (ctx) => {
      if (ctx.requireUnlocked === true && ctx.locked === true) {
        throw new Error("Invariant violation: cannot issue execution permit while vault is locked");
      }
    },
  });
  registry.register({
    name: "dryrun-must-not-send",
    description: "Dry-run responses must assert sent === false.",
    assertValid: (ctx) => {
      if (ctx.dryRun === true && ctx.sent === true) {
        throw new Error("Invariant violation: dry-run execution cannot report sent=true");
      }
    },
  });
  registry.register({
    name: "t3-fail-closed-when-unattested",
    description: "T3 profile requires verified attestation and never falls back silently to Local.",
    assertValid: (ctx) => {
      if (ctx.profileId === "t3-cloud" && ctx.requiresAttestation === true && ctx.attested !== true) {
        throw new Error("Invariant violation: T3 profile execution blocked without verified attestation");
      }
    },
  });
  return registry;
}
