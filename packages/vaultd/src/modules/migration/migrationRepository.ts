import { createMemoryStore, type KeyValueStore } from "../../infrastructure/storage";
import { VaultCorruptedError } from "../../infrastructure/errors";

export const MIGRATIONS_STORAGE_KEY = "agent_key_vault_migrations_v1";

export type MigrationStage =
  | "PLAN"
  | "DESTINATION_READY"
  | "MATERIAL_PREPARED"
  | "VERIFIED"
  | "BINDING_SWITCHED"
  | "COMPLETED"
  | "ROLLED_BACK";

export interface MigrationPlanRecord {
  migrationId: string;
  credentialId: string;
  fromProfileId: string;
  toProfileId: string;
  expectedBindingRevision: number;
  targetBindingRevision: number;
  stage: MigrationStage;
  materialRef?: string;
  error?: string;
  createdAtMs: number;
  updatedAtMs: number;
}

/**
 * Migration state owner: exclusively persists migration plans, stages,
 * and recovery state inside `AuthorityDatabase.migrationStore`.
 */
export class MigrationRepository {
  private writeQueue: Promise<void> = Promise.resolve();

  constructor(private readonly store: KeyValueStore = createMemoryStore()) {}

  async listPlans(): Promise<MigrationPlanRecord[]> {
    const raw = await this.store.getItem(MIGRATIONS_STORAGE_KEY);
    if (!raw) return [];
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      throw new VaultCorruptedError(
        `Migration store JSON corrupted: ${err instanceof Error ? err.message : String(err)}`
      );
    }
    const list = (parsed as { plans?: unknown }).plans;
    if (!Array.isArray(list)) {
      throw new VaultCorruptedError("Migration store root must contain a plans array.");
    }
    return list as MigrationPlanRecord[];
  }

  private async savePlans(plans: MigrationPlanRecord[]): Promise<void> {
    const payload = JSON.stringify({ version: 1, plans: plans.slice(-100) });
    const run = this.writeQueue.then(() => this.store.setItem(MIGRATIONS_STORAGE_KEY, payload));
    this.writeQueue = run.catch(() => {});
    await run;
  }

  async upsertPlan(plan: MigrationPlanRecord): Promise<void> {
    const plans = await this.listPlans();
    const idx = plans.findIndex((p) => p.migrationId === plan.migrationId);
    const next = [...plans];
    if (idx >= 0) {
      next[idx] = plan;
    } else {
      next.push(plan);
    }
    await this.savePlans(next);
  }
}
