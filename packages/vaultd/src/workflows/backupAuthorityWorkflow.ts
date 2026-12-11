import { createHash } from "node:crypto";
import type { AuthoritySnapshot } from "../kernel/durableAuthorityStore";
import { canonicalStringify } from "../infrastructure/cryptoPrimitives";
import { VaultLockedError } from "../infrastructure/errors";
import type { AuthorityDatabase } from "../infrastructure/authorityDatabase";
import { VAULT_ENVELOPE_STORAGE_KEY } from "../infrastructure/storage";
import type { DurableAuthorityStore } from "../kernel/durableAuthorityStore";
import type { LifecycleModule } from "../modules/lifecycle";

export interface EncryptedAuthorityBackupV1 {
  formatVersion: 1;
  exportedAtMs: number;
  authorityId: string;
  envelopeJson: string;
  snapshot: AuthoritySnapshot;
  integritySha256: string;
}

/**
 * Exports a versioned, encrypted backup of the Authority state (`A08`):
 * - Never includes raw KEKs, unsealed DEKs, or plaintext secrets.
 * - Verifies Vault is initialized & unlocked before sealing backup integrity hash.
 */
export async function backupAuthorityWorkflow(deps: {
  authorityId: string;
  lifecycle: LifecycleModule;
  database: AuthorityDatabase;
  durableStore: DurableAuthorityStore;
}): Promise<EncryptedAuthorityBackupV1> {
  if (deps.lifecycle.isLocked()) {
    throw new VaultLockedError("Unlock the Vault before creating an encrypted backup.");
  }
  const envelopeJson = await deps.database.envelopeStore.getItem(VAULT_ENVELOPE_STORAGE_KEY);
  if (!envelopeJson) {
    throw new Error("Cannot export backup: vault envelope does not exist.");
  }
  const snapshot = await deps.durableStore.readSnapshot();
  const body = {
    formatVersion: 1 as const,
    exportedAtMs: Date.now(),
    authorityId: deps.authorityId,
    envelopeJson,
    snapshot,
  };
  const integritySha256 = createHash("sha256")
    .update(canonicalStringify(body), "utf8")
    .digest("hex");
  return { ...body, integritySha256 };
}
