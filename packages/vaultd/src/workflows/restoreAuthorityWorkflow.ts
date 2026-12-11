import { createHash } from "node:crypto";
import { canonicalStringify } from "../infrastructure/cryptoPrimitives";
import { VaultCorruptedError } from "../infrastructure/errors";
import type { AuthorityDatabase } from "../infrastructure/authorityDatabase";
import { VAULT_ENVELOPE_STORAGE_KEY } from "../infrastructure/storage";
import type { VaultEnvelopeV2 } from "../infrastructure/vaultTypes";
import type { EncryptedAuthorityBackupV1 } from "./backupAuthorityWorkflow";

/**
 * Restores a versioned, encrypted Authority backup (`A08`):
 * - Validates `formatVersion === 1`, SHA-256 `integritySha256`, and encrypted envelope structure
 *   BEFORE committing to the target `AuthorityDatabase`.
 */
export async function restoreAuthorityWorkflow(deps: {
  backup: EncryptedAuthorityBackupV1;
  targetDatabase: AuthorityDatabase;
}): Promise<{ restoredSecrets: number; snapshotRevision: number }> {
  const { backup, targetDatabase } = deps;
  if (!backup || backup.formatVersion !== 1) {
    throw new VaultCorruptedError(
      `Unsupported backup formatVersion=${String((backup as { formatVersion?: unknown })?.formatVersion)}`
    );
  }
  const { integritySha256, ...body } = backup;
  const recomputed = createHash("sha256")
    .update(canonicalStringify(body), "utf8")
    .digest("hex");
  if (recomputed !== integritySha256) {
    throw new VaultCorruptedError("Backup integrity SHA-256 mismatch; restore aborted.");
  }

  let parsedEnvelope: VaultEnvelopeV2;
  try {
    parsedEnvelope = JSON.parse(backup.envelopeJson) as VaultEnvelopeV2;
  } catch {
    throw new VaultCorruptedError("Backup envelopeJson is not valid JSON.");
  }
  if (parsedEnvelope.version !== 2 || !Array.isArray(parsedEnvelope.secrets)) {
    throw new VaultCorruptedError("Backup envelopeJson has invalid VaultEnvelopeV2 structure.");
  }

  await targetDatabase.envelopeStore.setItem(VAULT_ENVELOPE_STORAGE_KEY, backup.envelopeJson);
  return {
    restoredSecrets: parsedEnvelope.secrets.length,
    snapshotRevision: backup.snapshot.snapshotRevision,
  };
}
