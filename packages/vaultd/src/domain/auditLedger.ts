import {
  canonicalStringify,
  EnclaveSigningIdentity,
  generateEnclaveSigningIdentity,
  importSigningIdentity,
  sha256Hex,
  signHexDigest,
  verifyHexDigestSignature,
} from "./crypto";
import { KeyValueStore, unifiedStorage } from "../infrastructure/storage";
import type { ExecutionOutcome } from "@agent-key-vault/profile-spi";
import {
  AuditEntry,
  AuditPhase,
  AuditVerdict,
  ExecutionMode,
  LedgerVerificationResult,
  VaultVersionConflictError,
} from "./types";

export const GENESIS_HASH = "0".repeat(64);
const LEDGER_STORAGE_KEY = "t3_vaultguard_audit_ledger_v1";
const SIGNER_STORAGE_KEY = "t3_vaultguard_enclave_signer_v1";

export interface AppendAuditParams {
  executionMode: ExecutionMode;
  actor: string;
  sessionId?: string;
  tokenId?: string;
  actorScope?: "admin" | "agent";
  credentialId: string;
  credentialName: string;
  placeholder: string;
  method: string;
  targetUrl: string;
  egressHost: string;
  verdict: AuditVerdict;
  phase?: AuditPhase;
  intentSeq?: number;
  requestedProvider?: ExecutionMode;
  effectiveProvider?: ExecutionMode;
  attestationIdentity?: string;
  callerMetadata?: string;
  statusCode?: number;
  outcome?: ExecutionOutcome;
  sent?: boolean;
  denyReason?: string;
  policySummary: string;
  requestPayloadForDigest: unknown;
  timestampMs?: number;
}

export interface AuditLedgerAdapter {
  getEntries(): Promise<AuditEntry[]>;
  appendEntry(entry: AuditEntry): Promise<void>;
  getSignerIdentity(): Promise<EnclaveSigningIdentity>;
  clearEntries(): Promise<void>;
}

interface PersistedSigner {
  publicKeyJwk: JsonWebKey;
  privateKeyJwk: JsonWebKey;
}

/**
 * Append-only SHA-256 hash-chained & ECDSA P-256 signed audit log.
 * Detects accidental corruption, truncation, and naive post-hoc edits.
 * To detect full-chain re-signing by a local attacker with write access to
 * the local store, verify against an externally saved proof / head hash
 * or use an attested remote TEE signer.
 */
export class AuditLedger {
  private readonly store: KeyValueStore;
  private readonly adapter?: AuditLedgerAdapter;
  private signerPromise: Promise<EnclaveSigningIdentity> | null = null;
  private appendQueue: Promise<void> = Promise.resolve();

  constructor(store: KeyValueStore = unifiedStorage, adapter?: AuditLedgerAdapter) {
    this.store = store;
    this.adapter = adapter;
  }

  private async getSigner(): Promise<EnclaveSigningIdentity> {
    if (this.adapter) {
      return this.adapter.getSignerIdentity();
    }
    if (!this.signerPromise) {
      this.signerPromise = (async () => {
        const raw = await this.store.getItem(SIGNER_STORAGE_KEY);
        if (raw) {
          try {
            const parsed = JSON.parse(raw) as PersistedSigner;
            if (parsed.privateKeyJwk && parsed.publicKeyJwk) {
              return await importSigningIdentity(
                parsed.privateKeyJwk,
                parsed.publicKeyJwk
              );
            }
          } catch {
            // Re-generate fresh signing identity if stored key is unreadable
          }
        }
        const generated = await generateEnclaveSigningIdentity();
        await this.store.setItem(
          SIGNER_STORAGE_KEY,
          JSON.stringify({
            publicKeyJwk: generated.publicKeyJwk,
            privateKeyJwk: generated.privateKeyJwk,
          })
        );
        return generated;
      })();
    }
    return this.signerPromise;
  }

  async getEntries(): Promise<AuditEntry[]> {
    if (this.adapter) {
      return this.adapter.getEntries();
    }
    const raw = await this.store.getItem(LEDGER_STORAGE_KEY);
    if (!raw) return [];
    try {
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? (parsed as AuditEntry[]) : [];
    } catch {
      return [];
    }
  }

  async append(params: AppendAuditParams): Promise<AuditEntry> {
    let result!: AuditEntry;
    const run = this.appendQueue.then(async () => {
      result = await this.appendSerialized(params);
    });
    // Keep queue alive even if one append fails
    this.appendQueue = run.catch(() => {});
    await run;
    return result;
  }

  private async appendSerialized(params: AppendAuditParams): Promise<AuditEntry> {
    const maxAttempts = 6;
    const signer = await this.getSigner();
    const timestampMs = params.timestampMs ?? Date.now();
    const timestamp = new Date(timestampMs).toISOString();
    const requestDigest = await sha256Hex(canonicalStringify(params.requestPayloadForDigest));

    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      const entries = await this.getEntries();
      const prevHash = entries.length > 0 ? entries[entries.length - 1].entryHash : GENESIS_HASH;
      const seq = entries.length + 1;

      const bodyForHash = {
        seq,
        timestamp,
        timestampMs,
        executionMode: params.executionMode,
        actor: params.actor,
        ...(params.sessionId !== undefined ? { sessionId: params.sessionId } : {}),
        ...(params.tokenId !== undefined ? { tokenId: params.tokenId } : {}),
        ...(params.actorScope !== undefined ? { actorScope: params.actorScope } : {}),
        credentialId: params.credentialId,
        credentialName: params.credentialName,
        placeholder: params.placeholder,
        method: params.method,
        targetUrl: params.targetUrl,
        egressHost: params.egressHost,
        verdict: params.verdict,
        phase: params.phase,
        intentSeq: params.intentSeq,
        requestedProvider: params.requestedProvider,
        effectiveProvider: params.effectiveProvider,
        attestationIdentity: params.attestationIdentity,
        callerMetadata: params.callerMetadata,
        statusCode: params.statusCode,
        ...(params.outcome !== undefined ? { outcome: params.outcome } : {}),
        ...(params.sent !== undefined ? { sent: params.sent } : {}),
        denyReason: params.denyReason,
        policySummary: params.policySummary,
        requestDigest,
        prevHash,
      };

      const entryHash = await sha256Hex(canonicalStringify(bodyForHash));
      const signature = await signHexDigest(signer.privateKey, entryHash);

      const entry: AuditEntry = {
        ...bodyForHash,
        entryHash,
        signature,
        signerPublicKeyJwk: signer.publicKeyJwk,
      };

      try {
        if (this.adapter) {
          await this.adapter.appendEntry(entry);
        } else {
          const nextEntries = [...entries, entry];
          await this.store.setItem(LEDGER_STORAGE_KEY, JSON.stringify(nextEntries));
        }
        return entry;
      } catch (err) {
        const isConflict =
          err instanceof VaultVersionConflictError ||
          (err instanceof Error && err.name === "VaultVersionConflictError");
        if (!isConflict || attempt === maxAttempts) {
          throw err;
        }
      }
    }

    throw new VaultVersionConflictError("Audit append failed after optimistic lock retries.");
  }

  async verifyChain(entriesOverride?: AuditEntry[]): Promise<LedgerVerificationResult> {
    const entries = entriesOverride ?? (await this.getEntries());
    if (entries.length === 0) {
      return { valid: true, checkedCount: 0 };
    }

    let expectedPrevHash = GENESIS_HASH;

    for (let i = 0; i < entries.length; i++) {
      const entry = entries[i];
      if (entry.seq !== i + 1) {
        return {
          valid: false,
          checkedCount: i,
          brokenAtSeq: entry.seq,
          error: `Sequence mismatch: expected seq=${i + 1}, got seq=${entry.seq}`,
        };
      }
      if (entry.prevHash !== expectedPrevHash) {
        return {
          valid: false,
          checkedCount: i,
          brokenAtSeq: entry.seq,
          error: `Hash chain broken (seq=${entry.seq}): prevHash does not match previous entryHash`,
        };
      }

      const recomputedHash = await sha256Hex(
        canonicalStringify({
          seq: entry.seq,
          timestamp: entry.timestamp,
          timestampMs: entry.timestampMs,
          executionMode: entry.executionMode,
          actor: entry.actor,
          ...(entry.sessionId !== undefined ? { sessionId: entry.sessionId } : {}),
          ...(entry.tokenId !== undefined ? { tokenId: entry.tokenId } : {}),
          ...(entry.actorScope !== undefined ? { actorScope: entry.actorScope } : {}),
          credentialId: entry.credentialId,
          credentialName: entry.credentialName,
          placeholder: entry.placeholder,
          method: entry.method,
          targetUrl: entry.targetUrl,
          egressHost: entry.egressHost,
          verdict: entry.verdict,
          phase: entry.phase,
          intentSeq: entry.intentSeq,
          requestedProvider: entry.requestedProvider,
          effectiveProvider: entry.effectiveProvider,
          attestationIdentity: entry.attestationIdentity,
          callerMetadata: entry.callerMetadata,
          statusCode: entry.statusCode,
          ...(entry.outcome !== undefined ? { outcome: entry.outcome } : {}),
          ...(entry.sent !== undefined ? { sent: entry.sent } : {}),
          denyReason: entry.denyReason,
          policySummary: entry.policySummary,
          requestDigest: entry.requestDigest,
          prevHash: entry.prevHash,
        })
      );

      if (recomputedHash !== entry.entryHash) {
        return {
          valid: false,
          checkedCount: i,
          brokenAtSeq: entry.seq,
          error: `Modification detected (seq=${entry.seq}): SHA-256 content digest mismatch`,
        };
      }

      const sigValid = await verifyHexDigestSignature(
        entry.signerPublicKeyJwk,
        entry.entryHash,
        entry.signature
      );

      if (!sigValid) {
        return {
          valid: false,
          checkedCount: i,
          brokenAtSeq: entry.seq,
          error: `Invalid ECDSA signature (seq=${entry.seq}): signature verification failed`,
        };
      }

      expectedPrevHash = entry.entryHash;
    }

    return { valid: true, checkedCount: entries.length };
  }

  /**
   * Non-destructive integrity test: clones the ledger, edits one entry without
   * re-signing the chain, and demonstrates detection of unsigned post-hoc edits.
   */
  async simulateTamperDetection(targetSeq?: number): Promise<{
    tamperedSeq: number;
    verification: LedgerVerificationResult;
  }> {
    const entries = await this.getEntries();
    if (entries.length === 0) {
      return {
        tamperedSeq: 0,
        verification: {
          valid: false,
          checkedCount: 0,
          error: "Audit ledger is empty. Execute a Vault or policy action before testing edit detection.",
        },
      };
    }

    const cloned = entries.map((e) => ({ ...e }));
    const idx =
      targetSeq && targetSeq >= 1 && targetSeq <= cloned.length
        ? targetSeq - 1
        : Math.floor(cloned.length / 2);

    cloned[idx] = {
      ...cloned[idx],
      verdict: cloned[idx].verdict === "DENIED" ? "ALLOWED" : "DENIED",
      targetUrl: `${cloned[idx].targetUrl}?tampered=1`,
    };

    const verification = await this.verifyChain(cloned);
    return {
      tamperedSeq: cloned[idx].seq,
      verification,
    };
  }

  async clearForReset(): Promise<void> {
    if (this.adapter) {
      await this.adapter.clearEntries();
      return;
    }
    await this.store.removeItem(LEDGER_STORAGE_KEY);
  }

  /**
   * Scans the journal for dangling REQUEST_INTENT / REQUEST_STARTED entries
   * that have no terminal outcome (COMPLETED / DENIED / FAILED / UNKNOWN)
   * and appends an UNKNOWN recovery record for each.
   */
  async recoverDanglingIntents(actor = "vaultd:startup-recovery"): Promise<AuditEntry[]> {
    const entries = await this.getEntries();
    const terminalIntentSeqs = new Set<number>();
    const activeByIntentSeq = new Map<number, AuditEntry>();

    for (const entry of entries) {
      if (
        entry.phase === "COMPLETED" ||
        entry.phase === "DENIED" ||
        entry.phase === "FAILED" ||
        entry.phase === "UNKNOWN"
      ) {
        if (typeof entry.intentSeq === "number") {
          terminalIntentSeqs.add(entry.intentSeq);
        }
      } else if (entry.phase === "REQUEST_INTENT") {
        activeByIntentSeq.set(entry.seq, entry);
      } else if (entry.phase === "REQUEST_STARTED" && typeof entry.intentSeq === "number") {
        activeByIntentSeq.set(entry.intentSeq, entry);
      }
    }

    const recovered: AuditEntry[] = [];
    for (const [intentSeq, lastEntry] of activeByIntentSeq.entries()) {
      if (terminalIntentSeqs.has(intentSeq)) continue;
      const entry = await this.append({
        executionMode: lastEntry.executionMode,
        requestedProvider: lastEntry.requestedProvider ?? lastEntry.executionMode,
        effectiveProvider: lastEntry.effectiveProvider ?? lastEntry.executionMode,
        phase: "UNKNOWN",
        intentSeq,
        actor,
        credentialId: lastEntry.credentialId,
        credentialName: lastEntry.credentialName,
        placeholder: lastEntry.placeholder,
        method: lastEntry.method,
        targetUrl: lastEntry.targetUrl,
        egressHost: lastEntry.egressHost,
        verdict: "DENIED",
        statusCode: 500,
        denyReason: `Recovered dangling ${lastEntry.phase} (seq=${intentSeq}) after crash or incomplete execution`,
        policySummary: lastEntry.policySummary,
        requestPayloadForDigest: {
          recoveredIntentSeq: intentSeq,
          lastPhase: lastEntry.phase,
        },
      });
      recovered.push(entry);
    }
    return recovered;
  }
}
