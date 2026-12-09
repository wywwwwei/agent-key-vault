import type { AuditLedger, AppendAuditParams } from "../../domain/auditLedger";
import type { ActorContext, AuditEntry, LedgerVerificationResult } from "../../domain/types";

export interface AuditPageQuery {
  cursor?: string;
  limit?: number;
}

export interface AuditPageResult {
  entries: AuditEntry[];
  totalCount: number;
  nextCursor: string | null;
  hasMore: boolean;
}

/**
 * Audit capability owner: Tamper-evident journal, single-terminal recovery,
 * cursor pagination, and caller-scoped queries (U06 / M03).
 */
export class AuditModule {
  constructor(private readonly ledger: AuditLedger) {}

  append(params: AppendAuditParams): Promise<AuditEntry> {
    return this.ledger.append(params);
  }

  verifyChain(): Promise<LedgerVerificationResult> {
    return this.ledger.verifyChain();
  }

  simulateTamperDetection(targetSeq?: number) {
    return this.ledger.simulateTamperDetection(targetSeq);
  }

  recoverDanglingIntents(actor?: string): Promise<AuditEntry[]> {
    return this.ledger.recoverDanglingIntents(actor);
  }

  async queryAdminPage(query: AuditPageQuery = {}): Promise<AuditPageResult> {
    const all = await this.ledger.getEntries();
    return paginateAuditEntries(all, query);
  }

  async queryCallerScope(
    actorContext: Pick<ActorContext, "actorId" | "sessionId" | "tokenId">,
    query: AuditPageQuery = {}
  ): Promise<AuditPageResult> {
    const all = await this.ledger.getEntries();
    const scoped = all.filter(
      (entry) =>
        (actorContext.sessionId && entry.sessionId === actorContext.sessionId) ||
        (actorContext.tokenId && entry.tokenId === actorContext.tokenId) ||
        entry.actor === actorContext.actorId
    );
    return paginateAuditEntries(scoped, query);
  }
}

export function paginateAuditEntries(
  all: AuditEntry[],
  query: AuditPageQuery = {}
): AuditPageResult {
  const totalCount = all.length;
  const parsedCursor = query.cursor !== undefined ? Number(query.cursor) : undefined;
  const hasCursor = parsedCursor !== undefined && Number.isFinite(parsedCursor) && parsedCursor > 0;
  const limit =
    query.limit !== undefined && Number.isFinite(query.limit)
      ? Math.max(1, Math.min(200, Math.floor(query.limit)))
      : undefined;

  if (!hasCursor) {
    if (!limit) {
      return { entries: all, totalCount, nextCursor: null, hasMore: false };
    }
    const slice = all.slice(-limit);
    const oldestReturnedSeq = slice.length > 0 ? slice[0].seq : null;
    const hasMore = oldestReturnedSeq !== null && oldestReturnedSeq > (all[0]?.seq ?? 0);
    return {
      entries: slice,
      totalCount,
      nextCursor: hasMore && oldestReturnedSeq !== null ? String(oldestReturnedSeq) : null,
      hasMore,
    };
  }

  const older = all.filter((e) => e.seq < parsedCursor);
  const effectiveLimit = limit ?? 50;
  const slice = older.slice(-effectiveLimit);
  const oldestReturnedSeq = slice.length > 0 ? slice[0].seq : null;
  const hasMore = oldestReturnedSeq !== null && oldestReturnedSeq > (all[0]?.seq ?? 0);
  return {
    entries: slice,
    totalCount,
    nextCursor: hasMore && oldestReturnedSeq !== null ? String(oldestReturnedSeq) : null,
    hasMore,
  };
}
