import { describe, expect, it } from "vitest";
import { AuditLedger, AuditRepository, GENESIS_HASH } from "../packages/vaultd/src/modules/audit";
import { createMemoryStore } from "../packages/vaultd/src/infrastructure/storage";

describe("AuditLedger", () => {
  it("appends hash-chained ECDSA-signed entries and verifies integrity", async () => {
    const ledger = new AuditLedger(createMemoryStore());

    const e1 = await ledger.append({
      executionMode: "local-vault",
      actor: "agent:triage",
      credentialId: "cred_1",
      credentialName: "GitHub PAT",
      placeholder: "{{vault.github_pat}}",
      method: "GET",
      targetUrl: "https://api.github.com/repos/a/b/issues",
      egressHost: "api.github.com",
      verdict: "ALLOWED",
      statusCode: 200,
      policySummary: "Read-Only / No-Delete",
      requestPayloadForDigest: { seq: 1 },
    });

    const e2 = await ledger.append({
      executionMode: "local-vault",
      actor: "agent:triage",
      credentialId: "cred_1",
      credentialName: "GitHub PAT",
      placeholder: "{{vault.github_pat}}",
      method: "DELETE",
      targetUrl: "https://api.github.com/repos/a/b/issues/9",
      egressHost: "api.github.com",
      verdict: "DENIED",
      statusCode: 403,
      denyReason: "BLOCK_DELETE_METHOD",
      policySummary: "Read-Only / No-Delete",
      requestPayloadForDigest: { seq: 2 },
    });

    expect(e1.prevHash).toBe(GENESIS_HASH);
    expect(e2.prevHash).toBe(e1.entryHash);

    const verified = await ledger.verifyChain();
    expect(verified.valid).toBe(true);
    expect(verified.checkedCount).toBe(2);
  });

  it("detects tampering via simulateTamperDetection without mutating stored ledger", async () => {
    const ledger = new AuditLedger(createMemoryStore());
    await ledger.append({
      executionMode: "local-vault",
      actor: "agent:triage",
      credentialId: "cred_1",
      credentialName: "GitHub PAT",
      placeholder: "{{vault.github_pat}}",
      method: "GET",
      targetUrl: "https://api.github.com/repos/a/b/issues",
      egressHost: "api.github.com",
      verdict: "ALLOWED",
      statusCode: 200,
      policySummary: "Read-Only / No-Delete",
      requestPayloadForDigest: { ok: true },
    });

    const tamperReport = await ledger.simulateTamperDetection(1);
    expect(tamperReport.verification.valid).toBe(false);
    expect(tamperReport.verification.brokenAtSeq).toBe(1);

    // Real ledger remains intact
    const realCheck = await ledger.verifyChain();
    expect(realCheck.valid).toBe(true);
  });

  it("seeds legacy fallback entries into empty auditStore on first append without CAS conflict", async () => {
    const seedLedger = new AuditLedger(createMemoryStore());
    const legacyEntry = await seedLedger.append({
      executionMode: "local-vault",
      actor: "admin:cli",
      credentialId: "system",
      credentialName: "Vault",
      placeholder: "-",
      method: "INIT",
      targetUrl: "vault://local",
      egressHost: "local",
      verdict: "ALLOWED",
      statusCode: 200,
      policySummary: "Vault initialized",
      requestPayloadForDigest: { seq: 1 },
    });

    const baseMem = createMemoryStore();
    const casStore = {
      ...baseMem,
      async updateItem(key: string, updater: (cur: string | null) => string): Promise<void> {
        const cur = await baseMem.getItem(key);
        const next = updater(cur);
        await baseMem.setItem(key, next);
      },
    };
    const repo = new AuditRepository(casStore, async () => [legacyEntry]);
    const ledger = new AuditLedger(repo);

    const e2 = await ledger.append({
      executionMode: "local-vault",
      actor: "admin:web",
      credentialId: "cred_new",
      credentialName: "New Secret",
      placeholder: "{{vault.new_secret}}",
      method: "ADD",
      targetUrl: "vault://local/secrets",
      egressHost: "local",
      verdict: "ALLOWED",
      statusCode: 201,
      policySummary: "Added credential",
      requestPayloadForDigest: { seq: 2 },
    });

    expect(e2.seq).toBe(2);
    expect(e2.prevHash).toBe(legacyEntry.entryHash);
    const entries = await ledger.getEntries();
    expect(entries).toHaveLength(2);
  });
});
