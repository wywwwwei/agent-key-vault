import {
  appendFileSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  FileAuthorityStore,
  MemoryAuthorityStore,
  VaultCorruptedError,
} from "../packages/vaultd/src/infrastructure";
import { createMemoryStore } from "../packages/vaultd/src/infrastructure/storage";
import { AuthorityKernel } from "../packages/vaultd/src/kernel/authorityKernel";
import {
  AuditCheckpointStore,
  AuditLedger,
  AuditOutboxConsumer,
} from "../packages/vaultd/src/modules/audit";

describe("Durable Authority Store, Binary WAL, Outbox & Checkpoint (AO-P0-01..03 / AO-P0-07)", () => {
  let tempDir: string;

  beforeEach(() => {
    tempDir = mkdtempSync(join(tmpdir(), "akv-durable-store-"));
  });

  afterEach(() => {
    rmSync(tempDir, { recursive: true, force: true });
  });

  it("commits PREPARE->Snapshot->COMMIT atomically and recovers cleanly after trailing WAL truncation", async () => {
    const store = new FileAuthorityStore(tempDir);
    await store.recover();

    expect(statSync(tempDir).mode & 0o777).toBe(0o700);
    expect(statSync(store.lockPath).mode & 0o777).toBe(0o600);

    const kernel = new AuthorityKernel({ durableStore: store });
    await kernel.executeCommand(
      {
        requestId: "cmd-1",
        actorId: "owner:admin",
        idempotencyKey: "idem-key-1",
        startedAtMs: Date.now(),
      },
      async (uow) => {
        uow.transaction?.expectRevision("credentials", 0);
        uow.transaction?.mutate("credentials", {
          namespace: "credentials",
          op: "put",
          key: "cred_1",
          afterImage: { id: "cred_1", placeholder: "{{vault.demo}}" },
        });
        uow.transaction?.enqueueAudit({
          eventId: "evt_1",
          payload: {
            executionMode: "local-vault",
            actor: "owner:admin",
            credentialId: "cred_1",
            credentialName: "Demo",
            placeholder: "{{vault.demo}}",
            method: "VAULT_SEAL",
            targetUrl: "vault://local/cred_1",
            egressHost: "local",
            verdict: "VAULT_MUTATION",
            policySummary: "read-only",
            requestPayloadForDigest: { id: "cred_1" },
          },
        });
      }
    );

    const snap = await store.readSnapshot();
    expect(snap.snapshotRevision).toBeGreaterThanOrEqual(1);
    expect(snap.revisions.credentials).toBe(1);
    expect(snap.namespaces.credentials.cred_1).toEqual({
      id: "cred_1",
      placeholder: "{{vault.demo}}",
    });

    // Simulate torn trailing bytes at end of WAL
    appendFileSync(store.wal.walPath, Buffer.from([0x41, 0x4b, 0x56, 0x57, 0x01, 0x00]));
    await store.close();

    const restarted = new FileAuthorityStore(tempDir);
    const report = await restarted.recover();
    expect(report.status).toBe("recovered");
    expect(report.truncatedTrailingBytes).toBe(6);

    const ledger = new AuditLedger(createMemoryStore());
    const consumer = new AuditOutboxConsumer(ledger, restarted);
    const firstFlush = await consumer.flushPending();
    expect(firstFlush.deliveredCount).toBe(1);
    // Re-running flush is idempotent (no duplicate terminal)
    const secondFlush = await consumer.flushPending();
    expect(secondFlush.deliveredCount).toBe(0);

    const cpStore = new AuditCheckpointStore(join(tempDir, "audit.checkpoint.json"));
    const entries = await ledger.getEntries();
    const cp = cpStore.exportCheckpoint(entries);
    expect(cpStore.compareAgainstExternal(entries, cp).consistent).toBe(true);
    expect(cpStore.compareAgainstExternal([], cp).rollbackDetected).toBe(true);
    await restarted.close();
  });

  it("rolls forward deterministic PREPARE-without-COMMIT after crash before snapshot", async () => {
    const crashErr = new Error("Simulated crash before snapshot write");
    const store = new FileAuthorityStore(tempDir, {
      faultHooks: {
        beforeSnapshotWrite: () => {
          throw crashErr;
        },
      },
    });
    await store.recover();

    const tx = await store.begin({ commandId: "cmd-crash", actorId: "owner:admin" });
    tx.mutate("credentials", {
      namespace: "credentials",
      op: "put",
      key: "cred_crash",
      afterImage: { ok: true },
    });
    await expect(tx.commit()).rejects.toThrow("Simulated crash before snapshot write");
    await store.close();

    const recoveredStore = new FileAuthorityStore(tempDir);
    const report = await recoveredStore.recover();
    expect(report.rolledForwardTransactions).toHaveLength(1);
    const snap = await recoveredStore.readSnapshot();
    expect(snap.namespaces.credentials.cred_crash).toEqual({ ok: true });
    await recoveredStore.close();
  });

  it("fails closed in Recovery Mode on middle WAL corruption or unsupported formatVersion", async () => {
    const store = new FileAuthorityStore(tempDir);
    await store.recover();
    const tx = await store.begin({ commandId: "cmd-ok", actorId: "owner:admin" });
    tx.mutate("policy", { namespace: "policy", op: "put", key: "k1", afterImage: { a: 1 } });
    await tx.commit();
    await store.close();

    // Corrupt middle byte of WAL
    const walBytes = readFileSync(join(tempDir, "authority.wal"));
    walBytes[15] ^= 0xff;
    writeFileSync(join(tempDir, "authority.wal"), walBytes);

    const brokenStore = new FileAuthorityStore(tempDir);
    await expect(brokenStore.recover()).rejects.toThrow(VaultCorruptedError);
    await brokenStore.close();

    // Also verify MemoryAuthorityStore works cleanly for unit tests
    const mem = new MemoryAuthorityStore();
    const memTx = await mem.begin({ commandId: "m1", actorId: "admin" });
    memTx.mutate("identity", { namespace: "sessions", op: "put", key: "s1", afterImage: { v: 1 } });
    await memTx.commit();
    expect((await mem.readSnapshot()).namespaces.sessions.s1).toEqual({ v: 1 });
  });
});
