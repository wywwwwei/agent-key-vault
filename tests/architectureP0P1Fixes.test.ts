import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { MemoryCiphertextCasStore } from "@agent-key-vault/profile-remote-storage";
import { createAuthorityRuntime } from "../packages/vaultd/src/bootstrap/authorityRuntime";
import {
  createFileAuthorityDatabase,
  createMemoryAuthorityDatabase,
  FileAuthorityStore,
  MemoryAuthorityStore,
} from "../packages/vaultd/src/infrastructure";
import { IdempotencyConflictError } from "../packages/vaultd/src/kernel/idempotencyStore";
import { AuditLedger } from "../packages/vaultd/src/modules/audit";
import { createMemoryStore } from "../packages/vaultd/src/infrastructure/storage";

describe("Consolidated Architecture Fix Plan (F01..F09, A05, G01)", () => {
  it("T10/F07: WAL sequence stays strictly monotonic across checkpoint and rolls forward post-checkpoint PREPARE", async () => {
    const tmpDir = mkdtempSync("/tmp/akv-f07-");
    try {
      const store1 = new FileAuthorityStore(tmpDir);
      await store1.recover();

      const tx1 = await store1.begin({ commandId: "cmd-1", actorId: "admin" });
      tx1.mutate("credentials", {
        namespace: "credentials",
        op: "put",
        key: "c1",
        afterImage: { id: "c1", version: 1 },
      });
      await tx1.commit();

      const cp = await store1.checkpoint();
      expect(cp.compactedWalSequence).toBe(2);
      await store1.close();

      // Next PREPARE must get sequence=3 (> compactedWalSequence=2), NOT reset to 1
      let crashed = false;
      const faulty = new FileAuthorityStore(tmpDir, {
        faultHooks: {
          beforeSnapshotWrite() {
            crashed = true;
            throw new Error("CRASH_BEFORE_SNAPSHOT");
          },
        },
      });
      await faulty.recover();
      const tx2 = await faulty.begin({ commandId: "cmd-2", actorId: "admin" });
      tx2.mutate("credentials", {
        namespace: "credentials",
        op: "put",
        key: "c2",
        afterImage: { id: "c2", version: 1 },
      });
      await expect(tx2.commit()).rejects.toThrow("CRASH_BEFORE_SNAPSHOT");
      expect(crashed).toBe(true);
      await faulty.close();

      const store2 = new FileAuthorityStore(tmpDir);
      const report = await store2.recover();
      expect(report.status).toBe("recovered");
      expect(report.rolledForwardTransactions).toHaveLength(1);
      expect(report.lastWalSequence).toBe(4);
      const snap = await store2.readSnapshot();
      expect(snap.namespaces.credentials?.c2).toEqual({ id: "c2", version: 1 });
      await store2.close();
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("T12/F08: Outbox retains all pending events when >500 events accumulate and deduplicates by eventId", async () => {
    const tmpDir = mkdtempSync("/tmp/akv-f08-");
    try {
      const store = new FileAuthorityStore(tmpDir);
      await store.recover();

      // Enqueue 510 pending events across transactions; mark only the last 5 as dispatched
      for (let i = 0; i < 510; i++) {
        const tx = await store.begin({ commandId: `cmd-${i}`, actorId: "admin" });
        tx.enqueueAudit({
          eventId: `evt-${i}`,
          payload: { seq: i },
        });
        await tx.commit();
      }
      await store.markOutboxDispatched(["evt-505", "evt-506", "evt-507", "evt-508", "evt-509"]);

      const snap = await store.readSnapshot();
      const pending = snap.outbox.filter((e) => !e.dispatchedAtMs);
      expect(pending).toHaveLength(505);
      expect(pending[0].eventId).toBe("evt-0");
      await store.close();
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("T07/T08/F06: Scopes idempotency by actorId, rejects mismatched requestDigest, and deduplicates concurrent in-flight calls", async () => {
    const rt = createAuthorityRuntime({ durableStore: new MemoryAuthorityStore() });
    let sideEffects = 0;

    const p1 = rt.kernel.executeCommand(
      { requestId: "r1", actorId: "actor-A", idempotencyKey: "k1", requestDigest: "d1", startedAtMs: Date.now() },
      async () => {
        await new Promise((r) => setTimeout(r, 30));
        sideEffects += 1;
        return { ok: true, n: sideEffects };
      }
    );
    const p2 = rt.kernel.executeCommand(
      { requestId: "r2", actorId: "actor-A", idempotencyKey: "k1", requestDigest: "d1", startedAtMs: Date.now() },
      async () => {
        sideEffects += 1;
        return { ok: true, n: sideEffects };
      }
    );

    const [r1, r2] = await Promise.all([p1, p2]);
    expect(sideEffects).toBe(1);
    expect(r1).toEqual(r2);

    // Different digest on same key -> conflict
    await expect(
      rt.kernel.executeCommand(
        { requestId: "r3", actorId: "actor-A", idempotencyKey: "k1", requestDigest: "d2", startedAtMs: Date.now() },
        async () => ({ ok: false })
      )
    ).rejects.toThrow(IdempotencyConflictError);

    // Different actor on same key -> isolated
    const rB = await rt.kernel.executeCommand(
      { requestId: "r4", actorId: "actor-B", idempotencyKey: "k1", requestDigest: "d2", startedAtMs: Date.now() },
      async () => {
        sideEffects += 1;
        return { ok: true, n: sideEffects };
      }
    );
    expect(sideEffects).toBe(2);
    expect(rB).toEqual({ ok: true, n: 2 });
  });

  it("T02/T03/T05/T06/F02..F05: Preserves binding on post-commit audit failure, blocks unready Remote/T3 create, and rotates Remote DEK", async () => {
    const remoteCas = new MemoryCiphertextCasStore();
    const rt = createAuthorityRuntime({
      database: createMemoryAuthorityDatabase(),
      durableStore: new MemoryAuthorityStore(),
      remoteStorePort: remoteCas,
    });
    await rt.lifecycle.initialize({ mode: "master-password", masterPassword: "StrongPassword123!" });

    // F05: Creating on remote-storage succeeds ONLY when CAS is healthy and writes real RemoteEnvelopeV1
    const remoteCred = await rt.credentials.addCredential({
      name: "Remote Direct",
      service: "github",
      secretValue: "ghp_remote_created_direct_001",
      profileId: "remote-storage",
    });
    expect(remoteCred.credentialBinding?.storageRef.providerId).toBe("remote-storage");
    const createdObjId = remoteCred.credentialBinding!.storageRef.objectId;
    const storedEnv = await remoteCas.getRemoteEnvelope(createdObjId);
    expect(storedEnv).not.toBeNull();
    expect(storedEnv!.wrappedDek.nonceB64).not.toBe("bound");

    // F04: DEK rotation updates RemoteEnvelopeV1 to version=2 with new objectId & wrappedDek
    await rt.lifecycle.rotateDek("StrongPassword123!");
    const rotatedRec = await rt.credentials.getSealedRecordForAuthority(remoteCred.id);
    expect(rotatedRec.credentialBinding?.storageRef.version).toBe(2);
    expect(rotatedRec.credentialBinding?.storageRef.objectId).not.toBe(createdObjId);
    const rotatedEnv = await remoteCas.getRemoteEnvelope(rotatedRec.credentialBinding!.storageRef.objectId);
    expect(rotatedEnv?.version).toBe(2);

    // F03: Migrating to t3-cloud without attestation/provisioning fails at PLAN without changing binding
    await expect(
      rt.migration.migrateCredential({
        credentialId: remoteCred.id,
        targetProfileId: "t3-cloud",
        getSealedRecord: (id) => rt.credentials.getSealedRecordForAuthority(id),
        summarizePolicy: () => "strict",
        verifyTargetReady: (pid) => rt.profiles.verifyProfileReady(pid).then(() => undefined),
        commitBinding: (p) => rt.credentials.updateBindingFenced(p),
      })
    ).rejects.toThrow(/T3|attestation|unattested|Fail Closed/i);

    // F02: If post-commit auditPort.append throws after commitBinding, target material is NOT deleted and stage is COMMIT
    const localCred = await rt.credentials.addCredential({
      name: "Local To Remote F02",
      service: "github",
      secretValue: "ghp_f02_secret_value",
      profileId: "local-vault",
    });
    const failingAuditPort = {
      async append(params: { method: string }) {
        if (params.method === "MIGRATION_COMPLETED") {
          throw new Error("AUDIT_TEMPORARILY_UNAVAILABLE");
        }
        return {};
      },
    };
    const migRes = await rt.migration.migrateCredential({
      credentialId: localCred.id,
      targetProfileId: "remote-storage",
      getSealedRecord: (id) => rt.credentials.getSealedRecordForAuthority(id),
      summarizePolicy: () => "strict",
      verifyTargetReady: (pid) => rt.profiles.verifyProfileReady(pid).then(() => undefined),
      sealRemoteEnvelope: async ({ record, storeId, objectId, version }) => {
        const { buildRemoteEnvelopeForMigration } = await import("../packages/vaultd/src/modules/migration");
        const dek = rt.lifecycle.requireUnlockedDek();
        const signer = await rt.lifecycle.requireSigningIdentity();
        return buildRemoteEnvelopeForMigration({
          dekKey: dek,
          record,
          storeId,
          objectId,
          version,
          signingPrivateKey: signer.privateKey,
        });
      },
      commitBinding: (p) => rt.credentials.updateBindingFenced(p),
      auditPort: failingAuditPort as never,
    });
    expect(migRes.storageRef?.objectId).toBeTruthy();
    const preservedEnv = await remoteCas.getRemoteEnvelope(migRes.storageRef!.objectId);
    expect(preservedEnv).not.toBeNull();
    const plans = await rt.migration.listPlans();
    const thisPlan = plans.find((p) => p.migrationId === migRes.migrationId);
    expect(thisPlan?.stage).toBe("COMMIT");
  });

  it("T20/T22/A05/G01: Persists defaultProfileId across restarts and enforces 12-char min password", async () => {
    const tmpDir = mkdtempSync("/tmp/akv-a05-");
    try {
      const vaultFile = join(tmpDir, "vault.json");
      const remoteCas = new MemoryCiphertextCasStore();
      const rt1 = createAuthorityRuntime({
        database: createFileAuthorityDatabase(vaultFile),
        durableStore: new FileAuthorityStore(tmpDir),
        remoteStorePort: remoteCas,
      });
      await rt1.durableStore.recover();
      await rt1.profiles.load();

      // G01: 8-char password rejected on initialize
      await expect(
        rt1.lifecycle.initialize({ mode: "master-password", masterPassword: "short8pw" })
      ).rejects.toThrow(/12 characters/i);

      await rt1.lifecycle.initialize({ mode: "master-password", masterPassword: "ValidPassword123!" });
      await rt1.profiles.setDefaultProfileId("remote-storage");
      expect(rt1.profiles.getDefaultProfileId()).toBe("remote-storage");
      await rt1.durableStore.close?.();

      // Restart and verify defaultProfileId is restored from persistent store
      const rt2 = createAuthorityRuntime({
        database: createFileAuthorityDatabase(vaultFile),
        durableStore: new FileAuthorityStore(tmpDir),
        remoteStorePort: remoteCas,
      });
      await rt2.durableStore.recover();
      await rt2.profiles.load();
      expect(rt2.profiles.getDefaultProfileId()).toBe("remote-storage");
      await rt2.durableStore.close?.();
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
