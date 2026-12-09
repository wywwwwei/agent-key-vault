import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { createFileAuthorityDatabase } from "../packages/vaultd/src/infrastructure";
import { IdentityModule } from "../packages/vaultd/src/modules/identity";

describe("Persisted Token Sessions across Authority Restarts (A05)", () => {
  it("persists issued sessions and revocations to AuthorityDatabase.sessionStore across restarts", async () => {
    const dir = mkdtempSync(join(tmpdir(), "akv-sessions-"));
    const vaultPath = join(dir, "vault.json");
    try {
      const db1 = createFileAuthorityDatabase(vaultPath);
      const id1 = IdentityModule.createPersistent(db1.sessionStore);
      const issuedActive = id1.tokenManager.issueSession({
        scope: "agent",
        label: "ci-persistent-agent",
        ttlMs: 60_000,
      });
      const issuedRevoked = id1.tokenManager.issueSession({
        scope: "agent",
        label: "revoked-agent",
      });
      id1.tokenManager.revokeSession(issuedRevoked.session.sessionId);
      await id1.flush();

      // Restart: instantiate fresh IdentityModule from same FileAuthorityDatabase
      const db2 = createFileAuthorityDatabase(vaultPath);
      const id2 = IdentityModule.createPersistent(db2.sessionStore);
      await id2.load();

      const authActive = id2.authenticateBearer(`Bearer ${issuedActive.token}`);
      expect(authActive).not.toBeNull();
      expect(authActive?.sessionId).toBe(issuedActive.session.sessionId);
      expect(id2.buildActorContext({ session: authActive! }).actorId).toBe(
        "agent:ci-persistent-agent"
      );

      // Revocation MUST survive daemon restart
      expect(id2.authenticateBearer(`Bearer ${issuedRevoked.token}`)).toBeNull();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects expired sessions based on TTL across restarts", async () => {
    const dir = mkdtempSync(join(tmpdir(), "akv-sessions-ttl-"));
    const vaultPath = join(dir, "vault.json");
    try {
      const db1 = createFileAuthorityDatabase(vaultPath);
      const id1 = IdentityModule.createPersistent(db1.sessionStore);
      const shortLived = id1.tokenManager.issueSession({
        scope: "admin",
        label: "short-admin",
        ttlMs: 25,
      });
      await id1.flush();

      await new Promise((r) => setTimeout(r, 40));

      const db2 = createFileAuthorityDatabase(vaultPath);
      const id2 = IdentityModule.createPersistent(db2.sessionStore);
      await id2.load();

      expect(id2.authenticateBearer(`Bearer ${shortLived.token}`)).toBeNull();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
