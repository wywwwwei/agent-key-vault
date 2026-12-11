import { describe, expect, it } from "vitest";
import { MemoryCiphertextCasStore } from "../packages/profiles/remote-storage/src/index";
import { createAuthorityRuntime } from "../packages/vaultd/src/bootstrap";
import { MemoryKeychainProvider, VaultCorruptedError } from "../packages/vaultd/src/infrastructure";
import { executeHttpProxy } from "../packages/vaultd/src/modules/execution";
import { evaluatePolicy, summarizePolicy } from "../packages/vaultd/src/modules/policy";
import { migrateCredentialWorkflow } from "../packages/vaultd/src/workflows";

const FAST_ARGON = { t: 1, m: 1024, p: 1, dkLen: 32 };

describe("CredentialBindingV3, RemoteEnvelopeV1 & Persisted Migration Saga (AO-P0-04..06)", () => {
  it("populates CredentialBindingV3 refs and executes Remote Credential strictly from verified RemoteEnvelopeV1", async () => {
    const remoteCas = new MemoryCiphertextCasStore();
    let seenAuth = "";
    const mockFetch: typeof fetch = async (_url, init) => {
      seenAuth = (init?.headers as Record<string, string>).Authorization;
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };

    const rt = createAuthorityRuntime({
      keychain: new MemoryKeychainProvider(true),
      argon2idParams: FAST_ARGON,
      remoteStorePort: remoteCas,
      dnsResolver: async () => [{ address: "140.82.121.6", family: 4 }],
      pinnedFetch: mockFetch,
    });
    await rt.lifecycle.initialize({ mode: "keychain" });

    const created = await rt.credentials.addCredential({
      name: "Remote Binding Secret",
      service: "github",
      secretValue: "ghp_RemoteEnvelopeRealSecret_9988",
    });

    expect(created.credentialBinding?.storageRef?.providerId).toBe("local-vault");
    expect(created.credentialBinding?.materialRef?.providerId).toBe("local-custody");
    expect(created.credentialBinding?.executionRef?.providerId).toBe("local-vault");
    expect(created.credentialBinding?.placement).toBe("local");

    // Migrate to remote-storage via persisted Saga
    const mig = await migrateCredentialWorkflow(
      {
        kernel: rt.kernel,
        lifecycle: rt.lifecycle,
        credentials: rt.credentials,
        profiles: rt.profiles,
        migration: rt.migration,
        audit: rt.audit,
      },
      {
        requestId: "mig-v3-1",
        credentialId: created.id,
        targetProfileId: "remote-storage",
        actor: "owner:admin",
      }
    );

    expect(mig.fencingToken).toBeTruthy();
    expect(mig.storageRef?.providerId).toBe("remote-storage");
    expect(mig.storageRef?.objectId).toMatch(/^obj_/);

    const plans = await rt.migration.listPlans();
    expect(plans[plans.length - 1].stage).toBe("COMMIT");

    const remoteEnv = await remoteCas.getRemoteEnvelope(mig.storageRef!.objectId);
    expect(remoteEnv).not.toBeNull();
    expect(remoteEnv?.formatVersion).toBe(1);
    expect(remoteEnv?.aadDigest).toBeTruthy();

    // Corrupt local ciphertext to prove execution reads ONLY from verified RemoteEnvelopeV1
    const record = await rt.credentials.getSealedRecordForAuthority(created.id);
    const localStrippedRecord = {
      ...record,
      ciphertextB64: "LOCAL_CIPHERTEXT_REMOVED",
      nonceB64: "LOCAL_NONCE_REMOVED",
    };

    const signer = await rt.lifecycle.requireSigningIdentity();
    const res = await executeHttpProxy(
      {
        dekKey: rt.lifecycle.requireUnlockedDek(),
        record: localStrippedRecord,
        audit: rt.audit,
        policy: { evaluate: evaluatePolicy, summarize: summarizePolicy },
        defaultDnsResolver: async () => [{ address: "140.82.121.6", family: 4 }],
        defaultPinnedFetch: mockFetch,
        resolveRemoteEnvelope: async (ref) => {
          if (!ref) return null;
          const env = await remoteCas.getRemoteEnvelope(ref.objectId);
          return env ? { envelope: env, verifyPublicKeyJwk: signer.publicKeyJwk } : null;
        },
      },
      {
        credentialId: created.id,
        actor: "agent:remote",
        stepTitle: "Execute from RemoteEnvelopeV1",
        method: "GET",
        url: "https://api.github.com/repos/org/repo/issues",
      }
    );

    expect(res.allowed).toBe(true);
    expect(seenAuth).toBe("Bearer ghp_RemoteEnvelopeRealSecret_9988");

    // Tampering AAD / version / manifest fails closed
    await remoteCas.putRemoteEnvelope({
      ...remoteEnv!,
      aadDigest: "tampered_aad_digest",
    });
    const tamperedRes = await executeHttpProxy(
      {
        dekKey: rt.lifecycle.requireUnlockedDek(),
        record: localStrippedRecord,
        audit: rt.audit,
        policy: { evaluate: evaluatePolicy, summarize: summarizePolicy },
        defaultDnsResolver: async () => [{ address: "140.82.121.6", family: 4 }],
        defaultPinnedFetch: mockFetch,
        resolveRemoteEnvelope: async (ref) => {
          if (!ref) return null;
          const env = await remoteCas.getRemoteEnvelope(ref.objectId);
          return env ? { envelope: env, verifyPublicKeyJwk: signer.publicKeyJwk } : null;
        },
      },
      {
        credentialId: created.id,
        actor: "agent:remote",
        stepTitle: "Tampered RemoteEnvelopeV1",
        method: "GET",
        url: "https://api.github.com/repos/org/repo/issues",
      }
    );
    expect(tamperedRes.allowed).toBe(false);
    expect(tamperedRes.statusCode).toBe(502);
    expect(tamperedRes.outcome).toBe("failed-before-send");
    expect(tamperedRes.sent).toBe(false);
    expect(tamperedRes.denyReason).toMatch(/AAD digest mismatch/i);
  });
});
