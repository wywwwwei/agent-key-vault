import { randomBytes, randomUUID } from "node:crypto";
import type { HttpMethod } from "@agent-key-vault/client-vaultd-api";
import { LocalProfileProvider } from "@agent-key-vault/profile-local";
import { RemoteCiphertextStoreProvider } from "@agent-key-vault/profile-remote-storage";
import {
  ProfileSpiError,
  type ProfileExecutionRequest,
  type VaultStorePort,
} from "@agent-key-vault/profile-spi";
import { executeT3nRemoteProxy, T3ProfileProvider } from "@agent-key-vault/profile-t3";
import {
  buildRemoteEnvelopeAadBytes,
  computeRemoteEnvelopeAadDigest,
  importAesKeyFromRawBytes,
  sealWithAesGcm,
  signHexDigest,
  unsealWithAesGcm,
  zeroizeBytes,
  type DnsResolver,
  type PinnedFetch,
} from "../infrastructure";
import { executeHttpProxy } from "../modules/execution";
import { buildRemoteEnvelopeForMigration } from "../modules/migration";
import { ProfileRegistry, ProfileRouter, ProfilesModule } from "../modules/profiles";
import type { CapabilityModulesBundle } from "./createCapabilityModules";

export function createProviderRegistry(params: {
  modules: CapabilityModulesBundle;
  remoteStore?: VaultStorePort;
  dnsResolver?: DnsResolver;
  pinnedFetch?: PinnedFetch;
  sandboxResponder?: (req: {
    method: HttpMethod;
    url: string;
    headers: Record<string, string>;
    body?: string;
  }) => Promise<{ status: number; body: string }>;
}): ProfilesModule {
  const { modules, remoteStore } = params;
  const router = new ProfileRouter(new ProfileRegistry(modules.profileRepository));
  modules.credentials.setDefaultProfileIdResolver(() => router.getDefaultProfileId());
  modules.credentials.setTargetProfileReadinessVerifier((pid) => router.verifyProfileReady(pid));
  modules.credentials.setPrepareRemoteStorageForCreate(async ({ record, targetProfileId }) => {
    if (!remoteStore || !remoteStore.putRemoteEnvelope || !remoteStore.getRemoteEnvelope) {
      throw new ProfileSpiError(
        "PROFILE_UNAVAILABLE",
        targetProfileId,
        `Remote store "${targetProfileId}" is not configured for RemoteEnvelopeV1.`
      );
    }
    const dekKey = modules.lifecycle.requireUnlockedDek();
    const signer = await modules.lifecycle.requireSigningIdentity();
    const objectId = `obj_${randomUUID()}`;
    const env = await buildRemoteEnvelopeForMigration({
      dekKey,
      record,
      storeId: targetProfileId,
      objectId,
      version: record.version,
      signingPrivateKey: signer.privateKey,
    });
    await remoteStore.putRemoteEnvelope(env);
    const verified = await remoteStore.getRemoteEnvelope(objectId);
    if (!verified || verified.aadDigest !== env.aadDigest || verified.etag !== env.etag) {
      throw new Error(`RemoteEnvelopeV1 verification failed on "${targetProfileId}" during create.`);
    }
    return {
      providerId: targetProfileId,
      storeId: targetProfileId,
      objectId,
      version: env.version,
      etag: env.etag,
    };
  });

  modules.lifecycle.service.setOnRotateRemoteEnvelopes(
    async ({ oldDekKey, newDekKey, records, signingPrivateKey }) => {
      if (!remoteStore || !remoteStore.putRemoteEnvelope || !remoteStore.getRemoteEnvelope) {
        throw new Error("DEK_ROTATION_BLOCKED: remote-storage VaultStorePort is not configured.");
      }
      const nextBindings = new Map<string, typeof records[number]["credentialBinding"]>();
      for (const rec of records) {
        const storageRef = rec.credentialBinding?.storageRef;
        if (!storageRef) continue;
        const oldEnv = await remoteStore.getRemoteEnvelope(storageRef.objectId);
        if (!oldEnv) {
          throw new Error(
            `DEK_ROTATION_BLOCKED: remote envelope missing for "${rec.id}" (${storageRef.objectId}).`
          );
        }
        const oldAad = buildRemoteEnvelopeAadBytes({
          credentialId: rec.id,
          version: oldEnv.version,
          storeId: oldEnv.storeId,
          objectId: oldEnv.objectId,
        });
        let plain: string;
        if (oldEnv.wrappedDek && oldEnv.wrappedDek.nonceB64 !== "bound") {
          let oldCredDek: Uint8Array | null = null;
          try {
            const b64 = await unsealWithAesGcm(
              oldDekKey,
              oldEnv.wrappedDek.ciphertextB64,
              oldEnv.wrappedDek.nonceB64
            );
            oldCredDek = new Uint8Array(Buffer.from(b64, "base64"));
            const key = await importAesKeyFromRawBytes(oldCredDek);
            plain = await unsealWithAesGcm(key, oldEnv.ciphertextB64, oldEnv.nonceB64, oldAad);
          } finally {
            zeroizeBytes(oldCredDek);
          }
        } else {
          plain = await unsealWithAesGcm(oldDekKey, oldEnv.ciphertextB64, oldEnv.nonceB64, oldAad);
        }

        const nextVersion = oldEnv.version + 1;
        const nextObjectId = `obj_${randomUUID()}`;
        const nextAad = buildRemoteEnvelopeAadBytes({
          credentialId: rec.id,
          version: nextVersion,
          storeId: oldEnv.storeId,
          objectId: nextObjectId,
        });
        const newCredDek = randomBytes(32);
        let sealed: { ciphertextB64: string; nonceB64: string };
        let wrappedDek: { ciphertextB64: string; nonceB64: string };
        try {
          const credKey = await importAesKeyFromRawBytes(newCredDek);
          sealed = await sealWithAesGcm(credKey, plain, nextAad);
          wrappedDek = await sealWithAesGcm(
            newDekKey,
            Buffer.from(newCredDek).toString("base64")
          );
        } finally {
          zeroizeBytes(newCredDek);
        }
        const aadDigest = await computeRemoteEnvelopeAadDigest({
          credentialId: rec.id,
          version: nextVersion,
          storeId: oldEnv.storeId,
          objectId: nextObjectId,
        });
        const manifestSignature = signingPrivateKey
          ? await signHexDigest(signingPrivateKey, aadDigest)
          : aadDigest;
        const nowMs = Date.now();
        const nextEnv = {
          formatVersion: 1 as const,
          storeId: oldEnv.storeId,
          objectId: nextObjectId,
          version: nextVersion,
          ciphertextB64: sealed.ciphertextB64,
          nonceB64: sealed.nonceB64,
          wrappedDek,
          algorithm: "AES-256-GCM" as const,
          aadDigest,
          manifestSignature,
          etag: `v${nextVersion}_${nowMs}`,
          updatedAtMs: nowMs,
        };
        await remoteStore.putRemoteEnvelope(nextEnv);
        const verified = await remoteStore.getRemoteEnvelope(nextObjectId);
        if (!verified || verified.aadDigest !== aadDigest || verified.etag !== nextEnv.etag) {
          throw new Error(
            `DEK_ROTATION_BLOCKED: remote envelope verification failed for "${rec.id}".`
          );
        }
        const prevBinding = rec.credentialBinding!;
        nextBindings.set(rec.id, {
          ...prevBinding,
          bindingRevision: prevBinding.bindingRevision + 1,
          boundAtMs: nowMs,
          updatedAt: new Date(nowMs).toISOString(),
          materialRef: {
            ...(prevBinding.materialRef ?? {
              providerId: "local-vault",
              custodyKind: "authority-wrapped-dek" as const,
            }),
            version: nextVersion,
            handle: nextEnv.etag,
          },
          storageRef: {
            ...storageRef,
            objectId: nextObjectId,
            version: nextVersion,
            etag: nextEnv.etag,
          },
        });
      }
      return nextBindings;
    }
  );

  const executeLocalTransport = async (
    req: ProfileExecutionRequest,
    executionMode: "local-vault" | "t3-hardware-tee" = "local-vault",
    attestationIdentity?: string,
    remoteExecutor?: Parameters<typeof executeHttpProxy>[1]["remoteExecutor"]
  ) => {
    const dekKey = modules.lifecycle.requireUnlockedDek();
    const record = await modules.credentials.getSealedRecordForAuthority(
      req.credential.credentialId
    );
    const res = await executeHttpProxy(
      {
        dekKey,
        record,
        audit: modules.audit,
        policy: modules.executionPolicyPort,
        defaultDnsResolver: params.dnsResolver,
        defaultPinnedFetch: params.pinnedFetch,
        resolveRemoteEnvelope: async (storageRef) => {
          if (
            !storageRef ||
            storageRef.providerId !== "remote-storage" ||
            !remoteStore?.getRemoteEnvelope
          ) {
            return null;
          }
          const env = await remoteStore.getRemoteEnvelope(storageRef.objectId);
          if (!env) return null;
          const signer = await modules.lifecycle.requireSigningIdentity().catch(() => null);
          return {
            envelope: env,
            verifyPublicKeyJwk: signer?.publicKeyJwk,
          };
        },
      },
      {
        credentialId: req.credential.credentialId,
        actor: req.actorContext?.actorId ?? "vaultd:profile",
        actorContext: req.actorContext,
        stepTitle: `SPI(${executionMode}): ${req.method} ${req.url}`,
        method: req.method as HttpMethod,
        url: req.url,
        headers: req.headers,
        body: req.body,
        timeoutMs: req.timeoutMs,
        dryRun: req.dryRun,
        executionMode,
        attestationIdentity,
        remoteExecutor,
        sandboxResponder: params.sandboxResponder,
      }
    );
    return {
      status: res.statusCode,
      body: res.sanitizedBody,
      outcome: res.outcome,
      sent: res.sent,
      retryDisposition: res.retryDisposition,
      headers: {
        "x-akv-allowed": String(res.allowed),
        "x-akv-audit-seq": String(res.trace.auditSeq),
        "x-akv-audit-hash": res.trace.auditHash,
        "x-akv-deny-reason": res.denyReason ?? "",
        "x-akv-outcome": res.outcome,
        "x-akv-sent": String(res.sent),
        "x-akv-retry-disposition": res.retryDisposition,
      },
    };
  };

  const localProvider = new LocalProfileProvider({
    isUnlocked: () => !modules.lifecycle.isLocked(),
    executeLocal: (req) => executeLocalTransport(req, "local-vault"),
  });

  const remoteStorageProvider = new RemoteCiphertextStoreProvider({
    profileId: "remote-storage",
    displayName: "Remote Ciphertext Store (Envelope CAS Only)",
    endpointLabel: process.env.AGENT_VAULT_REMOTE_STORAGE_LABEL,
    storePort: remoteStore,
    executeWithLocalAuthority: async (req) => {
      const res = await executeLocalTransport(req, "local-vault");
      return {
        ...res,
        evidence: {
          effectiveProfileId: "remote-storage",
          executionMode: "local-vault",
          attested: false,
          outcome: res.outcome,
          sent: res.sent,
          retryDisposition: res.retryDisposition,
        },
      };
    },
  });

  const t3Provider = new T3ProfileProvider({
    isConnected: () => modules.t3Manager.getState().connected,
    isAttested: () => {
      const st = modules.t3Manager.getState();
      return st.connected && st.attestationVerified;
    },
    getAttestationIdentity: () => modules.t3Manager.getState().did,
    executeRemoteTee: async (req) => {
      const st = modules.t3Manager.getState();
      if (!st.connected || !st.attestationVerified) {
        throw new ProfileSpiError(
          "PROFILE_NOT_ATTESTED",
          "t3-cloud",
          "Terminal 3 session or hardware attestation is not verified (Fail Closed)"
        );
      }
      return executeLocalTransport(
        req,
        "t3-hardware-tee",
        st.did,
        async (remoteReq) => executeT3nRemoteProxy(remoteReq)
      );
    },
  });

  router.register(localProvider);
  router.register(remoteStorageProvider);
  router.register(t3Provider);

  return new ProfilesModule(router, {
    getState: () => modules.t3Manager.getState(),
    probe: (env, customUrl) => modules.t3Manager.probe(env ?? "testnet", customUrl),
    connectEth: (p) =>
      modules.t3Manager.connectWithPrivateKey({
        env: p.environment ?? "testnet",
        ethPrivateKey: p.privateKey,
      }),
    connectApiKey: (p) =>
      modules.t3Manager.connectWithApiKey({
        env: p.environment ?? "testnet",
        apiKey: p.apiKey,
        customUrl: p.endpointUrl,
      }),
    disconnect: async () => {
      modules.t3Manager.disconnect();
      return modules.t3Manager.getState();
    },
  });
}
