import type { HttpMethod } from "@agent-key-vault/client-vaultd-api";
import { LocalProfileProvider } from "@agent-key-vault/profile-local";
import { RemoteCiphertextStoreProvider } from "@agent-key-vault/profile-remote-storage";
import {
  ProfileSpiError,
  type ProfileExecutionRequest,
  type VaultStorePort,
} from "@agent-key-vault/profile-spi";
import { executeT3nRemoteProxy, T3ProfileProvider } from "@agent-key-vault/profile-t3";
import type { DnsResolver, PinnedFetch } from "../infrastructure";
import { executeHttpProxy } from "../modules/execution";
import { ProfileRouter, ProfilesModule } from "../modules/profiles";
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
  const router = new ProfileRouter();
  modules.credentials.setDefaultProfileIdResolver(() => router.getDefaultProfileId());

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
