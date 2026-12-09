import { pathToFileURL } from "node:url";
import { LocalProfileProvider } from "@agent-key-vault/profile-local";
import {
  MemoryCiphertextCasStore,
  RemoteCiphertextStoreProvider,
} from "@agent-key-vault/profile-remote-storage";
import { T3ProfileProvider } from "@agent-key-vault/profile-t3";
import type { ProfileExecutionRequest, VaultStorePort } from "@agent-key-vault/profile-spi";
import { startIsolatedDaemon } from "../api/server";
import type { EnclaveVault } from "../application/enclaveVault";
import type { HttpMethod } from "../domain/types";
import { ProfileRouter } from "../profiles/profileRouter";
import type { VaultBackendRegistry } from "../profiles/vaultBackend";

export interface ProfileRouterBootstrapOptions {
  remoteStorePort?: VaultStorePort;
}

export function createDefaultProfileRouter(
  vault: EnclaveVault,
  registry: VaultBackendRegistry,
  bootstrapOptions: ProfileRouterBootstrapOptions = {}
): ProfileRouter {
  const router = new ProfileRouter();
  vault.setDefaultProfileIdResolver(() => router.getDefaultProfileId());

  const executeLocalTransport = async (req: ProfileExecutionRequest) => {
    const res = await vault.executeWithEnclaveProxy({
      credentialId: req.credential.credentialId,
      actor: req.actorContext?.actorId ?? "vaultd:profile-local",
      actorContext: req.actorContext,
      stepTitle: `Local SPI: ${req.method} ${req.url}`,
      method: req.method as HttpMethod,
      url: req.url,
      headers: req.headers,
      body: req.body,
      timeoutMs: req.timeoutMs,
      dryRun: req.dryRun,
      executionMode: "local-vault",
    });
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
    isUnlocked: () => !vault.isLocked(),
    executeLocal: executeLocalTransport,
  });

  const remoteStore =
    bootstrapOptions.remoteStorePort ??
    (process.env.AGENT_VAULT_REMOTE_STORAGE_MEMORY === "1"
      ? new MemoryCiphertextCasStore()
      : undefined);

  const remoteStorageProvider = new RemoteCiphertextStoreProvider({
    profileId: "remote-storage",
    displayName: "Remote Ciphertext Store (Envelope CAS Only)",
    endpointLabel: process.env.AGENT_VAULT_REMOTE_STORAGE_LABEL,
    storePort: remoteStore,
    executeWithLocalAuthority: async (req) => {
      const res = await executeLocalTransport(req);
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
    isConnected: () => {
      const st = registry.getBackend().getStatus();
      return st.kind === "t3-cloud" && st.connected;
    },
    isAttested: () => {
      const st = registry.getBackend().getStatus();
      return st.kind === "t3-cloud" && st.connected && st.hardwareTeeAttested;
    },
    getAttestationIdentity: () => registry.getBackend().getStatus().t3nState.did,
    executeRemoteTee: async (req: ProfileExecutionRequest) => {
      const res = await registry.getBackend().executeProxy({
        credentialId: req.credential.credentialId,
        actor: req.actorContext?.actorId ?? "vaultd:profile-t3",
        actorContext: req.actorContext,
        stepTitle: `T3 SPI: ${req.method} ${req.url}`,
        method: req.method as HttpMethod,
        url: req.url,
        headers: req.headers,
        body: req.body,
        timeoutMs: req.timeoutMs,
        dryRun: req.dryRun,
      });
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
    },
  });

  router.register(localProvider);
  router.register(remoteStorageProvider);
  router.register(t3Provider);
  return router;
}

if (
  typeof process !== "undefined" &&
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  startIsolatedDaemon({ createProfileRouter: createDefaultProfileRouter }).catch((err) => {
    console.error("[agent-vault-daemon] Fatal error:", err);
    process.exit(1);
  });
}
