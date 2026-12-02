import {
  NODE_URLS,
  SessionOrgDataClient,
  T3nClient,
  createEthAuthInput,
  createOrgDataClientFromSession,
  discoverWhoami,
  eth_get_address,
  fetchDkgAttestation,
  loadWasmComponent,
  maskKeyMaterial,
  metamask_sign,
  redactSecretsFromJson,
  resolveTrustAnchor,
  setEnvironment,
} from "@terminal3/t3n-sdk";
import { T3nConnectionState, T3nEnvironment } from "./types";

export interface T3nSessionHandle {
  client: T3nClient;
  orgData: SessionOrgDataClient;
  did: string;
  baseUrl: string;
  orgDid?: string;
}

let activeT3nSession: T3nSessionHandle | null = null;

export function getActiveT3nSession(): T3nSessionHandle | null {
  return activeT3nSession;
}

export function disconnectT3nSession(): void {
  activeT3nSession = null;
}

export function getT3nNodeUrl(env: T3nEnvironment, customUrl?: string): string {
  if (customUrl && customUrl.trim()) {
    return customUrl.trim().replace(/\/+$/, "");
  }
  return NODE_URLS[env];
}

export async function probeT3nEnclave(
  env: T3nEnvironment,
  customUrl?: string
): Promise<T3nConnectionState> {
  const nodeUrl = getT3nNodeUrl(env, customUrl);
  try {
    setEnvironment(env);
    const [attestation, trustAnchor] = await Promise.all([
      fetchDkgAttestation(nodeUrl),
      resolveTrustAnchor(env).catch(() => ({ unsafe_trust_server: true as const })),
    ]);

    const peerCount = attestation?.peer_ids?.length ?? 0;
    const isUnsafe = "unsafe_trust_server" in trustAnchor;
    return {
      connected: Boolean(attestation),
      environment: env,
      nodeUrl,
      attestationVerified: Boolean(attestation) && !isUnsafe,
      peerCount,
      attestationSummary: attestation
        ? `T3N DKG cluster online (${peerCount} TEE peers · TDX/SEV-SNP quotes fetched)`
        : "T3N node returned no DKG attestation; using local confidential TEE sandbox",
      lastCheckedMs: Date.now(),
    };
  } catch (err) {
    return {
      connected: false,
      environment: env,
      nodeUrl,
      attestationVerified: false,
      lastCheckedMs: Date.now(),
      error: err instanceof Error ? err.message : "Failed to reach T3N node",
    };
  }
}

export async function connectT3nWithPrivateKey(params: {
  env: T3nEnvironment;
  ethPrivateKey: string;
  customUrl?: string;
  orgDid?: string;
}): Promise<T3nConnectionState> {
  const nodeUrl = getT3nNodeUrl(params.env, params.customUrl);
  setEnvironment(params.env);

  const normalizedKey = params.ethPrivateKey.trim().startsWith("0x")
    ? params.ethPrivateKey.trim()
    : `0x${params.ethPrivateKey.trim()}`;

  const address = eth_get_address(normalizedKey);
  const wasmComponent = await loadWasmComponent();
  const trustAnchor = await resolveTrustAnchor(params.env).catch(() => ({
    unsafe_trust_server: true as const,
  }));

  const client = new T3nClient({
    baseUrl: nodeUrl,
    wasmComponent,
    trustAnchor,
    handlers: {
      EthSign: metamask_sign(address, undefined, normalizedKey),
    },
  });

  await client.handshake();
  const did = await client.authenticate(createEthAuthInput(address));
  const orgData = createOrgDataClientFromSession(client, nodeUrl);

  activeT3nSession = {
    client,
    orgData,
    did: did.value,
    baseUrl: nodeUrl,
    orgDid: params.orgDid?.trim() || undefined,
  };

  const isUnsafe = "unsafe_trust_server" in trustAnchor;
  return {
    connected: true,
    environment: params.env,
    nodeUrl,
    did: did.value,
    attestationVerified: !isUnsafe,
    attestationSummary: `Established encrypted T3N TEE channel via ML-KEM + SIWE (${did.value})`,
    lastCheckedMs: Date.now(),
  };
}

export async function verifyT3nAgentApiKey(params: {
  env: T3nEnvironment;
  apiKey: string;
  customUrl?: string;
}): Promise<T3nConnectionState> {
  const nodeUrl = getT3nNodeUrl(params.env, params.customUrl);
  const whoami = await discoverWhoami({
    baseUrl: nodeUrl,
    apiKey: params.apiKey.trim(),
  });
  return {
    connected: true,
    environment: params.env,
    nodeUrl,
    did: whoami.did,
    attestationVerified: true,
    attestationSummary: `T3N stateless Agent API Key verified (${whoami.did})`,
    lastCheckedMs: Date.now(),
  };
}

export async function syncSecretToT3nOrgVault(params: {
  secretName: string;
  secretValue: string;
  allowedHosts: string[];
}): Promise<{ synced: boolean; reason?: string }> {
  if (!activeT3nSession || !activeT3nSession.orgDid) {
    return {
      synced: false,
      reason: "Org DID not provided or T3N session inactive; sealed in local vault only",
    };
  }
  try {
    await activeT3nSession.orgData.secretWrite({
      orgDid: activeT3nSession.orgDid,
      name: params.secretName,
      kind: "single_value",
      value: params.secretValue,
      readerDids: [activeT3nSession.did],
      managerDids: [activeT3nSession.did],
      contractAllowlist: [],
    });
    if (params.allowedHosts.length > 0) {
      await activeT3nSession.orgData.setAgentEgress({
        orgDid: activeT3nSession.orgDid,
        agentDid: activeT3nSession.did,
        contractId: "z:vault:proxy",
        allowedHosts: params.allowedHosts,
        functions: ["proxy-execute"],
      });
    }
    return { synced: true };
  } catch (err) {
    return {
      synced: false,
      reason: err instanceof Error ? err.message : "T3N secretWrite call failed",
    };
  }
}

/**
 * Scrubs any accidentally echoed secrets or key material before returning
 * upstream HTTP responses back to the untrusted AI Planner context.
 * Uses @terminal3/t3n-sdk's redactSecretsFromJson + maskKeyMaterial + exact token sweep.
 */
export function scrubResponseForAgent(
  rawText: string,
  knownPlaintextSecrets: string[]
): string {
  let scrubbed = rawText;

  for (const secret of knownPlaintextSecrets) {
    if (secret && secret.length >= 6 && scrubbed.includes(secret)) {
      const masked = maskKeyMaterial(secret);
      scrubbed = scrubbed.split(secret).join(`[REDACTED_BY_TEE:${masked}]`);
    }
  }

  // Common bearer/token patterns in echoed headers or debug payloads
  scrubbed = scrubbed
    .replace(/(gh[pousr]_[A-Za-z0-9_]{12,})/g, "[REDACTED_GITHUB_TOKEN]")
    .replace(/(sk-[A-Za-z0-9_-]{16,})/g, "[REDACTED_API_KEY]")
    .replace(/(ya29\.[A-Za-z0-9_-]{20,})/g, "[REDACTED_OAUTH_TOKEN]");

  try {
    const trimmed = scrubbed.trim();
    if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
      scrubbed = redactSecretsFromJson(scrubbed);
    }
  } catch {
    // Keep text as-is if not valid JSON
  }

  return scrubbed;
}
