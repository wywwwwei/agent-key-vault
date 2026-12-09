import type {
  SevSnpCollateral,
  SessionOrgDataClient,
  T3nClient,
} from "@terminal3/t3n-sdk";
import { ProfileSpiError } from "@agent-key-vault/profile-spi";

export type T3nEnvironment = "sandbox" | "testnet" | "production";

export interface T3nConnectionState {
  connected: boolean;
  environment: T3nEnvironment;
  nodeUrl: string;
  did?: string;
  attestationVerified: boolean;
  attestationSummary?: string;
  peerCount?: number;
  lastCheckedMs?: number;
  error?: string;
}

export interface RemoteTeeProxyInput {
  credentialId: string;
  credentialName: string;
  placeholder: string;
  method: string;
  url: string;
  headers: Record<string, string>;
  body?: string;
  policy: {
    allowedHosts: string[];
    flags: {
      readOnly: boolean;
      blockDelete: boolean;
    };
  };
}

export interface RemoteTeeProxyResult {
  status: number;
  body: string;
  remoteAttested?: boolean;
}

export type RemoteProxyExecutor = (
  input: RemoteTeeProxyInput
) => Promise<RemoteTeeProxyResult>;

const DEFAULT_T3N_NODE_URLS: Record<T3nEnvironment, string> = {
  sandbox: "https://sandbox.t3n.network",
  testnet: "https://testnet.t3n.network",
  production: "https://mainnet.t3n.network",
};

let sdkPromise: Promise<typeof import("@terminal3/t3n-sdk")> | null = null;
async function loadT3nSdk(): Promise<typeof import("@terminal3/t3n-sdk")> {
  if (!sdkPromise) {
    sdkPromise = import("@terminal3/t3n-sdk");
  }
  return sdkPromise;
}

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
  return DEFAULT_T3N_NODE_URLS[env];
}

export async function probeT3nEnclave(
  env: T3nEnvironment,
  customUrl?: string
): Promise<T3nConnectionState> {
  const nodeUrl = getT3nNodeUrl(env, customUrl);
  try {
    const sdk = await loadT3nSdk();
    sdk.setEnvironment(env);
    const resolvedUrl =
      customUrl && customUrl.trim() ? nodeUrl : sdk.NODE_URLS[env] ?? nodeUrl;

    const [attestation, encapsKey, trustAnchor] = await Promise.all([
      sdk.fetchDkgAttestation(resolvedUrl),
      sdk.fetchMlKemPublicKey(resolvedUrl).catch(() => undefined),
      sdk.resolveTrustAnchor(env).catch(() => ({ unsafe_trust_server: true as const })),
    ]);

    const peerCount = attestation?.peer_ids?.length ?? 0;
    const isUnsafe = "unsafe_trust_server" in trustAnchor;

    if (!attestation) {
      return {
        connected: false,
        environment: env,
        nodeUrl: resolvedUrl,
        attestationVerified: false,
        peerCount: 0,
        attestationSummary: "T3N node returned no DKG attestation; remaining fail closed.",
        lastCheckedMs: Date.now(),
      };
    }

    let attestationVerified = false;
    let verifyDetail = "unattested (no pinned TrustAnchor manifest available)";

    if (!isUnsafe && encapsKey) {
      const sevSnpCollateral: Record<string, SevSnpCollateral> = {};
      if (trustAnchor.sev_snp_product) {
        for (const [peerId, quoteB64] of Object.entries(attestation.quotes)) {
          const vendor = await sdk.detectQuoteVendor(quoteB64).catch(() => "unknown");
          if (vendor === "sev-snp") {
            sevSnpCollateral[peerId] = await sdk.fetchSevSnpCollateral(
              quoteB64,
              trustAnchor.sev_snp_product
            );
          }
        }
      }
      const verified = await sdk.verifyDkgAttestation(
        encapsKey,
        attestation.attestation_msg,
        attestation.peer_ids,
        attestation.quotes,
        trustAnchor,
        Object.keys(sevSnpCollateral).length > 0 ? sevSnpCollateral : undefined
      );
      attestationVerified = verified.valid;
      verifyDetail = verified.valid
        ? `hardware quotes cryptographically verified (${verified.valid_count}/${verified.expected_count} peers)`
        : `quote verification failed (${verified.error ?? "invalid quote"})`;
    }

    return {
      connected: true,
      environment: env,
      nodeUrl: resolvedUrl,
      attestationVerified,
      peerCount,
      attestationSummary: attestationVerified
        ? `T3 Hardware TEE verified (${peerCount} peers · ${verifyDetail})`
        : `T3N node reachable (${peerCount} peers · ${verifyDetail} — NOT verified TEE)`,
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
  const sdk = await loadT3nSdk();
  const nodeUrl =
    params.customUrl && params.customUrl.trim()
      ? params.customUrl.trim().replace(/\/+$/, "")
      : sdk.NODE_URLS[params.env] ?? getT3nNodeUrl(params.env);

  sdk.setEnvironment(params.env);

  const normalizedKey = params.ethPrivateKey.trim().startsWith("0x")
    ? params.ethPrivateKey.trim()
    : `0x${params.ethPrivateKey.trim()}`;

  const address = sdk.eth_get_address(normalizedKey);
  const wasmComponent = await sdk.loadWasmComponent();
  const trustAnchor = await sdk.resolveTrustAnchor(params.env).catch(() => ({
    unsafe_trust_server: true as const,
  }));

  const client = new sdk.T3nClient({
    baseUrl: nodeUrl,
    wasmComponent,
    trustAnchor,
    handlers: {
      EthSign: sdk.metamask_sign(address, undefined, normalizedKey),
    },
  });

  await client.handshake();
  const did = await client.authenticate(sdk.createEthAuthInput(address));
  const orgData = sdk.createOrgDataClientFromSession(client, nodeUrl);

  activeT3nSession = {
    client,
    orgData,
    did: did.value,
    baseUrl: nodeUrl,
    orgDid: params.orgDid?.trim() || undefined,
  };

  const isUnsafe = "unsafe_trust_server" in trustAnchor;
  const attestationVerified = !isUnsafe;
  return {
    connected: true,
    environment: params.env,
    nodeUrl,
    did: did.value,
    attestationVerified,
    attestationSummary: attestationVerified
      ? `Established attested T3 Hardware TEE channel via ML-KEM + SIWE (${did.value})`
      : `Connected to T3N via unsafe_trust_server (UNATTESTED — not verified hardware TEE) (${did.value})`,
    lastCheckedMs: Date.now(),
  };
}

export async function verifyT3nAgentApiKey(params: {
  env: T3nEnvironment;
  apiKey: string;
  customUrl?: string;
}): Promise<T3nConnectionState> {
  const sdk = await loadT3nSdk();
  const nodeUrl =
    params.customUrl && params.customUrl.trim()
      ? params.customUrl.trim().replace(/\/+$/, "")
      : sdk.NODE_URLS[params.env] ?? getT3nNodeUrl(params.env);
  const whoami = await sdk.discoverWhoami({
    baseUrl: nodeUrl,
    apiKey: params.apiKey.trim(),
  });
  return {
    connected: true,
    environment: params.env,
    nodeUrl,
    did: whoami.did,
    attestationVerified: false,
    attestationSummary: `T3N stateless Agent API Key verified over HTTPS (unattested — no hardware quote checked) (${whoami.did})`,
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

export async function executeT3nRemoteProxy(
  input: RemoteTeeProxyInput
): Promise<RemoteTeeProxyResult> {
  if (!activeT3nSession) {
    throw new ProfileSpiError(
      "PROFILE_NOT_ATTESTED",
      "t3-cloud",
      "T3N session is not active; cannot execute inside remote TEE."
    );
  }

  const rawResult = await activeT3nSession.client.execute({
    contract_id: "z:vault:proxy",
    function_name: "proxy-execute",
    input: {
      credential_id: input.credentialId,
      credential_name: input.credentialName,
      placeholder: input.placeholder,
      method: input.method,
      url: input.url,
      headers: input.headers,
      body: input.body,
      org_did: activeT3nSession.orgDid,
      allowed_hosts: input.policy.allowedHosts,
      read_only: input.policy.flags.readOnly,
      block_delete: input.policy.flags.blockDelete,
    },
  });

  const parsed = JSON.parse(rawResult) as { status?: number; body?: string };
  return {
    status: typeof parsed.status === "number" ? parsed.status : 200,
    body: typeof parsed.body === "string" ? parsed.body : rawResult,
    remoteAttested: true,
  };
}

/** Coordinates T3 discovery, authentication, attestation readiness, and strict fail-closed status */
export class T3ConnectionManager {
  private state: T3nConnectionState = {
    connected: false,
    environment: "testnet",
    nodeUrl: DEFAULT_T3N_NODE_URLS.testnet,
    attestationVerified: false,
  };
  private lastProbeState: T3nConnectionState | null = null;

  getState(): T3nConnectionState {
    return { ...this.state };
  }

  getLastProbeState(): T3nConnectionState | null {
    return this.lastProbeState ? { ...this.lastProbeState } : null;
  }

  async probe(env: T3nEnvironment, customUrl?: string): Promise<T3nConnectionState> {
    const probed = await probeT3nEnclave(env, customUrl);
    this.lastProbeState = probed;
    return probed;
  }

  async connectWithPrivateKey(params: {
    env: T3nEnvironment;
    ethPrivateKey: string;
    customUrl?: string;
    orgDid?: string;
  }): Promise<T3nConnectionState> {
    const connected = await connectT3nWithPrivateKey(params);
    this.state = connected;
    this.lastProbeState = connected;
    return connected;
  }

  async connectWithApiKey(params: {
    env: T3nEnvironment;
    apiKey: string;
    customUrl?: string;
  }): Promise<T3nConnectionState> {
    const verified = await verifyT3nAgentApiKey(params);
    this.state = verified;
    this.lastProbeState = verified;
    return verified;
  }

  disconnect(): void {
    disconnectT3nSession();
    this.state = {
      connected: false,
      environment: this.state.environment,
      nodeUrl: this.state.nodeUrl,
      attestationVerified: false,
    };
  }
}
