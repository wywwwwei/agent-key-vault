import {
  NODE_URLS,
  SevSnpCollateral,
  SessionOrgDataClient,
  T3nClient,
  createEthAuthInput,
  createOrgDataClientFromSession,
  detectQuoteVendor,
  discoverWhoami,
  eth_get_address,
  fetchDkgAttestation,
  fetchMlKemPublicKey,
  fetchSevSnpCollateral,
  loadWasmComponent,
  maskKeyMaterial,
  metamask_sign,
  redactSecretsFromJson,
  resolveTrustAnchor,
  setEnvironment,
  verifyDkgAttestation,
} from "@terminal3/t3n-sdk";
import { bytesToBase64 } from "./crypto";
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
    const [attestation, encapsKey, trustAnchor] = await Promise.all([
      fetchDkgAttestation(nodeUrl),
      fetchMlKemPublicKey(nodeUrl).catch(() => undefined),
      resolveTrustAnchor(env).catch(() => ({ unsafe_trust_server: true as const })),
    ]);

    const peerCount = attestation?.peer_ids?.length ?? 0;
    const isUnsafe = "unsafe_trust_server" in trustAnchor;

    if (!attestation) {
      return {
        connected: false,
        environment: env,
        nodeUrl,
        attestationVerified: false,
        peerCount: 0,
        attestationSummary: "T3N node returned no DKG attestation; remaining on Local Vault.",
        lastCheckedMs: Date.now(),
      };
    }

    let attestationVerified = false;
    let verifyDetail = "unattested (no pinned TrustAnchor manifest available)";

    if (!isUnsafe && encapsKey) {
      const sevSnpCollateral: Record<string, SevSnpCollateral> = {};
      if (trustAnchor.sev_snp_product) {
        for (const [peerId, quoteB64] of Object.entries(attestation.quotes)) {
          const vendor = await detectQuoteVendor(quoteB64).catch(() => "unknown");
          if (vendor === "sev-snp") {
            sevSnpCollateral[peerId] = await fetchSevSnpCollateral(
              quoteB64,
              trustAnchor.sev_snp_product
            );
          }
        }
      }
      const verified = await verifyDkgAttestation(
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
      nodeUrl,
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

/**
 * Defense-in-depth response scrubber: strips accidentally echoed secrets (raw,
 * JSON-escaped, URL-encoded, Base64/Base64url) before returning upstream HTTP
 * responses to the AI Planner.
 *
 * NOTE: Response scrubbing is strictly a defense-in-depth layer, NOT the core
 * security boundary (an adversarial upstream could encode or split a secret in
 * arbitrary ways). Core security relies on never exposing raw credentials to the
 * Agent and enforcing pre-unseal policy, Egress Allowlist, and SSRF guards.
 */
export function scrubResponseForAgent(
  rawText: string,
  knownPlaintextSecrets: string[]
): string {
  let scrubbed = rawText;

  for (const secret of knownPlaintextSecrets) {
    if (!secret || secret.length < 6) continue;
    const masked = maskKeyMaterial(secret);
    const replacement = `[REDACTED_BY_VAULT:${masked}]`;

    const variants = new Set<string>([secret]);
    const jsonEscaped = JSON.stringify(secret).slice(1, -1);
    if (jsonEscaped && jsonEscaped.length >= 6) variants.add(jsonEscaped);
    const slashEscaped = secret.replace(/\//g, "\\/");
    if (slashEscaped && slashEscaped.length >= 6) variants.add(slashEscaped);
    const urlEncoded = encodeURIComponent(secret);
    if (urlEncoded && urlEncoded.length >= 6) variants.add(urlEncoded);
    const uriEncoded = encodeURI(secret);
    if (uriEncoded && uriEncoded.length >= 6) variants.add(uriEncoded);

    const b64 = bytesToBase64(new TextEncoder().encode(secret));
    if (b64 && b64.length >= 8) {
      variants.add(b64);
      variants.add(b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""));
    }

    for (const variant of variants) {
      if (scrubbed.includes(variant)) {
        scrubbed = scrubbed.split(variant).join(replacement);
      }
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
