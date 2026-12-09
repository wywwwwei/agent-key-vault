import { createInterface } from "node:readline";
import { pathToFileURL } from "node:url";

export type ProviderHostCapability = "t3.probe" | "t3.connect" | "t3.execute" | "provider.health";

export interface ProviderHostRpcRequest {
  id: string;
  capability: ProviderHostCapability;
  capabilityToken: string;
  method: string;
  params?: Record<string, unknown>;
}

export interface ProviderHostRpcResponse {
  id: string;
  ok: boolean;
  result?: unknown;
  error?: { code: string; message: string };
}

export interface ProviderHostHandlerOptions {
  allowedCapabilities: Set<ProviderHostCapability>;
  expectedCapabilityToken?: string;
  handlers: Record<string, (params: Record<string, unknown>) => Promise<unknown> | unknown>;
}

/**
 * Isolated Provider Host request dispatcher (`AR09`):
 * Verifies exact capability grant before invoking third-party SDK handlers.
 * Never loads AuthorityDatabase, vault files, KEK, or DEK.
 */
export async function handleProviderHostRpc(
  req: ProviderHostRpcRequest,
  options: ProviderHostHandlerOptions
): Promise<ProviderHostRpcResponse> {
  if (
    options.expectedCapabilityToken &&
    req.capabilityToken !== options.expectedCapabilityToken
  ) {
    return {
      id: req.id,
      ok: false,
      error: {
        code: "PROVIDER_CAPABILITY_UNAUTHORIZED",
        message: "Rejected Provider Host call: invalid or missing capability token.",
      },
    };
  }

  if (!options.allowedCapabilities.has(req.capability)) {
    return {
      id: req.id,
      ok: false,
      error: {
        code: "PROVIDER_CAPABILITY_DENIED",
        message: `Capability "${req.capability}" was not granted to this Provider Host.`,
      },
    };
  }

  const handler = options.handlers[req.method];
  if (!handler) {
    return {
      id: req.id,
      ok: false,
      error: {
        code: "PROVIDER_METHOD_NOT_FOUND",
        message: `Unsupported Provider Host method "${req.method}"`,
      },
    };
  }

  try {
    const result = await handler(req.params ?? {});
    return { id: req.id, ok: true, result };
  } catch (err) {
    return {
      id: req.id,
      ok: false,
      error: {
        code: "PROVIDER_EXECUTION_ERROR",
        message: err instanceof Error ? err.message : String(err),
      },
    };
  }
}

export function startProviderHostStdioLoop(options: ProviderHostHandlerOptions): void {
  const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed: ProviderHostRpcRequest;
    try {
      parsed = JSON.parse(trimmed) as ProviderHostRpcRequest;
    } catch {
      process.stdout.write(
        `${JSON.stringify({
          id: "unknown",
          ok: false,
          error: { code: "INVALID_JSON", message: "Malformed JSON-RPC request" },
        } satisfies ProviderHostRpcResponse)}\n`
      );
      return;
    }
    void handleProviderHostRpc(parsed, options).then((resp) => {
      process.stdout.write(`${JSON.stringify(resp)}\n`);
    });
  });
}

if (
  typeof process !== "undefined" &&
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  const token = process.env.AKV_PROVIDER_CAPABILITY_TOKEN || "";
  const rawCaps = (process.env.AKV_PROVIDER_CAPABILITIES || "provider.health")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean) as ProviderHostCapability[];

  startProviderHostStdioLoop({
    expectedCapabilityToken: token || undefined,
    allowedCapabilities: new Set<ProviderHostCapability>(rawCaps),
    handlers: {
      health: () => ({
        isolated: true,
        pid: process.pid,
        hasVaultEnvLeak: Boolean(
          process.env.AGENT_VAULT_PASSWORD ||
            process.env.AGENT_VAULT_ADMIN_TOKEN ||
            process.env.AGENT_VAULT_PATH
        ),
        grantedCapabilities: rawCaps,
      }),
    },
  });
}
