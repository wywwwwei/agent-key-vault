import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { createInterface } from "node:readline";
import {
  handleProviderHostRpc,
  type ProviderHostCapability,
  type ProviderHostHandlerOptions,
  type ProviderHostRpcRequest,
  type ProviderHostRpcResponse,
} from "./providerHostMain";

const STRIPPED_AUTHORITY_ENV_KEYS = [
  "AGENT_VAULT_PASSWORD",
  "AGENT_VAULT_PATH",
  "T3_VAULT_PATH",
  "AGENT_VAULT_ADMIN_TOKEN",
  "AGENT_VAULT_AGENT_TOKEN",
];

/**
 * Builds a stripped subprocess environment guaranteeing that isolated Provider Hosts
 * never inherit Authority credentials, paths, or admin/agent bearer tokens.
 */
export function buildSanitizedProviderEnv(
  baseEnv: NodeJS.ProcessEnv = process.env,
  extra: Record<string, string> = {}
): Record<string, string> {
  const clean: Record<string, string> = {};
  for (const [k, v] of Object.entries(baseEnv)) {
    if (v === undefined) continue;
    if (STRIPPED_AUTHORITY_ENV_KEYS.includes(k)) continue;
    clean[k] = v;
  }
  return { ...clean, ...extra };
}

export class ProviderHostError extends Error {
  constructor(
    readonly code: string,
    message: string
  ) {
    super(message);
    this.name = "ProviderHostError";
  }
}

export interface ProviderHostClient {
  invoke<T = unknown>(
    capability: ProviderHostCapability,
    method: string,
    params?: Record<string, unknown>
  ): Promise<T>;
  close(): Promise<void>;
}

/**
 * In-memory capability-verified Provider Host transport (for lightweight SDK isolation tests).
 */
export function createScopedProviderHostClient(
  allowedCapabilities: ProviderHostCapability[],
  handlers: ProviderHostHandlerOptions["handlers"]
): ProviderHostClient {
  const capabilityToken = randomBytes(24).toString("base64url");
  const options: ProviderHostHandlerOptions = {
    expectedCapabilityToken: capabilityToken,
    allowedCapabilities: new Set(allowedCapabilities),
    handlers,
  };

  return {
    async invoke<T>(
      capability: ProviderHostCapability,
      method: string,
      params?: Record<string, unknown>
    ): Promise<T> {
      const resp = await handleProviderHostRpc(
        {
          id: randomUUID(),
          capability,
          capabilityToken,
          method,
          params,
        },
        options
      );
      if (!resp.ok) {
        throw new ProviderHostError(
          resp.error?.code || "PROVIDER_ERROR",
          resp.error?.message || "Provider host failed"
        );
      }
      return resp.result as T;
    },
    async close(): Promise<void> {
      // no-op for in-process scoped host
    },
  };
}

/**
 * Subprocess Provider Host transport over stdio JSON-RPC with sanitized environment (`AR09`).
 */
export function spawnProviderHostProcess(params: {
  entryScriptPath: string;
  allowedCapabilities: ProviderHostCapability[];
  execArgv?: string[];
}): ProviderHostClient {
  const capabilityToken = randomBytes(24).toString("base64url");
  const child: ChildProcessWithoutNullStreams = spawn(
    process.execPath,
    [...(params.execArgv ?? []), params.entryScriptPath],
    {
      stdio: ["pipe", "pipe", "pipe"],
      env: buildSanitizedProviderEnv(process.env, {
        AKV_PROVIDER_CAPABILITY_TOKEN: capabilityToken,
        AKV_PROVIDER_CAPABILITIES: params.allowedCapabilities.join(","),
      }),
    }
  );

  const pending = new Map<
    string,
    { resolve: (value: ProviderHostRpcResponse) => void; reject: (err: Error) => void }
  >();
  const rl = createInterface({ input: child.stdout, crlfDelay: Infinity });
  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const resp = JSON.parse(trimmed) as ProviderHostRpcResponse;
      const waiter = pending.get(resp.id);
      if (waiter) {
        pending.delete(resp.id);
        waiter.resolve(resp);
      }
    } catch {
      // ignore non-protocol stdout noise
    }
  });

  child.once("exit", (code) => {
    for (const [id, waiter] of pending.entries()) {
      pending.delete(id);
      waiter.reject(new Error(`Provider host process exited (code=${code ?? "null"})`));
    }
  });

  return {
    async invoke<T>(
      capability: ProviderHostCapability,
      method: string,
      args?: Record<string, unknown>
    ): Promise<T> {
      const id = randomUUID();
      const req: ProviderHostRpcRequest = {
        id,
        capability,
        capabilityToken,
        method,
        params: args,
      };
      const resp = await new Promise<ProviderHostRpcResponse>((resolve, reject) => {
        pending.set(id, { resolve, reject });
        child.stdin.write(`${JSON.stringify(req)}\n`, (err) => {
          if (err) {
            pending.delete(id);
            reject(err);
          }
        });
      });
      if (!resp.ok) {
        throw new ProviderHostError(
          resp.error?.code || "PROVIDER_ERROR",
          resp.error?.message || "Provider host failed"
        );
      }
      return resp.result as T;
    },
    async close(): Promise<void> {
      rl.close();
      if (!child.killed) {
        child.kill("SIGTERM");
      }
    },
  };
}
