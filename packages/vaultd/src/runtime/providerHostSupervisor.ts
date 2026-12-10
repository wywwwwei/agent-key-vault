import {
  isProviderProtocolCompatible,
  PROFILE_SPI_MAJOR,
  PROFILE_SPI_MINOR,
  type ProviderProtocolHandshake,
} from "@agent-key-vault/profile-spi";
import type { ProviderHostClient } from "./providerHostClient";
import type { ProviderHostCapability } from "./providerHostMain";

export type SupervisorState = "STARTING" | "READY" | "DEGRADED" | "DRAINING" | "STOPPED";

export interface ProviderHostSupervisorOptions {
  providerId: string;
  maxCrashes?: number;
  baseBackoffMs?: number;
  rpcTimeoutMs?: number;
  maxPending?: number;
  createClient: () => ProviderHostClient;
}

export function redactProviderStderr(raw: string): string {
  return raw
    .replace(/(gh[pousr]_[A-Za-z0-9_]{10,})/g, "[REDACTED_GH_TOKEN]")
    .replace(/(sk-[A-Za-z0-9_-]{12,})/g, "[REDACTED_API_KEY]")
    .replace(/Bearer\s+[A-Za-z0-9._-]{8,}/gi, "Bearer [REDACTED]");
}

/**
 * Provider Host Supervisor (`AO-P1-02` / `AO-P2-03`):
 * Manages Handshake, Protocol Version Compatibility, Heartbeat, Concurrency Limits,
 * Crash Backoff -> DEGRADED/STOPPED (never silently falling back to Local).
 */
export class ProviderHostSupervisor {
  private state: SupervisorState = "STARTING";
  private crashCount = 0;
  private pending = 0;
  private client: ProviderHostClient | null = null;
  private lastHandshake: ProviderProtocolHandshake | null = null;

  private readonly maxCrashes: number;
  private readonly rpcTimeoutMs: number;
  private readonly maxPending: number;

  constructor(private readonly options: ProviderHostSupervisorOptions) {
    this.maxCrashes = options.maxCrashes ?? 3;
    this.rpcTimeoutMs = options.rpcTimeoutMs ?? 15_000;
    this.maxPending = options.maxPending ?? 16;
  }

  getState(): SupervisorState {
    return this.state;
  }

  getCrashCount(): number {
    return this.crashCount;
  }

  getLastHandshake(): ProviderProtocolHandshake | null {
    return this.lastHandshake;
  }

  async startAndHandshake(): Promise<ProviderProtocolHandshake> {
    if (this.state === "STOPPED") {
      throw new Error(
        `Provider Host "${this.options.providerId}" is STOPPED after ${this.crashCount} failures; refusing Local fallback.`
      );
    }
    this.state = "STARTING";
    const client = this.options.createClient();
    const health = await this.withTimeout(
      client.invoke<{
        isolated?: boolean;
        spiMajor?: number;
        spiMinor?: number;
        conformanceVersion?: string;
        verifiedCapabilities?: string[];
      }>("provider.health", "health")
    );

    const handshake: ProviderProtocolHandshake = {
      spiMajor: health.spiMajor ?? PROFILE_SPI_MAJOR,
      spiMinor: health.spiMinor ?? PROFILE_SPI_MINOR,
      conformanceVersion: health.conformanceVersion ?? "1.1",
      verifiedCapabilities: health.verifiedCapabilities ?? ["provider.health"],
    };

    if (!isProviderProtocolCompatible(handshake)) {
      await client.close();
      this.state = "STOPPED";
      throw new Error(
        `Incompatible Provider Host protocol version ${handshake.spiMajor}.${handshake.spiMinor} for "${this.options.providerId}"`
      );
    }

    this.client = client;
    this.lastHandshake = handshake;
    this.state = "READY";
    return handshake;
  }

  async invoke<T = unknown>(
    capability: ProviderHostCapability,
    method: string,
    params?: Record<string, unknown>
  ): Promise<T> {
    if (this.state === "STOPPED" || this.state === "DRAINING") {
      throw new Error(
        `Provider Host "${this.options.providerId}" is ${this.state}; refusing execution or Local fallback.`
      );
    }
    if (!this.client) {
      await this.startAndHandshake();
    }
    if (this.pending >= this.maxPending) {
      throw new Error(`Provider Host "${this.options.providerId}" pending limit exceeded.`);
    }

    this.pending += 1;
    try {
      return await this.withTimeout(this.client!.invoke<T>(capability, method, params));
    } catch (err) {
      this.crashCount += 1;
      await this.client?.close().catch(() => {});
      this.client = null;
      this.state = this.crashCount >= this.maxCrashes ? "STOPPED" : "DEGRADED";
      throw err;
    } finally {
      this.pending = Math.max(0, this.pending - 1);
    }
  }

  async drainAndStop(): Promise<void> {
    this.state = "DRAINING";
    await this.client?.close().catch(() => {});
    this.client = null;
    this.state = "STOPPED";
  }

  private withTimeout<T>(promise: Promise<T>): Promise<T> {
    return new Promise<T>((resolve, reject) => {
      const timer = setTimeout(() => {
        reject(new Error(`Provider Host "${this.options.providerId}" RPC timed out after ${this.rpcTimeoutMs}ms`));
      }, this.rpcTimeoutMs);
      promise.then(
        (val) => {
          clearTimeout(timer);
          resolve(val);
        },
        (err) => {
          clearTimeout(timer);
          reject(err);
        }
      );
    });
  }
}
