import { chmodSync, unlinkSync } from "node:fs";
import * as net from "node:net";
import { createInterface } from "node:readline";
import type { TokenScope } from "@agent-key-vault/client-vaultd-api";

export const CORE_TRANSPORT_PROTOCOL_VERSION = 1;
export const DEFAULT_UDS_MAX_MESSAGE_BYTES = 2 * 1024 * 1024; // 2 MiB
export const DEFAULT_UDS_TIMEOUT_MS = 15_000;
export const DEFAULT_UDS_MAX_CONCURRENT = 64;

export interface GatewayAuthenticatedSession {
  sessionId: string;
  label: string;
  scope: TokenScope;
  createdAtMs: number;
  expiresAtMs?: number;
  revokedAtMs?: number;
  lastUsedAtMs?: number;
}

export interface CoreCommandContext {
  requestId: string;
  session: GatewayAuthenticatedSession;
  authorityId: string;
  agentIdOverride?: string;
}

export interface CoreCommandRequest {
  action:
    | "health"
    | "setupMcp"
    | "status"
    | "init"
    | "unlock"
    | "lock"
    | "setIdleTimeout"
    | "changePassword"
    | "rotateDek"
    | "capabilities"
    | "listSecrets"
    | "addSecret"
    | "updatePolicy"
    | "deleteSecret"
    | "executeProxy"
    | "profilesList"
    | "profilesSetDefault"
    | "profilesT3Status"
    | "profilesT3Probe"
    | "profilesT3ConnectEth"
    | "profilesT3ConnectApiKey"
    | "profilesT3Disconnect"
    | "migrateCredential"
    | "uiSession"
    | "tokensList"
    | "tokensIssue"
    | "tokensRevoke"
    | "tokensRotate"
    | "auditAdminPage"
    | "auditCallerScope"
    | "auditVerify"
    | "auditSimulateTamper";
  ctx: CoreCommandContext;
  params?: Record<string, unknown>;
}

export interface CoreCommandError {
  statusCode: number;
  code: string;
  message: string;
  profileId?: string;
}

export type CoreCommandResult =
  | { ok: true; statusCode?: number; data: Record<string, unknown> }
  | { ok: false; error: CoreCommandError };

/**
 * Exclusive transport boundary between HTTP/Static Gateway and Authority Core.
 * Transfers serializable commands/DTOs ONLY — never DEK, KEK, or SealedSecretRecord.
 */
export interface CoreAuthorityPort {
  readonly authorityId: string;
  authenticateBearer(authorizationHeader?: string): Promise<GatewayAuthenticatedSession | null>;
  dispatch(req: CoreCommandRequest): Promise<CoreCommandResult>;
}

export class InProcessCoreTransport implements CoreAuthorityPort {
  constructor(
    readonly authorityId: string,
    private readonly authenticator: (
      authorizationHeader?: string
    ) => Promise<GatewayAuthenticatedSession | null> | GatewayAuthenticatedSession | null,
    private readonly handler: (req: CoreCommandRequest) => Promise<CoreCommandResult>
  ) {}

  async authenticateBearer(
    authorizationHeader?: string
  ): Promise<GatewayAuthenticatedSession | null> {
    return this.authenticator(authorizationHeader);
  }

  dispatch(req: CoreCommandRequest): Promise<CoreCommandResult> {
    return this.handler(req);
  }
}

interface UdsEnvelope {
  protocolVersion: number;
  id: string;
  kind: "auth" | "dispatch";
  authorizationHeader?: string;
  command?: CoreCommandRequest;
}

interface UdsReply {
  protocolVersion: number;
  id: string;
  session?: GatewayAuthenticatedSession | null;
  result?: CoreCommandResult;
  error?: CoreCommandError;
}

export interface UdsTransportOptions {
  maxMessageBytes?: number;
  timeoutMs?: number;
  maxConcurrent?: number;
}

/**
 * Unix Domain Socket / Named Pipe Core server enforcing `0600` owner-only permissions,
 * protocol version checks, frame size limits, concurrency bounds, and malformed frame rejection (`AO-P1-01`).
 */
export class UdsCoreServer {
  private server: net.Server | null = null;
  private inFlight = 0;
  private readonly maxMessageBytes: number;
  private readonly maxConcurrent: number;

  constructor(
    private readonly socketPath: string,
    private readonly core: CoreAuthorityPort,
    options: UdsTransportOptions = {}
  ) {
    this.maxMessageBytes = options.maxMessageBytes ?? DEFAULT_UDS_MAX_MESSAGE_BYTES;
    this.maxConcurrent = options.maxConcurrent ?? DEFAULT_UDS_MAX_CONCURRENT;
  }

  async start(): Promise<void> {
    try {
      unlinkSync(this.socketPath);
    } catch {
      // ignore if socket does not exist
    }

    this.server = net.createServer((socket) => {
      const rl = createInterface({ input: socket, crlfDelay: Infinity });
      rl.on("line", (line) => {
        if (Buffer.byteLength(line, "utf8") > this.maxMessageBytes) {
          socket.write(
            `${JSON.stringify({
              protocolVersion: CORE_TRANSPORT_PROTOCOL_VERSION,
              id: "oversized",
              error: {
                statusCode: 413,
                code: "UDS_FRAME_TOO_LARGE",
                message: `UDS frame exceeds maxMessageBytes (${this.maxMessageBytes})`,
              },
            } satisfies UdsReply)}\n`
          );
          socket.end();
          return;
        }
        const trimmed = line.trim();
        if (!trimmed) return;
        let msg: UdsEnvelope;
        try {
          msg = JSON.parse(trimmed) as UdsEnvelope;
        } catch {
          socket.write(
            `${JSON.stringify({
              protocolVersion: CORE_TRANSPORT_PROTOCOL_VERSION,
              id: "malformed",
              error: {
                statusCode: 400,
                code: "UDS_MALFORMED_FRAME",
                message: "Malformed JSON frame on UDS transport",
              },
            } satisfies UdsReply)}\n`
          );
          return;
        }

        if (msg.protocolVersion !== CORE_TRANSPORT_PROTOCOL_VERSION) {
          socket.write(
            `${JSON.stringify({
              protocolVersion: CORE_TRANSPORT_PROTOCOL_VERSION,
              id: msg.id || "unknown",
              error: {
                statusCode: 400,
                code: "UDS_PROTOCOL_MISMATCH",
                message: `Unsupported UDS protocolVersion=${String(msg.protocolVersion)}`,
              },
            } satisfies UdsReply)}\n`
          );
          return;
        }

        if (this.inFlight >= this.maxConcurrent) {
          socket.write(
            `${JSON.stringify({
              protocolVersion: CORE_TRANSPORT_PROTOCOL_VERSION,
              id: msg.id,
              error: {
                statusCode: 503,
                code: "UDS_CONCURRENCY_LIMIT",
                message: "UDS Core concurrency limit exceeded",
              },
            } satisfies UdsReply)}\n`
          );
          return;
        }

        this.inFlight += 1;
        const done = () => {
          this.inFlight = Math.max(0, this.inFlight - 1);
        };

        if (msg.kind === "auth") {
          void this.core
            .authenticateBearer(msg.authorizationHeader)
            .then((session) => {
              socket.write(
                `${JSON.stringify({
                  protocolVersion: CORE_TRANSPORT_PROTOCOL_VERSION,
                  id: msg.id,
                  session,
                } satisfies UdsReply)}\n`
              );
            })
            .catch((err) => {
              socket.write(
                `${JSON.stringify({
                  protocolVersion: CORE_TRANSPORT_PROTOCOL_VERSION,
                  id: msg.id,
                  error: {
                    statusCode: 500,
                    code: "UDS_AUTH_ERROR",
                    message: err instanceof Error ? err.message : String(err),
                  },
                } satisfies UdsReply)}\n`
              );
            })
            .finally(done);
        } else if (msg.kind === "dispatch" && msg.command) {
          void this.core
            .dispatch(msg.command)
            .then((result) => {
              socket.write(
                `${JSON.stringify({
                  protocolVersion: CORE_TRANSPORT_PROTOCOL_VERSION,
                  id: msg.id,
                  result,
                } satisfies UdsReply)}\n`
              );
            })
            .catch((err) => {
              socket.write(
                `${JSON.stringify({
                  protocolVersion: CORE_TRANSPORT_PROTOCOL_VERSION,
                  id: msg.id,
                  error: {
                    statusCode: 500,
                    code: "UDS_DISPATCH_ERROR",
                    message: err instanceof Error ? err.message : String(err),
                  },
                } satisfies UdsReply)}\n`
              );
            })
            .finally(done);
        } else {
          done();
          socket.write(
            `${JSON.stringify({
              protocolVersion: CORE_TRANSPORT_PROTOCOL_VERSION,
              id: msg.id || "unknown",
              error: {
                statusCode: 400,
                code: "UDS_INVALID_KIND",
                message: "Invalid UDS envelope kind",
              },
            } satisfies UdsReply)}\n`
          );
        }
      });
    });

    await new Promise<void>((resolve, reject) => {
      this.server!.once("error", reject);
      this.server!.listen(this.socketPath, () => {
        if (!this.socketPath.startsWith("\\\\.\\pipe\\")) {
          try {
            chmodSync(this.socketPath, 0o600);
          } catch {
            // ignore platform without posix chmod on sockets
          }
        }
        resolve();
      });
    });
  }

  async close(): Promise<void> {
    if (!this.server) return;
    await new Promise<void>((resolve) => {
      this.server!.close(() => resolve());
    });
    this.server = null;
    try {
      unlinkSync(this.socketPath);
    } catch {
      // ignore
    }
  }
}

export class UdsCoreClient implements CoreAuthorityPort {
  private nextId = 1;
  private readonly maxMessageBytes: number;
  private readonly timeoutMs: number;

  constructor(
    readonly authorityId: string,
    private readonly socketPath: string,
    options: UdsTransportOptions = {}
  ) {
    this.maxMessageBytes = options.maxMessageBytes ?? DEFAULT_UDS_MAX_MESSAGE_BYTES;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_UDS_TIMEOUT_MS;
  }

  private request(envelope: Omit<UdsEnvelope, "id" | "protocolVersion">): Promise<UdsReply> {
    const id = `uds_${this.nextId++}`;
    const serialized = `${JSON.stringify({
      ...envelope,
      protocolVersion: CORE_TRANSPORT_PROTOCOL_VERSION,
      id,
    } satisfies UdsEnvelope)}\n`;

    if (Buffer.byteLength(serialized, "utf8") > this.maxMessageBytes) {
      return Promise.reject(
        new Error(`UDS request exceeds maxMessageBytes (${this.maxMessageBytes})`)
      );
    }

    return new Promise((resolve, reject) => {
      const socket = net.createConnection(this.socketPath, () => {
        socket.write(serialized);
      });
      const rl = createInterface({ input: socket, crlfDelay: Infinity });
      const timer = setTimeout(() => {
        rl.close();
        socket.destroy();
        reject(new Error(`UDS Core request timed out after ${this.timeoutMs}ms`));
      }, this.timeoutMs);

      socket.once("error", (err) => {
        clearTimeout(timer);
        rl.close();
        reject(err);
      });
      rl.once("line", (line) => {
        clearTimeout(timer);
        rl.close();
        socket.end();
        try {
          const parsed = JSON.parse(line) as UdsReply;
          if (parsed.error) {
            reject(new Error(`[${parsed.error.code}] ${parsed.error.message}`));
            return;
          }
          resolve(parsed);
        } catch (err) {
          reject(err);
        }
      });
    });
  }

  async authenticateBearer(
    authorizationHeader?: string
  ): Promise<GatewayAuthenticatedSession | null> {
    const reply = await this.request({
      kind: "auth",
      authorizationHeader,
    });
    return reply.session ?? null;
  }

  async dispatch(command: CoreCommandRequest): Promise<CoreCommandResult> {
    const reply = await this.request({
      kind: "dispatch",
      command,
    });
    return (
      reply.result ?? {
        ok: false,
        error: {
          statusCode: 500,
          code: "CORE_TRANSPORT_ERROR",
          message: "Empty response from Authority Core UDS transport",
        },
      }
    );
  }
}
