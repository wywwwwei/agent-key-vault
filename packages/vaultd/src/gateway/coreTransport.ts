import { chmodSync, unlinkSync } from "node:fs";
import * as net from "node:net";
import { createInterface } from "node:readline";
import type { TokenScope } from "@agent-key-vault/client-vaultd-api";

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
  id: string;
  kind: "auth" | "dispatch";
  authorizationHeader?: string;
  command?: CoreCommandRequest;
}

interface UdsReply {
  id: string;
  session?: GatewayAuthenticatedSession | null;
  result?: CoreCommandResult;
}

/**
 * Unix Domain Socket / Named Pipe Core server enforcing `0600` owner-only permissions on UNIX sockets.
 */
export class UdsCoreServer {
  private server: net.Server | null = null;

  constructor(
    private readonly socketPath: string,
    private readonly core: CoreAuthorityPort
  ) {}

  async start(): Promise<void> {
    try {
      unlinkSync(this.socketPath);
    } catch {
      // ignore if socket does not exist
    }

    this.server = net.createServer((socket) => {
      const rl = createInterface({ input: socket, crlfDelay: Infinity });
      rl.on("line", (line) => {
        const trimmed = line.trim();
        if (!trimmed) return;
        let msg: UdsEnvelope;
        try {
          msg = JSON.parse(trimmed) as UdsEnvelope;
        } catch {
          return;
        }
        if (msg.kind === "auth") {
          void this.core.authenticateBearer(msg.authorizationHeader).then((session) => {
            socket.write(`${JSON.stringify({ id: msg.id, session } satisfies UdsReply)}\n`);
          });
        } else if (msg.kind === "dispatch" && msg.command) {
          void this.core.dispatch(msg.command).then((result) => {
            socket.write(`${JSON.stringify({ id: msg.id, result } satisfies UdsReply)}\n`);
          });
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

  constructor(
    readonly authorityId: string,
    private readonly socketPath: string
  ) {}

  private request(envelope: Omit<UdsEnvelope, "id">): Promise<UdsReply> {
    const id = `uds_${this.nextId++}`;
    return new Promise((resolve, reject) => {
      const socket = net.createConnection(this.socketPath, () => {
        socket.write(`${JSON.stringify({ ...envelope, id } satisfies UdsEnvelope)}\n`);
      });
      const rl = createInterface({ input: socket, crlfDelay: Infinity });
      socket.once("error", (err) => {
        rl.close();
        reject(err);
      });
      rl.once("line", (line) => {
        rl.close();
        socket.end();
        try {
          resolve(JSON.parse(line) as UdsReply);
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
