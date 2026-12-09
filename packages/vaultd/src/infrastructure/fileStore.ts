import {
  chmodSync,
  closeSync,
  constants,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import {
  VAULT_AUDIT_JOURNAL_STORAGE_KEY,
  VAULT_ENVELOPE_STORAGE_KEY,
  type KeyValueStore,
} from "./storage";
import {
  VaultCorruptedError,
  VaultFilePermissionError,
  VaultFileReadError,
  VaultVersionConflictError,
} from "../domain/types";

export { VAULT_ENVELOPE_STORAGE_KEY };

export function expandTildePath(rawPath: string): string {
  const trimmed = rawPath.trim();
  if (trimmed === "~") {
    return homedir();
  }
  if (trimmed.startsWith("~/") || trimmed.startsWith("~\\")) {
    return join(homedir(), trimmed.slice(2));
  }
  return trimmed;
}

export function getDefaultVaultFilePath(): string {
  const envPath = process.env.AGENT_VAULT_PATH || process.env.T3_VAULT_PATH;
  if (envPath && envPath.trim()) {
    return expandTildePath(envPath);
  }
  return join(homedir(), ".agent-key-vault", "vault.json");
}

export interface FileStoreOptions {
  lockTimeoutMs?: number;
  staleLockMs?: number;
}

export interface VaultRecoveryInspection {
  exists: boolean;
  status: "ok" | "missing" | "corrupted" | "permission_error" | "read_error";
  errorCode?: string;
  errorMessage?: string;
  rawByteLength?: number;
  rawPreview?: string;
}

function getErrnoCode(err: unknown): string | undefined {
  if (err && typeof err === "object" && "code" in err) {
    const code = (err as { code?: unknown }).code;
    return typeof code === "string" ? code : undefined;
  }
  return undefined;
}

function isProcessAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    const code = getErrnoCode(err);
    // EPERM means process exists under another user
    return code === "EPERM";
  }
}

function sleepMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Hardened atomic file-backed KeyValueStore:
 * - Enforces `0o700` directory and `0o600` file permissions.
 * - Uses temp-file write + `fsyncSync` + atomic `renameSync` (+ best-effort dir `fsyncSync`).
 * - Coordinates concurrent writers (Web UI bridge, MCP server, CLI) via exclusive `.lock` file + in-process mutex.
 * - Enforces optimistic concurrency (`revision`) on `VaultEnvelopeV2` writes to prevent silent lost updates.
 * - Distinguishes `ENOENT`, `EACCES`/`EPERM`, general I/O errors, and malformed JSON (`VaultCorruptedError`);
 *   never silently converts read/corruption errors into an empty vault.
 */
export class FileKeyValueStore implements KeyValueStore {
  readonly filePath: string;
  readonly auditFilePath: string;
  private readonly lockPath: string;
  private readonly lockTimeoutMs: number;
  private readonly staleLockMs: number;
  private inProcessQueue: Promise<void> = Promise.resolve();

  constructor(
    filePath: string = getDefaultVaultFilePath(),
    options: FileStoreOptions = {}
  ) {
    this.filePath = filePath;
    this.auditFilePath = `${filePath}.audit.json`;
    this.lockPath = `${filePath}.lock`;
    this.lockTimeoutMs = options.lockTimeoutMs ?? 5_000;
    this.staleLockMs = options.staleLockMs ?? 15_000;
  }

  private ensureDirSecure(): string {
    const dir = dirname(this.filePath);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    try {
      chmodSync(dir, 0o700);
    } catch {
      // Ignore on filesystems without POSIX chmod
    }
    return dir;
  }

  private async withWriteLock<T>(fn: () => Promise<T> | T): Promise<T> {
    let releaseQueue!: () => void;
    const prev = this.inProcessQueue;
    this.inProcessQueue = new Promise<void>((resolve) => {
      releaseQueue = resolve;
    });

    await prev;

    try {
      this.ensureDirSecure();
      const deadline = Date.now() + this.lockTimeoutMs;
      let lockToken = `${process.pid}_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;

      while (true) {
        try {
          const fd = openSync(this.lockPath, "wx", 0o600);
          try {
            writeFileSync(
              fd,
              JSON.stringify({ pid: process.pid, token: lockToken, acquiredAtMs: Date.now() }),
              "utf8"
            );
            fsyncSync(fd);
          } finally {
            closeSync(fd);
          }
          break;
        } catch (err) {
          const code = getErrnoCode(err);
          if (code === "EACCES" || code === "EPERM") {
            throw new VaultFilePermissionError(
              `Permission denied acquiring lock for vault: ${this.filePath}`
            );
          }
          if (code !== "EEXIST") {
            throw new VaultFileReadError(
              `Failed to acquire lock for vault (${code ?? "UNKNOWN"}): ${err instanceof Error ? err.message : String(err)}`
            );
          }

          // Check for stale lock
          try {
            const rawLock = readFileSync(this.lockPath, "utf8");
            const lockMeta = JSON.parse(rawLock) as { pid?: number; acquiredAtMs?: number };
            const ageMs =
              typeof lockMeta.acquiredAtMs === "number"
                ? Date.now() - lockMeta.acquiredAtMs
                : Date.now() - statSync(this.lockPath).mtimeMs;
            const deadPid = typeof lockMeta.pid === "number" && !isProcessAlive(lockMeta.pid);
            if (deadPid || ageMs > this.staleLockMs) {
              try {
                unlinkSync(this.lockPath);
              } catch {
                // Another contender may have unlinked it
              }
              continue;
            }
          } catch {
            try {
              const ageMs = Date.now() - statSync(this.lockPath).mtimeMs;
              if (ageMs > this.staleLockMs) {
                unlinkSync(this.lockPath);
                continue;
              }
            } catch {
              // Lock disappeared between EEXIST and stat; retry immediately
              continue;
            }
          }

          if (Date.now() >= deadline) {
            throw new VaultFileReadError(
              `Timed out waiting for concurrent vault write lock (${this.lockTimeoutMs}ms)`
            );
          }
          await sleepMs(10 + Math.floor(Math.random() * 15));
        }
      }

      try {
        return await fn();
      } finally {
        try {
          const current = readFileSync(this.lockPath, "utf8");
          if (current.includes(lockToken)) {
            unlinkSync(this.lockPath);
          }
        } catch {
          // Ignore if already removed
        }
      }
    } finally {
      releaseQueue();
    }
  }

  private readRoot(targetPath: string = this.filePath): Record<string, unknown> | null {
    let raw: string;
    try {
      raw = readFileSync(targetPath, "utf8");
    } catch (err) {
      const code = getErrnoCode(err);
      if (code === "ENOENT") {
        return null;
      }
      if (code === "EACCES" || code === "EPERM") {
        throw new VaultFilePermissionError(
          `Permission denied reading vault file: ${targetPath}`
        );
      }
      throw new VaultFileReadError(
        `Failed to read vault file (${code ?? "IO_ERROR"}): ${err instanceof Error ? err.message : String(err)}`
      );
    }

    if (!raw.trim()) {
      throw new VaultCorruptedError(`Vault file is empty or truncated: ${targetPath}`);
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      throw new VaultCorruptedError(
        `Vault file contains invalid JSON (${targetPath}): ${err instanceof Error ? err.message : String(err)}`
      );
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new VaultCorruptedError(`Vault file root must be a JSON object: ${targetPath}`);
    }
    return parsed as Record<string, unknown>;
  }

  private writeAtomic(payload: unknown, targetPath: string = this.filePath): void {
    const dir = this.ensureDirSecure();
    const tmpPath = `${targetPath}.tmp.${process.pid}.${Math.random().toString(36).slice(2, 8)}`;
    const serialized = JSON.stringify(payload, null, 2);

    try {
      const fd = openSync(tmpPath, "w", 0o600);
      try {
        writeFileSync(fd, serialized, "utf8");
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
      renameSync(tmpPath, targetPath);
      try {
        chmodSync(targetPath, 0o600);
      } catch {
        // Ignore on non-POSIX filesystems
      }
      // Best-effort directory fsync to make rename durable across crashes
      try {
        const dirFd = openSync(dir, "r");
        try {
          fsyncSync(dirFd);
        } finally {
          closeSync(dirFd);
        }
      } catch {
        // Directory fsync may not be supported on all platforms/filesystems
      }
    } catch (err) {
      try {
        if (existsSync(tmpPath)) unlinkSync(tmpPath);
      } catch {
        // Ignore cleanup failure
      }
      const code = getErrnoCode(err);
      if (code === "EACCES" || code === "EPERM") {
        throw new VaultFilePermissionError(
          `Permission denied writing vault file: ${targetPath}`
        );
      }
      throw err;
    }
  }

  async inspectRecovery(): Promise<VaultRecoveryInspection> {
    let raw: string;
    try {
      raw = readFileSync(this.filePath, "utf8");
    } catch (err) {
      const code = getErrnoCode(err);
      if (code === "ENOENT") {
        return { exists: false, status: "missing" };
      }
      if (code === "EACCES" || code === "EPERM") {
        return {
          exists: true,
          status: "permission_error",
          errorCode: "VAULT_PERMISSION_ERROR",
          errorMessage: `Permission denied reading vault file (${code})`,
        };
      }
      return {
        exists: true,
        status: "read_error",
        errorCode: "VAULT_READ_ERROR",
        errorMessage: `Failed to read vault file (${code ?? "IO_ERROR"})`,
      };
    }

    try {
      if (!raw.trim()) {
        throw new VaultCorruptedError("Vault file is empty or truncated.");
      }
      const parsed = JSON.parse(raw) as unknown;
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new VaultCorruptedError("Vault file root must be a JSON object.");
      }
      return {
        exists: true,
        status: "ok",
        rawByteLength: Buffer.byteLength(raw, "utf8"),
      };
    } catch (err) {
      return {
        exists: true,
        status: "corrupted",
        errorCode: "VAULT_CORRUPTED",
        errorMessage: err instanceof Error ? err.message : "Vault JSON is corrupted",
        rawByteLength: Buffer.byteLength(raw, "utf8"),
        rawPreview: raw.slice(0, 512),
      };
    }
  }

  async getItem(key: string): Promise<string | null> {
    if (key === VAULT_AUDIT_JOURNAL_STORAGE_KEY) {
      const auditRoot = this.readRoot(this.auditFilePath);
      return auditRoot ? JSON.stringify(auditRoot) : null;
    }

    const root = this.readRoot();
    if (!root) return null;

    if (key === VAULT_ENVELOPE_STORAGE_KEY && root.version === 2) {
      return JSON.stringify(root);
    }
    const val = root[key];
    return typeof val === "string" ? val : null;
  }

  async setItem(key: string, value: string): Promise<void> {
    await this.withWriteLock(async () => {
      if (key === VAULT_AUDIT_JOURNAL_STORAGE_KEY) {
        const incoming = JSON.parse(value) as Record<string, unknown>;
        this.writeAtomic(incoming, this.auditFilePath);
        return;
      }

      if (key === VAULT_ENVELOPE_STORAGE_KEY) {
        const incoming = JSON.parse(value) as Record<string, unknown>;
        const existing = this.readRoot();
        if (existing) {
          const existingRev = typeof existing.revision === "number" ? existing.revision : 0;
          const incomingRev = typeof incoming.revision === "number" ? incoming.revision : undefined;
          if (incomingRev !== undefined && incomingRev !== existingRev + 1) {
            throw new VaultVersionConflictError(
              `Vault version conflict: expected next revision ${existingRev + 1}, got ${incomingRev}.`
            );
          }
          if (incomingRev === undefined) {
            incoming.revision = existingRev + 1;
          }
        } else if (typeof incoming.revision !== "number") {
          incoming.revision = 1;
        }

        this.writeAtomic(incoming);
        return;
      }

      const root = this.readRoot() ?? {};
      root[key] = value;
      this.writeAtomic(root);
    });
  }

  async updateItem(key: string, updater: (current: string | null) => string): Promise<void> {
    await this.withWriteLock(async () => {
      if (key === VAULT_AUDIT_JOURNAL_STORAGE_KEY) {
        const currentObj = this.readRoot(this.auditFilePath);
        const nextStr = updater(currentObj ? JSON.stringify(currentObj) : null);
        this.writeAtomic(JSON.parse(nextStr) as Record<string, unknown>, this.auditFilePath);
        return;
      }
      if (key === VAULT_ENVELOPE_STORAGE_KEY) {
        const currentObj = this.readRoot();
        const nextStr = updater(currentObj ? JSON.stringify(currentObj) : null);
        this.writeAtomic(JSON.parse(nextStr) as Record<string, unknown>);
        return;
      }
      const root = this.readRoot() ?? {};
      const currentVal = typeof root[key] === "string" ? (root[key] as string) : null;
      root[key] = updater(currentVal);
      this.writeAtomic(root);
    });
  }

  async removeItem(key: string): Promise<void> {
    await this.withWriteLock(async () => {
      if (key === VAULT_AUDIT_JOURNAL_STORAGE_KEY) {
        try {
          unlinkSync(this.auditFilePath);
        } catch (err) {
          const code = getErrnoCode(err);
          if (code === "ENOENT") return;
          throw err;
        }
        return;
      }

      if (key === VAULT_ENVELOPE_STORAGE_KEY) {
        try {
          unlinkSync(this.filePath);
        } catch (err) {
          const code = getErrnoCode(err);
          if (code === "ENOENT") return;
          if (code === "EACCES" || code === "EPERM") {
            throw new VaultFilePermissionError(
              `Permission denied deleting vault file: ${this.filePath}`
            );
          }
          throw err;
        }
        return;
      }

      const root = this.readRoot();
      if (!root) return;
      delete root[key];
      this.writeAtomic(root);
    });
  }
}

/**
 * Acquires a persistent process-level exclusive lock for explicit offline mode
 * (`--offline` / `AGENT_VAULT_OFFLINE=1`), preventing concurrent offline writers
 * or coexisting with an active vaultd instance.
 */
export function acquireExclusiveOfflineLock(vaultPath: string): () => void {
  const lockFile = `${vaultPath}.offline.lock`;
  mkdirSync(dirname(lockFile), { recursive: true, mode: 0o700 });

  const tryCreate = () => {
    const fd = openSync(lockFile, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY, 0o600);
    try {
      writeSync(fd, JSON.stringify({ pid: process.pid, startedAtMs: Date.now() }));
    } finally {
      closeSync(fd);
    }
  };

  try {
    tryCreate();
  } catch (err) {
    if (getErrnoCode(err) !== "EEXIST") throw err;
    let alive = false;
    try {
      const existing = JSON.parse(readFileSync(lockFile, "utf8")) as { pid?: number };
      if (existing.pid) {
        process.kill(existing.pid, 0);
        alive = true;
      }
    } catch {
      alive = false;
    }
    if (alive) {
      throw new Error(
        `Refusing offline mode: another offline process already holds exclusive lock (${lockFile}).`
      );
    }
    try {
      unlinkSync(lockFile);
    } catch {
      // ignore
    }
    tryCreate();
  }

  const release = () => {
    try {
      const current = JSON.parse(readFileSync(lockFile, "utf8")) as { pid?: number };
      if (current.pid === process.pid) {
        unlinkSync(lockFile);
      }
    } catch {
      // ignore
    }
  };
  process.once("exit", release);
  return release;
}

export function isOfflineLockActive(vaultPath: string): boolean {
  const lockFile = `${vaultPath}.offline.lock`;
  try {
    const existing = JSON.parse(readFileSync(lockFile, "utf8")) as { pid?: number };
    if (!existing.pid) return false;
    process.kill(existing.pid, 0);
    return true;
  } catch {
    return false;
  }
}
