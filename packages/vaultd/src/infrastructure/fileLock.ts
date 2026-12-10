import {
  chmodSync,
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readFileSync,
  statSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { dirname } from "node:path";

export interface ExclusiveFileLock {
  readonly lockPath: string;
  release(): void;
}

function isProcessAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    return code === "EPERM";
  }
}

export function ensurePrivateDir(dirPath: string): void {
  if (!existsSync(dirPath)) {
    mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  }
  try {
    chmodSync(dirPath, 0o700);
  } catch {
    // ignore on platforms without posix chmod
  }
}

export function ensurePrivateFileMode(filePath: string): void {
  try {
    chmodSync(filePath, 0o600);
  } catch {
    // ignore on platforms without posix chmod
  }
}

/**
 * Acquires a cross-process exclusive writer lock (`authority.lock`) with `0700` dir / `0600` file.
 * Fails closed when another live writer holds the lock.
 */
export function acquireExclusiveFileLock(
  lockPath: string,
  options: { staleLockMs?: number } = {}
): ExclusiveFileLock {
  const staleLockMs = options.staleLockMs ?? 60_000;
  ensurePrivateDir(dirname(lockPath));

  const tryCreate = (): boolean => {
    try {
      const fd = openSync(lockPath, "wx", 0o600);
      try {
        const meta = JSON.stringify({ pid: process.pid, acquiredAtMs: Date.now() });
        writeSync(fd, meta, null, "utf8");
      } finally {
        closeSync(fd);
      }
      ensurePrivateFileMode(lockPath);
      return true;
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== "EEXIST") {
        throw err;
      }
      return false;
    }
  };

  if (!tryCreate()) {
    let stale = false;
    try {
      const raw = readFileSync(lockPath, "utf8");
      const parsed = JSON.parse(raw) as { pid?: number; acquiredAtMs?: number };
      if (typeof parsed.pid === "number" && !isProcessAlive(parsed.pid)) {
        stale = true;
      } else if (
        typeof parsed.acquiredAtMs === "number" &&
        Date.now() - parsed.acquiredAtMs > staleLockMs &&
        typeof parsed.pid !== "number"
      ) {
        stale = true;
      }
    } catch {
      try {
        const st = statSync(lockPath);
        if (Date.now() - st.mtimeMs > staleLockMs) {
          stale = true;
        }
      } catch {
        stale = true;
      }
    }

    if (stale) {
      try {
        unlinkSync(lockPath);
      } catch {
        // another process may have removed it
      }
      if (!tryCreate()) {
        throw new Error(`Authority lock is held by another process: ${lockPath}`);
      }
    } else {
      throw new Error(`Authority lock is held by another active writer: ${lockPath}`);
    }
  }

  let released = false;
  return {
    lockPath,
    release() {
      if (released) return;
      released = true;
      try {
        const raw = readFileSync(lockPath, "utf8");
        const parsed = JSON.parse(raw) as { pid?: number };
        if (parsed.pid === process.pid) {
          unlinkSync(lockPath);
        }
      } catch {
        try {
          unlinkSync(lockPath);
        } catch {
          // already gone
        }
      }
    },
  };
}
