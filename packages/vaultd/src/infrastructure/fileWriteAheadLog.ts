import { createHash } from "node:crypto";
import {
  closeSync,
  existsSync,
  fsyncSync,
  openSync,
  readFileSync,
  truncateSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { dirname } from "node:path";
import type { AuthorityWalFrame } from "./authorityStoreTypes";
import { canonicalStringify } from "./cryptoPrimitives";
import { VaultCorruptedError } from "./errors";
import { ensurePrivateDir, ensurePrivateFileMode } from "./fileLock";

const WAL_MAGIC = Buffer.from("AKVW", "ascii"); // 4 bytes
const WAL_VERSION = 1;
const WAL_HEADER_BYTES = 4 + 1 + 4; // magic(4) + version(1) + payloadLength(4)
const WAL_DIGEST_BYTES = 32; // SHA-256

export const DEFAULT_MAX_WAL_FRAME_BYTES = 2 * 1024 * 1024; // 2 MiB
export const DEFAULT_MAX_WAL_TOTAL_BYTES = 32 * 1024 * 1024; // 32 MiB
export const DEFAULT_MAX_MUTATIONS_PER_FRAME = 512;
export const WAL_GENESIS_HASH = "0".repeat(64);

export interface WalReadResult {
  frames: AuthorityWalFrame[];
  truncatedTrailingBytes: number;
  lastSequence: number;
  lastFrameHash: string;
}

export function computeWalFrameHash(frameWithoutHash: Omit<AuthorityWalFrame, "frameHash">): string {
  return createHash("sha256").update(canonicalStringify(frameWithoutHash), "utf8").digest("hex");
}

export function encodeWalFrame(
  frame: AuthorityWalFrame,
  maxFrameBytes = DEFAULT_MAX_WAL_FRAME_BYTES
): Buffer {
  if (frame.formatVersion !== WAL_VERSION) {
    throw new VaultCorruptedError(`Unsupported WAL frame formatVersion: ${String(frame.formatVersion)}`);
  }
  if (frame.mutations.length > DEFAULT_MAX_MUTATIONS_PER_FRAME) {
    throw new VaultCorruptedError(
      `WAL frame mutation count (${frame.mutations.length}) exceeds limit (${DEFAULT_MAX_MUTATIONS_PER_FRAME})`
    );
  }
  const jsonText = canonicalStringify(frame);
  const payload = Buffer.from(jsonText, "utf8");
  if (payload.byteLength > maxFrameBytes) {
    throw new VaultCorruptedError(
      `WAL frame payload (${payload.byteLength} bytes) exceeds maxFrameBytes (${maxFrameBytes})`
    );
  }

  const header = Buffer.allocUnsafe(WAL_HEADER_BYTES);
  WAL_MAGIC.copy(header, 0);
  header.writeUInt8(WAL_VERSION, 4);
  header.writeUInt32BE(payload.byteLength, 5);

  const digest = createHash("sha256").update(payload).digest();
  return Buffer.concat([header, payload, digest]);
}

/**
 * Length-prefixed, SHA-256 hash-protected binary Write-Ahead Log (`authority.wal`).
 */
export class FileWriteAheadLog {
  private readonly maxFrameBytes: number;
  private readonly maxTotalBytes: number;

  constructor(
    readonly walPath: string,
    options: { maxFrameBytes?: number; maxTotalBytes?: number } = {}
  ) {
    this.maxFrameBytes = options.maxFrameBytes ?? DEFAULT_MAX_WAL_FRAME_BYTES;
    this.maxTotalBytes = options.maxTotalBytes ?? DEFAULT_MAX_WAL_TOTAL_BYTES;
  }

  appendFrame(frame: AuthorityWalFrame): void {
    ensurePrivateDir(dirname(this.walPath));
    const encoded = encodeWalFrame(frame, this.maxFrameBytes);

    let currentSize = 0;
    if (existsSync(this.walPath)) {
      currentSize = readFileSync(this.walPath).byteLength;
    }
    if (currentSize + encoded.byteLength > this.maxTotalBytes) {
      throw new VaultCorruptedError(
        `WAL total size limit exceeded (${currentSize + encoded.byteLength} > ${this.maxTotalBytes}); checkpoint required.`
      );
    }

    const fd = openSync(this.walPath, "a", 0o600);
    try {
      let written = 0;
      while (written < encoded.byteLength) {
        written += writeSync(fd, encoded, written, encoded.byteLength - written);
      }
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    ensurePrivateFileMode(this.walPath);
  }

  /**
   * Sequentially validates WAL frames.
   * - Truncates ONLY an incomplete trailing frame (e.g. crash mid-write).
   * - Fails closed (`VaultCorruptedError`) on middle corruption, hash mismatch, unknown format,
   *   or sequence discontinuity.
   */
  readAndRecover(
    options: {
      truncateIncompleteTail?: boolean;
      expectedStartSequence?: number;
      expectedStartPrevHash?: string;
    } = {}
  ): WalReadResult {
    const startSeq = options.expectedStartSequence ?? 1;
    const startPrevHash = options.expectedStartPrevHash ?? WAL_GENESIS_HASH;
    if (!existsSync(this.walPath)) {
      return {
        frames: [],
        truncatedTrailingBytes: 0,
        lastSequence: Math.max(0, startSeq - 1),
        lastFrameHash: startPrevHash,
      };
    }

    const buf = readFileSync(this.walPath);
    if (buf.byteLength === 0) {
      return {
        frames: [],
        truncatedTrailingBytes: 0,
        lastSequence: Math.max(0, startSeq - 1),
        lastFrameHash: startPrevHash,
      };
    }
    if (buf.byteLength > this.maxTotalBytes) {
      throw new VaultCorruptedError(
        `WAL file (${buf.byteLength} bytes) exceeds maximum allowed ${this.maxTotalBytes} bytes.`
      );
    }

    const frames: AuthorityWalFrame[] = [];
    let offset = 0;
    let expectedPrevHash = startPrevHash;
    let expectedSeq = startSeq;
    let checkedFirstFrame = false;
    let truncatedTrailingBytes = 0;

    while (offset < buf.byteLength) {
      const remaining = buf.byteLength - offset;
      if (remaining < WAL_HEADER_BYTES) {
        // Incomplete trailing header only if we are at the tail
        truncatedTrailingBytes = remaining;
        if (options.truncateIncompleteTail) {
          truncateSync(this.walPath, offset);
        }
        break;
      }

      const magic = buf.subarray(offset, offset + 4);
      if (!magic.equals(WAL_MAGIC)) {
        throw new VaultCorruptedError(
          `WAL corruption at offset ${offset}: invalid magic header.`
        );
      }

      const version = buf.readUInt8(offset + 4);
      if (version !== WAL_VERSION) {
        throw new VaultCorruptedError(
          `Unsupported WAL formatVersion=${version} at offset ${offset} (fail-closed).`
        );
      }

      const payloadLen = buf.readUInt32BE(offset + 5);
      if (payloadLen <= 0 || payloadLen > this.maxFrameBytes) {
        throw new VaultCorruptedError(
          `WAL frame payloadLength=${payloadLen} at offset ${offset} exceeds limits (fail-closed).`
        );
      }

      const totalFrameBytes = WAL_HEADER_BYTES + payloadLen + WAL_DIGEST_BYTES;
      if (offset + totalFrameBytes > buf.byteLength) {
        // Torn write at the very end of the WAL
        truncatedTrailingBytes = buf.byteLength - offset;
        if (options.truncateIncompleteTail) {
          truncateSync(this.walPath, offset);
        }
        break;
      }

      const payload = buf.subarray(offset + WAL_HEADER_BYTES, offset + WAL_HEADER_BYTES + payloadLen);
      const storedDigest = buf.subarray(
        offset + WAL_HEADER_BYTES + payloadLen,
        offset + totalFrameBytes
      );
      const computedDigest = createHash("sha256").update(payload).digest();
      if (!storedDigest.equals(computedDigest)) {
        throw new VaultCorruptedError(
          `WAL frame digest mismatch at offset ${offset} (middle corruption detected).`
        );
      }

      let frame: AuthorityWalFrame;
      try {
        frame = JSON.parse(payload.toString("utf8")) as AuthorityWalFrame;
      } catch {
        throw new VaultCorruptedError(`WAL frame JSON invalid at offset ${offset}.`);
      }

      if (frame.formatVersion !== WAL_VERSION) {
        throw new VaultCorruptedError(
          `Unsupported WAL inner formatVersion=${String(frame.formatVersion)}.`
        );
      }
      if (!checkedFirstFrame) {
        checkedFirstFrame = true;
        // Handle crash between checkpoint snapshot write and wal.resetEmpty():
        // WAL may still contain pre-checkpoint frames starting at sequence=1.
        if (startSeq > 1 && frame.sequence === 1 && frame.previousFrameHash === WAL_GENESIS_HASH) {
          expectedSeq = 1;
          expectedPrevHash = WAL_GENESIS_HASH;
        }
      }
      if (frame.sequence !== expectedSeq) {
        throw new VaultCorruptedError(
          `WAL sequence discontinuity: expected ${expectedSeq}, got ${frame.sequence}.`
        );
      }
      if (frame.previousFrameHash !== expectedPrevHash) {
        throw new VaultCorruptedError(
          `WAL hash chain broken at seq=${frame.sequence}: previousFrameHash mismatch.`
        );
      }
      const { frameHash, ...withoutHash } = frame;
      const recomputedFrameHash = computeWalFrameHash(withoutHash);
      if (frameHash !== recomputedFrameHash) {
        throw new VaultCorruptedError(
          `WAL frameHash mismatch at seq=${frame.sequence}.`
        );
      }

      frames.push(frame);
      expectedPrevHash = frameHash;
      expectedSeq += 1;
      offset += totalFrameBytes;
    }

    return {
      frames,
      truncatedTrailingBytes,
      lastSequence: frames.length > 0 ? frames[frames.length - 1].sequence : Math.max(0, startSeq - 1),
      lastFrameHash: expectedPrevHash,
    };
  }

  resetEmpty(): void {
    ensurePrivateDir(dirname(this.walPath));
    writeFileSync(this.walPath, Buffer.alloc(0), { mode: 0o600 });
    ensurePrivateFileMode(this.walPath);
  }
}
