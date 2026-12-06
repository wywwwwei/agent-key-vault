import {
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { VAULT_ENVELOPE_STORAGE_KEY, type KeyValueStore } from "./storage";
import { VaultCorruptedError } from "./types";

export { VAULT_ENVELOPE_STORAGE_KEY };

export function getDefaultVaultFilePath(): string {
  return (
    process.env.AGENT_VAULT_PATH ||
    process.env.T3_VAULT_PATH ||
    join(homedir(), ".agent-key-vault", "vault.json")
  );
}

/**
 * Atomic file-backed KeyValueStore.
 * - Writes `agent_key_vault_envelope_v2` directly as the root JSON document of `vault.json`
 *   so the file contains ONLY envelope fields (`version`, `kdf`, `wrappedDek`, `secrets`, `audit`).
 * - Uses temp-file write + atomic `renameSync` to survive interrupted writes without corrupting `vault.json`.
 * - Throws `VaultCorruptedError` if an existing file is malformed JSON (never silently resets).
 */
export class FileKeyValueStore implements KeyValueStore {
  readonly filePath: string;

  constructor(filePath: string = getDefaultVaultFilePath()) {
    this.filePath = filePath;
  }

  private readRoot(): Record<string, unknown> | null {
    if (!existsSync(this.filePath)) {
      return null;
    }
    const raw = readFileSync(this.filePath, "utf8");
    if (!raw.trim()) {
      throw new VaultCorruptedError(`Vault file is empty or truncated: ${this.filePath}`);
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      throw new VaultCorruptedError(
        `Vault file contains invalid JSON (${this.filePath}): ${err instanceof Error ? err.message : String(err)}`
      );
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new VaultCorruptedError(`Vault file root must be a JSON object: ${this.filePath}`);
    }
    return parsed as Record<string, unknown>;
  }

  private writeAtomic(payload: unknown): void {
    const dir = dirname(this.filePath);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const tmpPath = `${this.filePath}.tmp.${process.pid}.${Math.random().toString(36).slice(2, 8)}`;
    try {
      writeFileSync(tmpPath, JSON.stringify(payload, null, 2), {
        encoding: "utf8",
        mode: 0o600,
      });
      renameSync(tmpPath, this.filePath);
    } catch (err) {
      try {
        if (existsSync(tmpPath)) unlinkSync(tmpPath);
      } catch {
        // Ignore cleanup failure
      }
      throw err;
    }
  }

  async getItem(key: string): Promise<string | null> {
    const root = this.readRoot();
    if (!root) return null;

    if (key === VAULT_ENVELOPE_STORAGE_KEY && root.version === 2) {
      return JSON.stringify(root);
    }
    const val = root[key];
    return typeof val === "string" ? val : null;
  }

  async setItem(key: string, value: string): Promise<void> {
    if (key === VAULT_ENVELOPE_STORAGE_KEY) {
      const parsed = JSON.parse(value) as Record<string, unknown>;
      this.writeAtomic(parsed);
      return;
    }

    const root = this.readRoot() ?? {};
    root[key] = value;
    this.writeAtomic(root);
  }

  async removeItem(key: string): Promise<void> {
    if (key === VAULT_ENVELOPE_STORAGE_KEY) {
      if (existsSync(this.filePath)) {
        unlinkSync(this.filePath);
      }
      return;
    }

    const root = this.readRoot();
    if (!root) return;
    delete root[key];
    this.writeAtomic(root);
  }
}
