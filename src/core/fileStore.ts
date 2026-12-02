import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import type { KeyValueStore } from "./storage";

export function getDefaultVaultFilePath(): string {
  return (
    process.env.AGENT_VAULT_PATH ||
    process.env.T3_VAULT_PATH ||
    join(homedir(), ".agent-key-vault", "vault.json")
  );
}

export class FileKeyValueStore implements KeyValueStore {
  readonly filePath: string;

  constructor(filePath: string = getDefaultVaultFilePath()) {
    this.filePath = filePath;
  }

  private readAll(): Record<string, string> {
    try {
      const raw = readFileSync(this.filePath, "utf8");
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === "object" ? (parsed as Record<string, string>) : {};
    } catch {
      return {};
    }
  }

  private writeAll(data: Record<string, string>): void {
    mkdirSync(dirname(this.filePath), { recursive: true, mode: 0o700 });
    writeFileSync(this.filePath, JSON.stringify(data, null, 2), {
      encoding: "utf8",
      mode: 0o600,
    });
  }

  async getItem(key: string): Promise<string | null> {
    const data = this.readAll();
    return typeof data[key] === "string" ? data[key] : null;
  }

  async setItem(key: string, value: string): Promise<void> {
    const data = this.readAll();
    data[key] = value;
    this.writeAll(data);
  }

  async removeItem(key: string): Promise<void> {
    const data = this.readAll();
    delete data[key];
    this.writeAll(data);
  }
}
