import {
  VaultCorruptedError,
  VaultError,
  VaultFilePermissionError,
  VaultFileReadError,
  VaultVersionConflictError,
} from "./types";

export const VAULT_ENVELOPE_STORAGE_KEY = "agent_key_vault_envelope_v2";
export const VAULT_AUDIT_JOURNAL_STORAGE_KEY = "agent_key_vault_audit_journal_v1";

export interface KeyValueStore {
  getItem(key: string): Promise<string | null>;
  setItem(key: string, value: string): Promise<void>;
  removeItem(key: string): Promise<void>;
  /** Optional atomic read-modify-write under store lock */
  updateItem?(key: string, updater: (current: string | null) => string): Promise<void>;
}

const memoryBacking = new Map<string, string>();

export function getBridgeAuthToken(): string | null {
  if (typeof document !== "undefined") {
    const meta = document.querySelector('meta[name="x-vault-bridge-token"]');
    const content = meta?.getAttribute("content");
    if (content) return content;
  }
  const g = globalThis as { __AGENT_VAULT_BRIDGE_TOKEN__?: string };
  return typeof g.__AGENT_VAULT_BRIDGE_TOKEN__ === "string"
    ? g.__AGENT_VAULT_BRIDGE_TOKEN__
    : null;
}

export function buildBridgeHeaders(
  mutating: boolean,
  extra: Record<string, string> = {}
): Record<string, string> {
  const headers: Record<string, string> = { ...extra };
  const token = getBridgeAuthToken();
  if (token) {
    headers["X-Vault-Bridge-Token"] = token;
  }
  if (mutating) {
    headers["X-Vault-CSRF"] = "1";
  }
  return headers;
}

async function throwBridgeError(res: Response): Promise<never> {
  const payload = (await res.json().catch(() => ({}))) as {
    error?: string;
    code?: string;
  };
  const msg = payload.error || `Local bridge error (HTTP ${res.status})`;
  switch (payload.code) {
    case "VAULT_CORRUPTED":
      throw new VaultCorruptedError(msg);
    case "VAULT_PERMISSION_ERROR":
      throw new VaultFilePermissionError(msg);
    case "VAULT_READ_ERROR":
      throw new VaultFileReadError(msg);
    case "VAULT_VERSION_CONFLICT":
      throw new VaultVersionConflictError(msg);
    default:
      throw new VaultError(payload.code || "BRIDGE_ERROR", msg);
  }
}

function hasChromeStorage(): boolean {
  return (
    typeof chrome !== "undefined" &&
    Boolean(chrome.storage?.local?.get) &&
    Boolean(chrome.storage?.local?.set)
  );
}

let bridgeProbePromise: Promise<boolean> | null = null;

async function isLocalFileBridgeAvailable(): Promise<boolean> {
  if (hasChromeStorage() || typeof window === "undefined") {
    return false;
  }
  if (!window.location.origin.startsWith("http")) {
    return false;
  }
  const token = getBridgeAuthToken();
  if (!token) {
    return false;
  }
  if (!bridgeProbePromise) {
    bridgeProbePromise = (async () => {
      try {
        const res = await fetch("/__vault_store", {
          method: "GET",
          headers: buildBridgeHeaders(false),
        });
        return res.ok && res.headers.get("X-T3-Vault-Bridge") === "1";
      } catch {
        return false;
      }
    })();
  }
  return bridgeProbePromise;
}

export const unifiedStorage: KeyValueStore = {
  async getItem(key: string): Promise<string | null> {
    if (hasChromeStorage()) {
      return new Promise((resolve) => {
        chrome.storage.local.get([key], (result) => {
          const val = result[key];
          resolve(typeof val === "string" ? val : null);
        });
      });
    }
    if (await isLocalFileBridgeAvailable()) {
      const res = await fetch(`/__vault_store?key=${encodeURIComponent(key)}`, {
        headers: buildBridgeHeaders(false),
      });
      if (!res.ok) {
        await throwBridgeError(res);
      }
      const json = (await res.json()) as { value: string | null };
      return json.value ?? null;
    }
    if (typeof globalThis.localStorage !== "undefined") {
      return globalThis.localStorage.getItem(key);
    }
    return memoryBacking.get(key) ?? null;
  },

  async setItem(key: string, value: string): Promise<void> {
    if (hasChromeStorage()) {
      return new Promise((resolve) => {
        chrome.storage.local.set({ [key]: value }, () => resolve());
      });
    }
    if (await isLocalFileBridgeAvailable()) {
      const res = await fetch("/__vault_store", {
        method: "POST",
        headers: buildBridgeHeaders(true, { "Content-Type": "application/json" }),
        body: JSON.stringify({ key, value }),
      });
      if (!res.ok) {
        await throwBridgeError(res);
      }
      return;
    }
    if (typeof globalThis.localStorage !== "undefined") {
      globalThis.localStorage.setItem(key, value);
      return;
    }
    memoryBacking.set(key, value);
  },

  async removeItem(key: string): Promise<void> {
    if (hasChromeStorage()) {
      return new Promise((resolve) => {
        chrome.storage.local.remove([key], () => resolve());
      });
    }
    if (await isLocalFileBridgeAvailable()) {
      const res = await fetch(`/__vault_store?key=${encodeURIComponent(key)}`, {
        method: "DELETE",
        headers: buildBridgeHeaders(true),
      });
      if (!res.ok) {
        await throwBridgeError(res);
      }
      return;
    }
    if (typeof globalThis.localStorage !== "undefined") {
      globalThis.localStorage.removeItem(key);
      return;
    }
    memoryBacking.delete(key);
  },
};

export function createMemoryStore(): KeyValueStore {
  const map = new Map<string, string>();
  return {
    async getItem(key) {
      return map.get(key) ?? null;
    },
    async setItem(key, value) {
      map.set(key, value);
    },
    async removeItem(key) {
      map.delete(key);
    },
  };
}
