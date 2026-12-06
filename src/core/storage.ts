export const VAULT_ENVELOPE_STORAGE_KEY = "agent_key_vault_envelope_v2";

export interface KeyValueStore {
  getItem(key: string): Promise<string | null>;
  setItem(key: string, value: string): Promise<void>;
  removeItem(key: string): Promise<void>;
}

const memoryBacking = new Map<string, string>();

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
  if (!bridgeProbePromise) {
    bridgeProbePromise = (async () => {
      try {
        const res = await fetch("/__vault_store", { method: "GET" });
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
      try {
        const res = await fetch(`/__vault_store?key=${encodeURIComponent(key)}`);
        if (res.ok) {
          const json = (await res.json()) as { value: string | null };
          return json.value ?? null;
        }
      } catch {
        // Fall back to localStorage
      }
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
      try {
        const res = await fetch("/__vault_store", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ key, value }),
        });
        if (res.ok) return;
      } catch {
        // Fall back to localStorage
      }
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
      try {
        const res = await fetch(`/__vault_store?key=${encodeURIComponent(key)}`, {
          method: "DELETE",
        });
        if (res.ok) return;
      } catch {
        // Fall back to localStorage
      }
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
