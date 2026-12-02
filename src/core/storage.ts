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
