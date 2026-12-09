export const VAULT_ENVELOPE_STORAGE_KEY = "agent_key_vault_envelope_v2";
export const VAULT_AUDIT_JOURNAL_STORAGE_KEY = "agent_key_vault_audit_journal_v1";

export interface KeyValueStore {
  getItem(key: string): Promise<string | null>;
  setItem(key: string, value: string): Promise<void>;
  removeItem(key: string): Promise<void>;
  /** Optional atomic read-modify-write under store lock */
  updateItem?(key: string, updater: (current: string | null) => string): Promise<void>;
}

const processMemoryBacking = new Map<string, string>();

export const unifiedStorage: KeyValueStore = {
  async getItem(key: string): Promise<string | null> {
    return processMemoryBacking.get(key) ?? null;
  },
  async setItem(key: string, value: string): Promise<void> {
    processMemoryBacking.set(key, value);
  },
  async removeItem(key: string): Promise<void> {
    processMemoryBacking.delete(key);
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
    async updateItem(key, updater) {
      const next = updater(map.get(key) ?? null);
      map.set(key, next);
    },
  };
}
