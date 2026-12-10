import { dirname } from "node:path";
import {
  createFileAuthorityDatabase,
  createMemoryAuthorityDatabase,
  FileAuthorityStore,
  MemoryAuthorityStore,
  type AuthorityDatabase,
  type DurableAuthorityStore,
} from "../infrastructure";

export interface AuthorityStoreBundle {
  database: AuthorityDatabase;
  durableStore: DurableAuthorityStore;
}

export function createAuthorityStores(options: {
  database?: AuthorityDatabase;
  durableStore?: DurableAuthorityStore;
  vaultFilePath?: string;
}): AuthorityStoreBundle {
  const database =
    options.database ??
    (options.vaultFilePath
      ? createFileAuthorityDatabase(options.vaultFilePath)
      : createMemoryAuthorityDatabase());

  const durableStore =
    options.durableStore ??
    (options.vaultFilePath
      ? new FileAuthorityStore(dirname(options.vaultFilePath))
      : new MemoryAuthorityStore());

  return { database, durableStore };
}
