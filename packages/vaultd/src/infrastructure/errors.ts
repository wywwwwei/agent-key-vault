export class VaultError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "VaultError";
    this.code = code;
  }
}

export class VaultLockedError extends VaultError {
  constructor(message = "Vault is locked. Unlock it first.") {
    super("VAULT_LOCKED", message);
    this.name = "VaultLockedError";
  }
}

export class VaultNotInitializedError extends VaultError {
  constructor(message = "Vault is not initialized. Initialize with Keychain or Master Password first.") {
    super("VAULT_NOT_INITIALIZED", message);
    this.name = "VaultNotInitializedError";
  }
}

export class VaultAlreadyInitializedError extends VaultError {
  constructor(message = "Vault is already initialized. Unlock it instead of re-initializing.") {
    super("VAULT_ALREADY_INITIALIZED", message);
    this.name = "VaultAlreadyInitializedError";
  }
}

export class InvalidMasterPasswordError extends VaultError {
  constructor(message = "Invalid master password or KEK; failed to unwrap DEK.") {
    super("INVALID_MASTER_PASSWORD", message);
    this.name = "InvalidMasterPasswordError";
  }
}

export class VaultCorruptedError extends VaultError {
  constructor(message = "Vault file is corrupted or malformed.") {
    super("VAULT_CORRUPTED", message);
    this.name = "VaultCorruptedError";
  }
}

export class VaultFilePermissionError extends VaultError {
  constructor(message = "Insufficient permissions to access vault file.") {
    super("VAULT_PERMISSION_ERROR", message);
    this.name = "VaultFilePermissionError";
  }
}

export class VaultFileReadError extends VaultError {
  constructor(message = "Failed to read vault file.") {
    super("VAULT_READ_ERROR", message);
    this.name = "VaultFileReadError";
  }
}

export class VaultVersionConflictError extends VaultError {
  constructor(message = "Concurrent modification detected (vault revision conflict). Reload and retry.") {
    super("VAULT_VERSION_CONFLICT", message);
    this.name = "VaultVersionConflictError";
  }
}

export class ProviderUnavailableError extends VaultError {
  constructor(message: string) {
    super("PROVIDER_UNAVAILABLE", message);
    this.name = "ProviderUnavailableError";
  }
}
