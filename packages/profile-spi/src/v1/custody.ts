/** Opaque Key Custody port — exposes wrap/unwrap or signing handles, never raw export */
export interface KeyCustodyPort {
  getKeyHandle(): Promise<{ keyId: string; algorithm: string; hardwareBacked: boolean }>;
  isUnlocked(): boolean;
}
