export type ProfileKind = "local" | "remote-storage" | "t3" | "third-party";

export type ProfileLifecycleState =
  | "DISCOVERED"
  | "CONNECTED"
  | "AUTHENTICATED"
  | "ATTESTED"
  | "READY"
  | "ACTIVATED"
  | "DEGRADED"
  | "DRAINING"
  | "STOPPED";

export interface ProfileManifest {
  profileId: string;
  kind: ProfileKind;
  spiVersion: "1.0";
  displayName: string;
  requiresAttestation: boolean;
  supportsSubprocessIsolation: boolean;
}
