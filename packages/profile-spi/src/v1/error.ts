export type ProfileSpiErrorCode =
  | "PROFILE_UNAVAILABLE"
  | "PROFILE_NOT_ATTESTED"
  | "PROFILE_AUTH_FAILED"
  | "DELEGATION_LOOP_DETECTED"
  | "DELEGATION_HOP_LIMIT"
  | "PROFILE_EXECUTION_FAILED"
  | "MIGRATION_CONFLICT"
  | "MATERIAL_UNAVAILABLE";

export class ProfileSpiError extends Error {
  readonly code: ProfileSpiErrorCode;
  readonly profileId: string;

  constructor(code: ProfileSpiErrorCode, profileId: string, message: string) {
    super(message);
    this.name = "ProfileSpiError";
    this.code = code;
    this.profileId = profileId;
  }
}
