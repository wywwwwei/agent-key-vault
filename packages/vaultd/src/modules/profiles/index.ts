import type { T3nConnectionState, T3nEnvironment } from "@agent-key-vault/client-vaultd-api";
import type {
  ProfileExecutionRequest,
  ProfileExecutionResult,
  ProfileHealth,
  ProfileProvider,
} from "@agent-key-vault/profile-spi";
import type { SealedSecretRecord } from "../../infrastructure/vaultTypes";
import { ProfileRegistry } from "./profileRegistry";
import { ProfileRepository, type ProfileDescriptorRecord } from "./profileRepository";
import { ProfileRouter, type ProfileStateSnapshot } from "./profileRouter";

export type { ProfileDescriptorRecord, ProfileStateSnapshot };
export { ProfileRegistry, ProfileRepository, ProfileRouter };

export interface T3ProfileControlPort {
  getState(): T3nConnectionState;
  probe(environment?: T3nEnvironment, customUrl?: string): Promise<T3nConnectionState>;
  connectEth(params: { privateKey: string; environment?: T3nEnvironment }): Promise<T3nConnectionState>;
  connectApiKey(params: {
    apiKey: string;
    environment?: T3nEnvironment;
    endpointUrl?: string;
  }): Promise<T3nConnectionState>;
  disconnect(): Promise<T3nConnectionState>;
}

const DEFAULT_T3_DISCONNECTED_STATE: T3nConnectionState = {
  connected: false,
  environment: "sandbox",
  nodeUrl: "t3://unconnected",
  attestationVerified: false,
};

/**
 * Profiles capability owner: Provider registration, readiness/attestation checks,
 * default profile for new credentials, T3 profile session control, and binding-driven routing.
 */
export class ProfilesModule {
  private t3Control?: T3ProfileControlPort;

  constructor(private readonly router = new ProfileRouter(), t3Control?: T3ProfileControlPort) {
    this.t3Control = t3Control;
  }

  get underlyingRouter(): ProfileRouter {
    return this.router;
  }

  setT3Control(port: T3ProfileControlPort): void {
    this.t3Control = port;
  }

  register(provider: ProfileProvider): void {
    this.router.register(provider);
  }

  async load(): Promise<void> {
    await this.router.load();
  }

  listProfileStates(): Promise<ProfileStateSnapshot[]> {
    return this.router.listProfileStates();
  }

  getDefaultProfileId(): string {
    return this.router.getDefaultProfileId();
  }

  setDefaultProfileId(profileId: string) {
    return this.router.setDefaultProfileId(profileId);
  }

  verifyProfileReady(profileId: string): Promise<ProfileHealth> {
    return this.router.verifyProfileReady(profileId);
  }

  resolveForCredential(record: Pick<SealedSecretRecord, "id" | "credentialBinding">): ProfileProvider {
    return this.router.resolveForCredential(record);
  }

  executeForCredential(
    record: Pick<SealedSecretRecord, "id" | "credentialBinding">,
    req: ProfileExecutionRequest
  ): Promise<ProfileExecutionResult> {
    return this.router.executeForCredential(record, req);
  }

  getT3Status(): T3nConnectionState {
    return this.t3Control ? this.t3Control.getState() : DEFAULT_T3_DISCONNECTED_STATE;
  }

  async probeT3(environment?: T3nEnvironment, customUrl?: string): Promise<T3nConnectionState> {
    if (!this.t3Control) {
      return {
        ...DEFAULT_T3_DISCONNECTED_STATE,
        environment: environment ?? "sandbox",
        error: "T3 profile provider control is not wired in this runtime.",
      };
    }
    return this.t3Control.probe(environment, customUrl);
  }

  async connectT3Eth(params: {
    privateKey: string;
    environment?: T3nEnvironment;
  }): Promise<T3nConnectionState> {
    if (!this.t3Control) {
      throw new Error("T3 profile provider control is not wired in this runtime.");
    }
    return this.t3Control.connectEth(params);
  }

  async connectT3ApiKey(params: {
    apiKey: string;
    environment?: T3nEnvironment;
    endpointUrl?: string;
  }): Promise<T3nConnectionState> {
    if (!this.t3Control) {
      throw new Error("T3 profile provider control is not wired in this runtime.");
    }
    return this.t3Control.connectApiKey(params);
  }

  async disconnectT3(): Promise<T3nConnectionState> {
    if (!this.t3Control) {
      return DEFAULT_T3_DISCONNECTED_STATE;
    }
    return this.t3Control.disconnect();
  }
}
