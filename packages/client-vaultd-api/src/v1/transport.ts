export type TransportKind = "http" | "https" | "uds";

export interface ClientTransportConfig {
  kind: TransportKind;
  baseUrl: string;
  token: string;
  socketPath?: string;
  timeoutMs?: number;
}
