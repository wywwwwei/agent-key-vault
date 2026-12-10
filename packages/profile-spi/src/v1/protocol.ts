export const PROFILE_SPI_MAJOR = 1;
export const PROFILE_SPI_MINOR = 1;

export interface ProviderProtocolHandshake {
  spiMajor: number;
  spiMinor: number;
  conformanceVersion: string;
  verifiedCapabilities: string[];
}

export function isProviderProtocolCompatible(handshake: ProviderProtocolHandshake): boolean {
  return handshake.spiMajor === PROFILE_SPI_MAJOR && handshake.spiMinor >= 0;
}
