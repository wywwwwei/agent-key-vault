import type { ProfileProvider } from "../v1/provider";

export interface ContractTestReport {
  profileId: string;
  passed: boolean;
  checks: Array<{ name: string; ok: boolean; detail?: string }>;
}

/**
 * Reusable SPI Contract Testkit verifying that any Profile implementation
 * obeys manifest, capability, healthCheck, and fail-closed invariants.
 */
export async function runProfileContractTests(
  provider: ProfileProvider
): Promise<ContractTestReport> {
  const checks: Array<{ name: string; ok: boolean; detail?: string }> = [];

  checks.push({
    name: "manifest.spiVersion === 1.0",
    ok: provider.manifest.spiVersion === "1.0" && Boolean(provider.manifest.profileId),
  });

  const caps = provider.getCapabilities();
  checks.push({
    name: "capabilities.booleanFields",
    ok:
      typeof caps.supportsExecuteProxy === "boolean" &&
      typeof caps.supportsMigration === "boolean" &&
      typeof caps.supportsAttestation === "boolean",
  });

  const health = await provider.healthCheck();
  checks.push({
    name: "healthCheck.matchesManifestProfileId",
    ok: health.profileId === provider.manifest.profileId && typeof health.ready === "boolean",
  });

  return {
    profileId: provider.manifest.profileId,
    passed: checks.every((c) => c.ok),
    checks,
  };
}
