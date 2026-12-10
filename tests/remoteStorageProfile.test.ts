import { describe, expect, it } from "vitest";
import { runProfileContractTests } from "../packages/profile-spi/src/testkit/contractSuite";
import {
  MemoryCiphertextCasStore,
  RemoteCiphertextStoreProvider,
} from "../packages/profiles/remote-storage/src/index";

describe("RemoteCiphertextStoreProvider (A03 / A04 / P03 / W01..07)", () => {
  it("passes Profile SPI conformance tests and fails closed when CAS store is unconfigured or unhealthy", async () => {
    const cas = new MemoryCiphertextCasStore();
    const provider = new RemoteCiphertextStoreProvider({
      storePort: cas,
      executeWithLocalAuthority: async () => ({
        status: 200,
        body: "ok",
        evidence: {
          effectiveProfileId: "remote-storage",
          executionMode: "local-vault",
          attested: false,
        },
      }),
    });

    const contract = await runProfileContractTests(provider);
    expect(contract.passed).toBe(true);
    expect(provider.manifest.kind).toBe("remote-storage");
    expect(provider.manifest.requiresAttestation).toBe(false);

    // Fails closed if ciphertext has not been provisioned into CAS
    await expect(
      provider.execute({
        requestId: "req-missing",
        credential: {
          credentialId: "missing-cred",
          placeholder: "{{vault.missing}}",
          headerName: "Authorization",
          headerPrefix: "Bearer ",
        },
        method: "GET",
        url: "https://api.github.com/user",
      })
    ).rejects.toThrow(/ciphertext envelope missing in remote storage/i);

    // Unconfigured provider reports DISCOVERED / not ready and fails closed
    const unconfigured = new RemoteCiphertextStoreProvider();
    const health = await unconfigured.healthCheck();
    expect(health.ready).toBe(false);
    expect(health.lifecycleState).toBe("DISCOVERED");
  });
});
