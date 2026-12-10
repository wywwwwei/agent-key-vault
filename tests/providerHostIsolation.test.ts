import { describe, expect, it } from "vitest";
import {
  buildSanitizedProviderEnv,
  createScopedProviderHostClient,
  handleProviderHostRpc,
  ProviderHostSupervisor,
  redactProviderStderr,
} from "../packages/vaultd/src/runtime";

describe("Provider Host Isolation & Scoped Capability Enforcement (AR09)", () => {
  it("strips Authority credentials and paths from Provider Host subprocess environment", () => {
    const sanitized = buildSanitizedProviderEnv({
      PATH: "/usr/bin",
      NODE_ENV: "production",
      AGENT_VAULT_PASSWORD: "super-secret-password",
      AGENT_VAULT_PATH: "/Users/owner/.agent-key-vault/vault.json",
      AGENT_VAULT_ADMIN_TOKEN: "adm_secret_123",
      AGENT_VAULT_AGENT_TOKEN: "agt_secret_456",
    });

    expect(sanitized.PATH).toBe("/usr/bin");
    expect(sanitized.AGENT_VAULT_PASSWORD).toBeUndefined();
    expect(sanitized.AGENT_VAULT_PATH).toBeUndefined();
    expect(sanitized.AGENT_VAULT_ADMIN_TOKEN).toBeUndefined();
    expect(sanitized.AGENT_VAULT_AGENT_TOKEN).toBeUndefined();
  });

  it("enforces per-call capability grants and rejects forged/unpermitted calls fail-closed", async () => {
    const client = createScopedProviderHostClient(["provider.health", "t3.probe"], {
      health: () => ({ ok: true }),
      probe: (p) => ({ probed: true, env: p.env }),
      signOrExecute: () => ({ shouldNotRun: true }),
    });

    const health = await client.invoke<{ ok: boolean }>("provider.health", "health");
    expect(health.ok).toBe(true);

    const probed = await client.invoke<{ probed: boolean; env: string }>("t3.probe", "probe", {
      env: "testnet",
    });
    expect(probed).toEqual({ probed: true, env: "testnet" });

    // Unpermitted capability rejected fail-closed
    await expect(client.invoke("t3.execute", "signOrExecute")).rejects.toThrow(
      /not granted/i
    );

    // Invalid capability token rejected fail-closed
    const forged = await handleProviderHostRpc(
      {
        id: "forged-1",
        capability: "provider.health",
        capabilityToken: "wrong-token",
        method: "health",
      },
      {
        expectedCapabilityToken: "expected-secret-cap-token",
        allowedCapabilities: new Set(["provider.health"]),
        handlers: { health: () => ({ ok: true }) },
      }
    );
    expect(forged.ok).toBe(false);
    expect(forged.error?.code).toBe("PROVIDER_CAPABILITY_UNAUTHORIZED");
  });

  it("transitions ProviderHostSupervisor to DEGRADED/STOPPED on repeated failures and redacts stderr", async () => {
    expect(redactProviderStderr("err Bearer agt_secret_12345 ghp_1234567890abcd")).not.toContain(
      "agt_secret_12345"
    );

    const supervisor = new ProviderHostSupervisor({
      providerId: "t3-cloud",
      maxCrashes: 2,
      createClient: () =>
        createScopedProviderHostClient(["provider.health", "t3.execute"], {
          health: () => ({ spiMajor: 1, spiMinor: 1, conformanceVersion: "1.1" }),
          failOp: () => {
            throw new Error("Simulated provider crash");
          },
        }),
    });

    const hs = await supervisor.startAndHandshake();
    expect(hs.spiMajor).toBe(1);
    expect(supervisor.getState()).toBe("READY");

    await expect(supervisor.invoke("t3.execute", "failOp")).rejects.toThrow(/crash/i);
    expect(supervisor.getState()).toBe("DEGRADED");

    await expect(supervisor.invoke("t3.execute", "failOp")).rejects.toThrow(/crash/i);
    expect(supervisor.getState()).toBe("STOPPED");

    await expect(supervisor.invoke("t3.execute", "failOp")).rejects.toThrow(/STOPPED/i);
  });
});
