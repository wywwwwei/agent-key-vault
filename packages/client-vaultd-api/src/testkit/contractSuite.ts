import {
  assertValidAddSecretInput,
  assertValidExecuteProxyRequest,
  assertValidExecuteProxyResponse,
  assertValidLockStatus,
} from "../v1/schemas";

export function verifyClientContractRoundtripFixtures(): { passed: number } {
  assertValidExecuteProxyRequest({
    credentialId: "cred_1",
    actor: "agent:test",
    stepTitle: "Contract Fixture",
    method: "GET",
    url: "https://api.github.com/repos/org/repo",
  });
  assertValidAddSecretInput({
    name: "Fixture Secret",
    service: "github",
    secretValue: "ghp_fixture_1234",
  });
  assertValidExecuteProxyResponse({
    allowed: true,
    statusCode: 200,
    sanitizedBody: "{}",
    outcome: "succeeded",
    sent: true,
  });
  assertValidLockStatus({
    initialized: true,
    locked: false,
    secretCount: 1,
    idleTimeoutMs: 60_000,
    autoLockAtMs: null,
    keychainAvailable: false,
    keychainPlatform: "none",
  });
  return { passed: 4 };
}
