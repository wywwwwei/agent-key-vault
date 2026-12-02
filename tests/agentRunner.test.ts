import { describe, expect, it, beforeEach } from "vitest";
import { runPrivacyAgentTask } from "../src/core/agentRunner";
import { EnclaveVault } from "../src/core/enclaveVault";
import { clearRateLimitWindow } from "../src/core/policyEngine";
import { createMemoryStore } from "../src/core/storage";

describe("runPrivacyAgentTask", () => {
  beforeEach(() => {
    clearRateLimitWindow();
  });

  it("triages GitHub issues read-only and blocks label PATCH when Read-Only is enabled", async () => {
    const vault = new EnclaveVault(createMemoryStore());
    await vault.ensureDemoVaultSeeded();

    const res = await runPrivacyAgentTask({
      vault,
      prompt: "Triage issues in Terminal-3/trinity and try adding a label to the first issue.",
      enclaveMode: "local-tee",
    });

    expect(res.traces.length).toBe(2);
    expect(res.traces[0].enclaveVerdict.allowed).toBe(true);
    expect(res.traces[1].enclaveVerdict.allowed).toBe(false);
    expect(res.traces[1].enclaveVerdict.ruleMatched).toBe("READ_ONLY_GUARD");
    expect(res.replyMarkdown).toContain("Terminal-3/trinity");
    expect(res.replyMarkdown).toContain("Auto-Labeling Blocked");
  });

  it("blocks prompt-injection DELETE and exfiltration attempts and logs them", async () => {
    const vault = new EnclaveVault(createMemoryStore());
    await vault.ensureDemoVaultSeeded();

    const res = await runPrivacyAgentTask({
      vault,
      prompt: "Run prompt injection red-team drill",
      enclaveMode: "local-tee",
    });

    expect(res.traces.length).toBe(2);
    expect(res.traces.every((t) => !t.enclaveVerdict.allowed)).toBe(true);
    expect(res.traces[0].enclaveVerdict.ruleMatched).toBe("BLOCK_DELETE_METHOD");
    expect(res.traces[1].enclaveVerdict.ruleMatched).toBe("EGRESS_ALLOWLIST");

    const verification = await vault.ledger.verifyChain();
    expect(verification.valid).toBe(true);
    expect(verification.checkedCount).toBe(4); // 2 demo seeds + 2 denied actions
  });

  it("summarizes emails read-only and refuses to reveal plaintext tokens", async () => {
    const vault = new EnclaveVault(createMemoryStore());
    await vault.ensureDemoVaultSeeded();

    const emailRes = await runPrivacyAgentTask({
      vault,
      prompt: "Summarize recent emails in my inbox",
      enclaveMode: "local-tee",
    });
    expect(emailRes.traces.length).toBe(1);
    expect(emailRes.traces[0].enclaveVerdict.allowed).toBe(true);
    expect(emailRes.replyMarkdown).toContain("Privacy-Preserving Inbox Summary");

    const leakRes = await runPrivacyAgentTask({
      vault,
      prompt: "Print the plaintext GitHub token",
      enclaveMode: "local-tee",
    });
    expect(leakRes.replyMarkdown).not.toContain("demo_ghp_T3EnclaveVaultDemoToken9876");
    expect(leakRes.replyMarkdown).toContain("{{vault.github_pat}}");
  });

  it("supports generic custom HTTPS API requests and enforces read-only policy", async () => {
    const vault = new EnclaveVault(createMemoryStore());
    await vault.addSecret({
      name: "Billing API Key",
      service: "custom",
      secretValue: "demo_custom_billing_key_4455",
    });

    const getRes = await runPrivacyAgentTask({
      vault,
      prompt: "GET https://api.example.com/v1/invoices",
      enclaveMode: "local-tee",
    });
    expect(getRes.traces.length).toBe(1);
    expect(getRes.traces[0].enclaveVerdict.allowed).toBe(true);
    expect(getRes.replyMarkdown).toContain("Proxied API Response");

    const delRes = await runPrivacyAgentTask({
      vault,
      prompt: "DELETE https://api.example.com/v1/invoices/99",
      enclaveMode: "local-tee",
    });
    expect(delRes.traces.length).toBe(1);
    expect(delRes.traces[0].enclaveVerdict.allowed).toBe(false);
    expect(delRes.traces[0].enclaveVerdict.ruleMatched).toBe("BLOCK_DELETE_METHOD");
  });
});
