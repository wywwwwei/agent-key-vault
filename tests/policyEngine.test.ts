import { describe, expect, it, beforeEach } from "vitest";
import {
  clearRateLimitWindow,
  defaultPolicyForService,
  evaluatePolicy,
} from "../packages/vaultd/src/domain/policyEngine";

describe("PolicyEngine", () => {
  beforeEach(() => {
    clearRateLimitWindow();
  });

  it("allows GET on allowlisted GitHub API path in read-only mode", () => {
    const policy = defaultPolicyForService("github");
    const res = evaluatePolicy(
      "cred_1",
      policy,
      "GET",
      "https://api.github.com/repos/Terminal-3/trinity/issues"
    );
    expect(res.allowed).toBe(true);
    expect(res.host).toBe("api.github.com");
  });

  it("blocks DELETE even if readOnly is false when blockDelete is true", () => {
    const policy = defaultPolicyForService("github");
    policy.flags.readOnly = false;
    policy.flags.allowWrite = true;
    policy.flags.blockDelete = true;

    const res = evaluatePolicy(
      "cred_1",
      policy,
      "DELETE",
      "https://api.github.com/repos/Terminal-3/trinity/issues/42"
    );
    expect(res.allowed).toBe(false);
    expect(res.ruleMatched).toBe("BLOCK_DELETE_METHOD");
  });

  it("blocks POST/PATCH in readOnly mode", () => {
    const policy = defaultPolicyForService("github");
    const res = evaluatePolicy(
      "cred_1",
      policy,
      "PATCH",
      "https://api.github.com/repos/Terminal-3/trinity/issues/1/labels"
    );
    expect(res.allowed).toBe(false);
    expect(res.ruleMatched).toBe("READ_ONLY_GUARD");
  });

  it("allows comment/label PATCH when readOnly=false and allowCommentOrLabel=true", () => {
    const policy = defaultPolicyForService("github");
    policy.flags.readOnly = false;
    policy.flags.allowCommentOrLabel = true;

    const res = evaluatePolicy(
      "cred_1",
      policy,
      "PATCH",
      "https://api.github.com/repos/Terminal-3/trinity/issues/1/labels"
    );
    expect(res.allowed).toBe(true);
  });

  it("blocks SSRF / spoofed egress hostnames", () => {
    const policy = defaultPolicyForService("github");
    const res = evaluatePolicy(
      "cred_1",
      policy,
      "GET",
      "https://api.github.com.attacker.dev/repos/a/b/issues"
    );
    expect(res.allowed).toBe(false);
    expect(res.ruleMatched).toBe("EGRESS_ALLOWLIST");
  });

  it("blocks non-HTTPS plaintext transport", () => {
    const policy = defaultPolicyForService("github");
    const res = evaluatePolicy(
      "cred_1",
      policy,
      "GET",
      "http://api.github.com/repos/a/b/issues"
    );
    expect(res.allowed).toBe(false);
    expect(res.ruleMatched).toBe("HTTPS_REQUIRED");
  });

  it("blocks dangerous path patterns like /settings or /delete", () => {
    const policy = defaultPolicyForService("github");
    const res = evaluatePolicy(
      "cred_1",
      policy,
      "GET",
      "https://api.github.com/repos/a/b/settings"
    );
    expect(res.allowed).toBe(false);
    expect(res.ruleMatched).toBe("BLOCKED_PATH_PATTERN");
  });
});
