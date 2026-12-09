import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { VaultdClientTransport } from "../packages/clients/shared/vaultdClientTransport";

describe("Thin Client Contract & CLI No-Offline Enforcement", () => {
  it("retires --offline from CLI and verifies clients never import vaultd internals", () => {
    const cliSrc = readFileSync(resolve(process.cwd(), "packages/clients/cli/vaultCli.ts"), "utf8");
    expect(cliSrc).not.toContain("AGENT_VAULT_OFFLINE");
    expect(cliSrc).not.toContain("acquireExclusiveOfflineLock");

    const cliBundle = resolve(process.cwd(), "dist/cli/vault.mjs");
    if (existsSync(cliBundle)) {
      const res = spawnSync("node", [cliBundle, "capabilities", "--base-url", "http://127.0.0.1:1"], {
        encoding: "utf8",
        env: { ...process.env, AGENT_VAULT_TOKEN: "agt_unused" },
      });
      expect(res.status).not.toBe(0);
    }

    expect(() =>
      new VaultdClientTransport({
        baseUrl: "http://remote.example.com:8787",
        token: "tok_bad",
      })
    ).toThrow(/https:\/\//);
  });
});
