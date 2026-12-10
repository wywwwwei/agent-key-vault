import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import * as http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { createAuthorityRuntime } from "../packages/vaultd/src/bootstrap";
import {
  createGatewayHandler,
  UdsCoreClient,
  UdsCoreServer,
} from "../packages/vaultd/src/gateway";
import { MemoryKeychainProvider } from "../packages/vaultd/src/infrastructure";

describe("Gateway <-> Authority Core Isolation & 0600 UDS Transport (AR02 / AR08)", () => {
  it("runs HTTP Gateway cleanly over 0600 UNIX Domain Socket RPC without accessing Authority modules or DEK", async () => {
    const gatewayFiles = [
      "packages/vaultd/src/gateway/server.ts",
      "packages/vaultd/src/gateway/authMiddleware.ts",
      "packages/vaultd/src/gateway/staticUiHandler.ts",
      "packages/vaultd/src/gateway/coreTransport.ts",
    ];
    for (const file of gatewayFiles) {
      const src = readFileSync(join(process.cwd(), file), "utf8");
      expect(src).not.toContain("/modules/");
      expect(src).not.toContain("/kernel/");
      expect(src).not.toContain("/workflows/");
      expect(src).not.toContain("/infrastructure/");
      expect(src).not.toContain("@terminal3/");
    }

    const rt = createAuthorityRuntime({
      keychain: new MemoryKeychainProvider(true),
      adminToken: "adm_uds_test",
      agentToken: "agt_uds_test",
      authorityId: "auth-uds-isolated",
    });
    await rt.lifecycle.initialize({ mode: "keychain" });
    await rt.credentials.addCredential({
      name: "UDS Secret",
      service: "github",
      secretValue: "ghp_UdsIsolationTest_1234",
    });

    const dir = mkdtempSync(join(tmpdir(), "akv-uds-"));
    const sockPath = join(dir, "core.sock");
    const udsServer = new UdsCoreServer(sockPath, rt.coreTransport);
    await udsServer.start();

    const mode = statSync(sockPath).mode & 0o777;
    expect(mode).toBe(0o600);

    const udsClient = new UdsCoreClient("auth-uds-isolated", sockPath);
    const handler = createGatewayHandler({ core: udsClient });
    const httpServer = http.createServer((req, res) => void handler(req, res));
    await new Promise<void>((r) => httpServer.listen(0, "127.0.0.1", r));
    const port = (httpServer.address() as { port: number }).port;

    try {
      const capsRes = await fetch(`http://127.0.0.1:${port}/v1/capabilities`, {
        headers: { Authorization: "Bearer agt_uds_test" },
      });
      expect(capsRes.status).toBe(200);
      const capsJson = (await capsRes.json()) as {
        authorityId: string;
        capabilities: Array<{ placeholder: string }>;
      };
      expect(capsJson.authorityId).toBe("auth-uds-isolated");
      expect(capsJson.capabilities[0].placeholder).toBe("{{vault.uds_secret}}");
      expect(JSON.stringify(capsJson)).not.toContain("ghp_UdsIsolationTest_1234");

      // Verify UDS rejects malformed frames and mismatched protocolVersion
      const net = await import("node:net");
      const badReply = await new Promise<string>((resolve) => {
        const sock = net.createConnection(sockPath, () => {
          sock.write(JSON.stringify({ protocolVersion: 99, id: "bad", kind: "auth" }) + "\n");
        });
        sock.once("data", (d) => {
          sock.end();
          resolve(String(d));
        });
      });
      expect(badReply).toContain("UDS_PROTOCOL_MISMATCH");
    } finally {
      httpServer.close();
      await udsServer.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
