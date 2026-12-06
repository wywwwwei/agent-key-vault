import { defineConfig, Plugin } from "vite";
import react from "@vitejs/plugin-react";
import { resolve } from "path";
import type { IncomingMessage, ServerResponse } from "node:http";
import { FileKeyValueStore } from "./src/core/fileStore";
import { createNodeKeychainProvider } from "./src/core/nodeKeychain";

function localVaultBridgePlugin(): Plugin {
  const store = new FileKeyValueStore();
  const keychain = createNodeKeychainProvider();

  const readJsonBody = async (req: IncomingMessage): Promise<Record<string, unknown>> => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) {
      chunks.push(Buffer.from(chunk));
    }
    return JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<string, unknown>;
  };

  const attachMiddleware = (
    middlewares: {
      use: (
        route: string,
        handler: (req: IncomingMessage, res: ServerResponse) => void
      ) => void;
    }
  ) => {
    middlewares.use("/__vault_store", async (req, res) => {
      res.setHeader("X-T3-Vault-Bridge", "1");
      res.setHeader("Content-Type", "application/json");
      const parsedUrl = new URL(req.url || "/", "http://localhost");
      const key = parsedUrl.searchParams.get("key");

      try {
        if (req.method === "GET") {
          if (!key) {
            res.statusCode = 200;
            res.end(JSON.stringify({ ok: true, bridge: "file", path: store.filePath }));
            return;
          }
          const value = await store.getItem(key);
          res.statusCode = 200;
          res.end(JSON.stringify({ value }));
          return;
        }

        if (req.method === "POST") {
          const body = await readJsonBody(req);
          if (typeof body.key !== "string" || typeof body.value !== "string") {
            res.statusCode = 400;
            res.end(JSON.stringify({ error: "Missing key or value" }));
            return;
          }
          await store.setItem(body.key, body.value);
          res.statusCode = 200;
          res.end(JSON.stringify({ ok: true }));
          return;
        }

        if (req.method === "DELETE" && key) {
          await store.removeItem(key);
          res.statusCode = 200;
          res.end(JSON.stringify({ ok: true }));
          return;
        }

        res.statusCode = 405;
        res.end(JSON.stringify({ error: "Method not allowed" }));
      } catch (err) {
        res.statusCode = 500;
        res.end(
          JSON.stringify({
            error: err instanceof Error ? err.message : "Vault store bridge error",
          })
        );
      }
    });

    middlewares.use("/__vault_keychain", async (req, res) => {
      res.setHeader("X-T3-Vault-Bridge", "1");
      res.setHeader("Content-Type", "application/json");
      const parsedUrl = new URL(req.url || "/", "http://localhost");

      try {
        if (req.method === "GET" && parsedUrl.pathname === "/status") {
          const avail = await keychain.checkAvailability();
          res.statusCode = 200;
          res.end(JSON.stringify(avail));
          return;
        }

        if (req.method === "GET") {
          const account = parsedUrl.searchParams.get("account") || "";
          const kekB64 = account ? await keychain.getKek(account) : null;
          res.statusCode = 200;
          res.end(JSON.stringify({ kekB64 }));
          return;
        }

        if (req.method === "POST") {
          const body = await readJsonBody(req);
          if (typeof body.account !== "string" || typeof body.kekB64 !== "string") {
            res.statusCode = 400;
            res.end(JSON.stringify({ error: "Missing account or kekB64" }));
            return;
          }
          await keychain.setKek(body.account, body.kekB64);
          res.statusCode = 200;
          res.end(JSON.stringify({ ok: true }));
          return;
        }

        if (req.method === "DELETE") {
          const account = parsedUrl.searchParams.get("account") || "";
          if (account) await keychain.deleteKek(account);
          res.statusCode = 200;
          res.end(JSON.stringify({ ok: true }));
          return;
        }

        res.statusCode = 405;
        res.end(JSON.stringify({ error: "Method not allowed" }));
      } catch (err) {
        res.statusCode = 500;
        res.end(
          JSON.stringify({
            error: err instanceof Error ? err.message : "Keychain bridge error",
          })
        );
      }
    });
  };

  return {
    name: "t3-local-vault-bridge",
    configureServer(server) {
      attachMiddleware(server.middlewares);
    },
    configurePreviewServer(server) {
      attachMiddleware(server.middlewares);
    },
  };
}

export default defineConfig({
  plugins: [react(), localVaultBridgePlugin()],
  resolve: {
    alias: {
      "@": resolve(__dirname, "src"),
    },
  },
  build: {
    target: "esnext",
    outDir: "dist",
    emptyOutDir: true,
    rollupOptions: {
      input: {
        main: resolve(__dirname, "index.html"),
      },
    },
  },
  optimizeDeps: {
    exclude: ["@terminal3/t3n-sdk"],
  },
});
