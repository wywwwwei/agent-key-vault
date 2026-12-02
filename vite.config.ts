import { defineConfig, Plugin } from "vite";
import react from "@vitejs/plugin-react";
import { resolve } from "path";
import type { IncomingMessage, ServerResponse } from "node:http";
import { FileKeyValueStore } from "./src/core/fileStore";

function localVaultBridgePlugin(): Plugin {
  const store = new FileKeyValueStore();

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
        const chunks: Buffer[] = [];
        for await (const chunk of req) {
          chunks.push(Buffer.from(chunk));
        }
        try {
          const body = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
            key?: string;
            value?: string;
          };
          if (!body.key || typeof body.value !== "string") {
            res.statusCode = 400;
            res.end(JSON.stringify({ error: "Missing key or value" }));
            return;
          }
          await store.setItem(body.key, body.value);
          res.statusCode = 200;
          res.end(JSON.stringify({ ok: true }));
        } catch {
          res.statusCode = 400;
          res.end(JSON.stringify({ error: "Invalid JSON body" }));
        }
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
