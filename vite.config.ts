import { defineConfig, Plugin } from "vite";
import react from "@vitejs/plugin-react";
import { resolve } from "path";
import type { IncomingMessage, ServerResponse } from "node:http";
import { createLocalBridgeHandler } from "./src/core/bridgeMiddleware";
import { FileKeyValueStore } from "./src/core/fileStore";
import { createNodeKeychainProvider } from "./src/core/nodeKeychain";

function localVaultBridgePlugin(): Plugin {
  const bridge = createLocalBridgeHandler({
    store: new FileKeyValueStore(),
    keychain: createNodeKeychainProvider(),
  });

  const attachMiddleware = (
    middlewares: {
      use: (
        route: string,
        handler: (req: IncomingMessage, res: ServerResponse) => void
      ) => void;
    }
  ) => {
    middlewares.use("/__vault_store", (req, res) => {
      void bridge.handleVaultStore(req, res);
    });
    middlewares.use("/__vault_keychain", (req, res) => {
      void bridge.handleKeychain(req, res);
    });
  };

  return {
    name: "t3-local-vault-bridge",
    transformIndexHtml(html) {
      return html.replace(
        "</head>",
        `  <meta name="x-vault-bridge-token" content="${bridge.authToken}" />\n  </head>`
      );
    },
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
  server: {
    host: "127.0.0.1",
  },
  preview: {
    host: "127.0.0.1",
  },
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
    esbuildOptions: {
      target: "esnext",
    },
  },
});
