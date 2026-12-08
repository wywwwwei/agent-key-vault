import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import autoprefixer from "autoprefixer";
import tailwindcss from "tailwindcss";
import { resolve } from "path";

export default defineConfig({
  root: resolve(__dirname, "packages/clients/web"),
  plugins: [react()],
  css: {
    postcss: {
      plugins: [
        tailwindcss(resolve(__dirname, "packages/clients/web/tailwind.config.js")),
        autoprefixer(),
      ],
    },
  },
  server: {
    host: "127.0.0.1",
    proxy: {
      "/v1": {
        target: process.env.AGENT_VAULT_DAEMON_URL || "http://127.0.0.1:8787",
        changeOrigin: true,
      },
    },
  },
  preview: {
    host: "127.0.0.1",
  },
  resolve: {
    alias: {
      "@": resolve(__dirname, "packages/clients/web"),
      "@agent-key-vault/client-vaultd-api": resolve(__dirname, "packages/client-vaultd-api/src/v1/index.ts"),
      "@agent-key-vault/profile-spi": resolve(__dirname, "packages/profile-spi/src/v1/index.ts"),
    },
  },
  build: {
    target: "es2022",
    outDir: resolve(__dirname, "dist/web"),
    emptyOutDir: true,
    rollupOptions: {
      input: {
        main: resolve(__dirname, "packages/clients/web/index.html"),
      },
    },
  },
});
