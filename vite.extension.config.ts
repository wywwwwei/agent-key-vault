import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { resolve } from "path";

export default defineConfig({
  plugins: [react()],
  base: "./",
  resolve: {
    alias: {
      "@": resolve(__dirname, "src"),
    },
  },
  build: {
    target: "esnext",
    outDir: "dist-extension",
    emptyOutDir: true,
    rollupOptions: {
      input: {
        extension: resolve(__dirname, "extension.html"),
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
