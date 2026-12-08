# Security Exceptions Register

This register tracks time-bound dependency vulnerability exceptions that cannot currently be remediated upstream without breaking compatibility or dropping supported Node.js runtimes.

Production CI enforces **Fail-Closed** checks via `npm run audit:prod` (`npm audit --omit=dev --audit-level=critical`). Any **Critical** vulnerability in production dependencies fails CI immediately.

---

## Active Exceptions

### 1. `ws` (`8.0.0 - 8.22.2`) — High (`GHSA-37g9-w4hg-h9qr`)
- **Path**: `@terminal3/t3n-sdk -> ethers -> ws`
- **Severity**: High
- **Upstream Status**: No fix available in the current `ethers` dependency tree used by `@terminal3/t3n-sdk`.
- **Reachability & Risk Analysis**:
  - `agent-key-vault` does **not** run a WebSocket server or accept inbound WebSocket connections through `ethers`/`ws`.
  - `@terminal3/t3n-sdk` is lazy-loaded only when the user explicitly selects and connects the Terminal 3 Cloud Enclave provider.
- **Compensating Controls**:
  - Core vault operations (Local Vault, Remote Proxy, `vaultd`, MCP Server) do not load `@terminal3/t3n-sdk`.
  - Production CI continues to fail closed on any Critical production advisory via `npm run audit:prod`.
- **Owner**: `@wywwwwei`
- **Review / Expiry Date**: `2027-03-01` (Re-evaluate when `@terminal3/t3n-sdk` / `ethers` ships a patched `ws` release.)

### 2. `tinypool` (`<=2.1.1`, Critical: `GHSA-5gmw-xhrv-c9v3`, `GHSA-85c8-ppgw-ccpr`), `@vitest/mocker` (`<=4.1.11`, Moderate), `esbuild` (`<=0.24.2`, Moderate: `GHSA-67mh-4wv8-2f99`)
- **Path**: `vitest` / `vite` (`devDependencies` only)
- **Severity**: Critical / Moderate (Dev/Test Toolchain Only)
- **Upstream Status**: Fix requires upgrading to `vitest@5.x`, which requires `node >= 22.12.0` (while the supported baseline includes Node.js 20 LTS).
- **Reachability & Risk Analysis**:
  - Strictly `devDependencies`; excluded from production runtime bundles (`dist/`, `dist/cli/`, `dist/mcp/`, `dist/daemon/`, `npm audit --omit=dev`).
  - Only executed locally and in ephemeral CI runners during test/build steps on trusted repository source.
- **Compensating Controls**:
  - Excluded from production installs (`npm ci --omit=dev`) and Docker production images.
  - `vitest` / `vite` dev server is never exposed to untrusted external networks in production.
- **Owner**: `@wywwwwei`
- **Review / Expiry Date**: `2027-03-01` (Upgrade `vitest` and `vite` once the minimum supported Node.js baseline moves to `>= 22.12.0`.)
