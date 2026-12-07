# Agent Key Vault

English | [简体中文](./README.zh-CN.md) | [Security Model](./SECURITY_MODEL.md)

**A placeholder-based AI Agent credential vault & API policy firewall.** Runs locally by default with **Local Vault + Local MCP Server** (for Cursor, Claude Desktop, Antigravity, OpenClaw), supports a **Self-Hosted Isolated Proxy** daemon (Docker / LAN / cloud) and **Terminal 3** (labeled **TEE** only when hardware quote attestation is cryptographically verified), plus a **Web Control Plane** and optional **Chrome MV3 Extension**.

---

## Why Agent Key Vault?

AI Agents need to call third-party APIs and internal services—but placing raw API keys, OAuth tokens, or PATs into an Agent's prompt, `.env`, or external platform exposes them to prompt injection, unintended `DELETE` calls, and secret exfiltration to untrusted hosts.

**Agent Key Vault** separates AI planning from secret injection and policy enforcement:
1. **Control Plane UI (Credentials + Audit Log)**: Store keys, configure allowed domains (`Egress Allowlist`) and path prefixes, toggle `Read-Only (GET Only)` / `Hard-Block DELETE`, dry-run test rules in 1 click, and inspect every `ALLOWED` / `DENIED` attempt.
2. **No Plaintext in AI Context or MCP Tool Responses**:
   - Secrets are sealed locally using **DEK/KEK envelope encryption** (`local-vault`): each secret is encrypted with a random 256-bit **DEK** (`AES-256-GCM`, unique 12-byte nonce), and the DEK is wrapped (`wrappedDek`) by a **KEK** stored in **macOS Keychain** (default on macOS) or derived from a Master Password via **Argon2id** (default) / **scrypt** (`vault.json` never stores plaintext passwords, KEKs, or raw DEKs). Secrets can also be synced to a remote Terminal 3 backend.
   - AI Agents and MCP `vault_list_capabilities` receive **only** `{{vault.*}}` placeholders, `last4` character tails, and policy summaries—never raw secrets.
   - `scrubResponseForAgent()` (`responseScrubber.ts`) strips raw, JSON-escaped, URL-encoded, and Base64/Base64url secret variants plus common token patterns from upstream HTTP responses before returning text to the Agent *(defense-in-depth layer, not the core security boundary)*.
3. **Pluggable `VaultBackend` Abstraction (3-Tier)**:
   - **`local-vault` (Default)**: Local software vault (AES-256-GCM + ECDSA P-256) with zero external dependencies, stored in `~/.agent-key-vault/vault.json`, `localStorage`, or `chrome.storage.local`. *Not a hardware TEE.*
   - **`remote-isolated-proxy` (Self-Hosted Isolated Proxy)**: Standalone HTTP/Docker daemon (`dist-daemon/server.mjs`) running in a separate container, LAN host, or cloud server (e.g. Aliyun ECS) with Admin/Agent role-separated Bearer tokens—isolating keys and DEK from the local Agent's OS user.
   - **`t3-remote-unattested` / `t3-hardware-tee` (Terminal 3 via lazy-loaded `@terminal3/t3n-sdk`)**: Connects to a Terminal 3 node (`testnet` / `sandbox` / `production`). Labeled as **TEE** (`t3-hardware-tee`) **only** when a pinned `TrustAnchor` is present and hardware attestation verification (`verifyDkgAttestation` / attested `T3nClient.handshake()`) succeeds; otherwise labeled `T3 Remote (Unattested)`.
4. **Hash-Chained & Signed Audit Log**: Every vault change, allowed request, and policy denial is appended to a **SHA-256** hash chain (`prevHash → entryHash`) signed with **ECDSA P-256**. Detects corruption, truncation, and naive unsigned edits (and full-chain forgery when verified against an externally stored head hash or attested remote TEE signer).

---

## Security Boundaries & Non-Goals

For the full threat analysis, see **[SECURITY_MODEL.md](./SECURITY_MODEL.md)**.

### In Scope (What Agent Key Vault Defends Against)
- **Prompt Injection trying to leak credentials**: The AI Agent context holds only `{{vault.*}}` placeholders and `last4` masks; upstream responses are scrubbed before returning to the Agent.
- **Agent directly reading raw credentials**: No UI view, API, or MCP tool returns raw secret values or ciphertext to the Agent.
- **Agent sending authenticated requests to unauthorized hosts or internal networks (SSRF / DNS Rebinding / Open Redirects)**: `evaluatePolicy()` + `ssrfGuard.ts` block private/loopback/link-local/ULA/CGNAT/Cloud Metadata IPs, disable automatic redirects by default, block HTTPS→HTTP downgrades, strip auth headers on cross-origin redirects, and enforce timeout/body-size limits. **Full Fail-Closed DNS resolution and IP-pinned TCP/TLS connections apply ONLY to Node.js / MCP / Daemon (`vaultd`) execution paths** (`nodeNetworkTransport.ts`); browser/extension direct `fetch` cannot pin OS DNS sockets and should route execution through `vaultd` or a trusted Remote Proxy.
- **Agent executing `DELETE` or high-risk write requests**: `readOnly` (`GET`/`HEAD` only), `blockDelete`, `blockedPathPatterns` (`/delete`, `/settings`, `/keys`, `/hooks`, `/transfer`), and `allowedPathPrefixes` reject unauthorized requests (`403 DENIED`) before secret unsealing.
- **Offline copy of `vault.json`**: `vault.json` stores only Secret ciphertexts, AES-GCM nonces, KDF salt/parameters, `wrappedDek`, and policy/audit metadata—without the macOS Keychain KEK or Master Password, an offline copy cannot be decrypted.

### Non-Goals / Out of Scope (What It Does NOT Defend Against)
- **Malicious process under the same OS user** (in `local-vault` mode): Same-UID processes can read unlocked process memory, access same-UID Keychain items, or modify local files.
- **Local `root` or Administrator attackers**: Privileged local attackers can inspect memory, read files, replace binaries, or intercept inputs. Hardware TEEs protect *remote* node memory from cloud operators, not a compromised *local* endpoint.
- **Malicious browser extensions**: Extensions with host/storage/debugging permissions can read page state or intercept `fetch`.
- **Tampered local dependencies or build chain**: Compromised `npm` packages, bundler plugins, or modified `dist-mcp/server.mjs` run in the same trust boundary and can bypass policy checks.
- **Standalone local audit anti-forgery without external anchoring**: In `local-vault` mode, the ECDSA signing private key is wrapped by the DEK inside `vault.json`; once unlocked (or with Keychain/Master Password access), a local attacker could unwrap it and re-sign the chain unless you compare against an externally exported JSON proof / head hash.

---

## Architecture & Flow

```mermaid
flowchart LR
    U["User<br/>(Web UI / Chrome Ext)"] -->|"Add Key + Set Allowed Hosts & Read-Only"| UI["Vault Control Plane<br/>(Credentials + Audit Log)"]
    UI <-->|"Shared ~/.agent-key-vault/vault.json<br/>(via Local Bridge)"| VB["VaultBackend Abstraction"]

    A["External AI Agent<br/>(Cursor / Claude / OpenClaw)"] -->|"MCP stdio: vault_http_request<br/>(holds {{vault.*}} placeholder only)"| MCP["Local MCP Server<br/>(dist-mcp/server.mjs)"]
    MCP --> VB

    VB -->|"Default: local-vault (Software)"| LV["Local Vault<br/>(AES-256-GCM + ECDSA P-256)"]
    VB -->|"Isolated Daemon (Docker/LAN/Cloud)"| RP["Self-Hosted Isolated Proxy<br/>(remote-isolated-proxy)"]
    VB -->|"Optional External TEE"| T3["Terminal 3 Backend<br/>(t3-hardware-tee if attested /<br/>t3-remote-unattested otherwise)"]

    LV --> FW{"Policy Firewall<br/>(Read-Only / No-Delete / Egress Allowlist)"}
    RP --> FW
    T3 --> FW

    FW -- "Denied" --> LOG["Hash-Chained Audit Log (403 DENIED)"]
    FW -- "Allowed" --> API["Target HTTPS API"] -->|"Scrubbed Response"| A
    FW -- "Allowed" --> LOG
```

---

## Usage Guide

### Quick Start: Which Commands Should You Run?

First-time setup (run once):
```bash
git clone https://github.com/wywwwwei/agent-key-vault.git
cd agent-key-vault
npm install
```

Then pick the scenario you need:

| Scenario | Commands to Run | What It Does |
| :--- | :--- | :--- |
| **1. Local Control Plane + Cursor/Claude MCP** *(Most Common)* | `npm run build:mcp`<br/>`npm run dev` | Builds `dist-mcp/server.mjs` for your IDE MCP config, and starts the Web UI (`http://127.0.0.1:5173`) sharing `~/.agent-key-vault/vault.json`. |
| **2. Isolated Proxy Daemon (Docker / LAN / Aliyun)** | `npm run daemon`<br/>*(or `docker build` + `docker run`)* | Starts the process-isolated HTTP proxy daemon (`dist-daemon/server.mjs` on port `8787`) with separate Admin/Agent tokens. |
| **3. CLI Key Management (`lock`/`unlock`/`passwd`/`rotate-dek`)** | `npm run build:cli`<br/>`node dist-cli/vault.mjs status` | Manages vault lock state, master password, and DEK rotation from terminal. |
| **4. Chrome MV3 Extension** *(Optional)* | `npm run build:ext` | Builds `dist-extension/` to load unpacked in `chrome://extensions`. |
| **5. Run Tests, Security Scans & All Builds** | `npm run security:check`<br/>`npm run build:all` | Runs TypeScript check, Vitest suite, secret/SAST scans, and builds all 4 targets. |

---

### Prerequisites
- Node.js `>= 20` and `npm`

### 1. Local Web Control Plane (Recommended with Local MCP)
```bash
npm run dev
```
- Opens the tabbed Control Plane (**Credentials & Domain Policies** + **Access & Denial Audit Log**), guarded by a **Lock / Unlock Gate**:
  - Uses OS Keychain where available (`MacOsKeychainProvider` on macOS, `WindowsCredentialManagerProvider` on Windows, `LinuxSecretServiceProvider` on Linux with active D-Bus); falls back cleanly to **Master Password** (Argon2id by default, or scrypt) when unavailable (e.g. headless Linux/Docker/browser).
  - Supports **Lock**, **Idle Auto-Lock**, **Change Master Password** (re-wraps DEK only without re-encrypting every secret), and **Rotate DEK** from the header **Lock** / **Keys** controls.
- When started via `npm run dev` (or `npm run preview`), a built-in Vite local bridge (`127.0.0.1`-only `/__vault_store` and `/__vault_keychain`, guarded by startup auth token, `Origin`, and `X-Vault-CSRF`) automatically persists the encrypted envelope to `~/.agent-key-vault/vault.json`—the exact same store used by the Local MCP Server—and refreshes the Audit Log live every 2.5s.
- Click **Add Secret** to store any API key or token, customize **Allowed Hosts** and **Allowed Path Prefixes**, and use **Test Rule** on any credential card to dry-run `GET` / `DELETE` / exfiltration requests.

### 2. Local MCP Server (For Cursor, Claude Desktop, Antigravity, etc.)
Build the standalone MCP server bundle:
```bash
npm run build:mcp
```
This outputs `dist-mcp/server.mjs`. Add it to your MCP client configuration (e.g. Cursor `~/.cursor/mcp.json` or Claude Desktop `claude_desktop_config.json`):
```json
{
  "mcpServers": {
    "agent-key-vault": {
      "command": "node",
      "args": ["/absolute/path/to/agent-key-vault/dist-mcp/server.mjs"],
      "env": {
        "AGENT_VAULT_PATH": "~/.agent-key-vault/vault.json"
      }
    }
  }
}
```
> **Optional — Password-protected MCP, Remote Proxy & Terminal 3**: If your vault uses Master Password mode instead of OS Keychain, pass `AGENT_VAULT_PASSWORD` in `env` so the MCP server can unlock at startup. To proxy through a Self-Hosted Isolated Daemon, pass `AGENT_VAULT_REMOTE_URL` and `AGENT_VAULT_REMOTE_TOKEN`. To connect to Terminal 3, pass `T3N_ENV=testnet`, `T3N_ETH_KEY=0x...`, and optionally `T3N_ORG_DID=did:t3n:...` in `env`.

#### MCP Tools Provided
- `vault_list_capabilities`: Returns credential IDs, `{{vault.*}}` placeholders, allowed hosts, path prefixes, and policy summaries (no plaintext).
- `vault_http_request`: Executes an outbound HTTPS request after enforcing Read-Only / No-Delete and Egress Allowlist checks, scrubs echoed secrets, and records a signed audit entry.
- `vault_audit_recent`: Returns recent audit log entries plus SHA-256 / ECDSA chain verification status.

### 3. Vault CLI (`lock`, `unlock`, `passwd`, `rotate-dek`)
Build and run the Vault CLI (`dist-cli/vault.mjs`):
```bash
npm run build:cli
node dist-cli/vault.mjs status
node dist-cli/vault.mjs init              # Uses OS Keychain if available, or --password
node dist-cli/vault.mjs unlock
node dist-cli/vault.mjs lock
node dist-cli/vault.mjs passwd            # Change master password (re-wraps DEK only)
node dist-cli/vault.mjs rotate-dek        # Rotate DEK & re-encrypt all secrets with fresh nonces
```

### 4. Switching Vault Backend (`Local Vault` ↔ `Isolated Proxy` ↔ `Terminal 3`)
Click the backend button in the top-right header to open **Vault Backend Provider**:
- **Local Vault (Default)**: Software AES-256-GCM vault with zero external network dependencies.
- **Self-Hosted Isolated Proxy**: Run `npm run daemon` (or `Dockerfile`) on localhost, LAN, or a cloud server (e.g. Aliyun ECS), then enter the URL + Bearer Token (`Admin` for control plane, `Agent` for execution-only). For MCP against a remote daemon, set `AGENT_VAULT_REMOTE_URL` and `AGENT_VAULT_REMOTE_TOKEN`.
- **Terminal 3 (T3N)**: Select an environment (`testnet` / `sandbox` / `production`) to probe DKG attestation (`fetchDkgAttestation` + `verifyDkgAttestation`), authenticate via ETH Key (ML-KEM + SIWE) or Agent API Key (`discoverWhoami`). The backend is labeled **TEE** only when cryptographic quote verification against a pinned `TrustAnchor` succeeds.

### 5. Chrome MV3 Extension (Optional, for Browser Workflows)
```bash
npm run build:ext
```
1. Open Chrome and go to `chrome://extensions`.
2. Enable **Developer mode**.
3. Click **Load unpacked** and select `dist-extension/`.
4. Open the **Agent Key Vault** Popup or Side Panel (`https://*/*` requests are gated per-credential by your Egress Allowlist).

---

## Testing & Building

```bash
# Run all unit & integration tests (Policy Engine, SSRF/Redirect, Bridge/FileStore, Envelope, Security Regression)
npm test

# Run security regression checks (typecheck + tests + secret scan + SAST)
npm run security:check

# Run dependency vulnerability audit
npm run audit:deps

# Build Web Control Plane (dist/), Chrome Extension (dist-extension/), MCP Server (dist-mcp/), CLI (dist-cli/), and Isolated Daemon (dist-daemon/)
npm run build:all
```

---

## Project Structure

```text
├── Dockerfile                      # Container image for Self-Hosted Isolated Proxy Daemon
├── SECURITY_MODEL.md               # Formal threat model, scope matrix, and cryptographic limits
├── contracts/vault-proxy/          # Reference T3N Wasmtime TEE contract (Rust + WIT)
├── public/manifest.json            # Chrome Extension Manifest V3 (general HTTPS gated by Egress Allowlist)
├── scripts/securityCheck.mjs       # Zero-dependency Secret Scan & SAST static checks
├── src/
│   ├── cli/
│   │   └── vaultCli.ts             # Vault CLI (status, init, lock, unlock, passwd, rotate-dek)
│   ├── daemon/
│   │   └── server.ts               # Self-Hosted Isolated Proxy Daemon (Admin & Agent Bearer tokens)
│   ├── core/
│   │   ├── crypto.ts               # DEK/KEK wrapping, Argon2id/scrypt KDF, AES-256-GCM, ECDSA P-256
│   │   ├── keychainTypes.ts        # Browser-safe KeychainProvider & Vite bridge adapter
│   │   ├── nodeKeychain.ts         # Cross-platform Keychain (macOS Keychain, Windows PasswordVault, Linux Secret Service)
│   │   ├── storage.ts              # Unified storage (Chrome storage / Local file bridge / localStorage)
│   │   ├── fileStore.ts            # Atomic Node file store (0700/0600, .lock, fsync, revision optimistic lock)
│   │   ├── bridgeMiddleware.ts     # Hardened 127.0.0.1 Vite Bridge (Token, Origin, CSRF checks)
│   │   ├── policyEngine.ts         # Read-Only, Hard-Block DELETE, Egress Allowlist, path normalization, PersistentRateLimitStore
│   │   ├── ssrfGuard.ts            # IPv4/IPv6 private/loopback/CGNAT/Metadata guards, redirect & size limits
│   │   ├── nodeNetworkTransport.ts # Node Fail-Closed DNS resolver & IP-pinned TLS/HTTP transport
│   │   ├── auditLedger.ts          # Hash-chained & ECDSA-signed audit ledger with optimistic-lock retry
│   │   ├── responseScrubber.ts     # Defense-in-depth response scrubber (raw, JSON-escaped, URL, Base64)
│   │   ├── t3nAdapter.ts           # Lazy-loaded @terminal3/t3n-sdk client, quote verification & remote TEE proxy
│   │   ├── vaultLifecycle.ts       # Envelope KDF/DEK lifecycle, lock/unlock, idle auto-lock, password & rotation
│   │   ├── httpProxyExecutor.ts    # Policy-gated HTTP proxy executor (local & remote TEE delegation)
│   │   ├── enclaveVault.ts         # Core Envelope-Encrypted Secret Vault facade & Secret CRUD
│   │   ├── remoteProxyBackend.ts   # VaultBackend client for Self-Hosted Isolated Proxy Daemon
│   │   └── vaultBackend.ts         # VaultBackendRegistry (local-vault / remote-isolated-proxy / t3-remote-unattested / t3-hardware-tee)
│   ├── hooks/
│   │   └── useVaultController.ts   # Shared React state & polling controller hook
│   ├── mcp/
│   │   ├── handler.ts              # MCP JSON-RPC 2.0 tool router
│   │   └── server.ts               # Stdio MCP Server entrypoint (local or remote proxy)
│   └── components/                 # TopBar, VaultPanel, AuditLogPanel, VaultLockGate, VaultSecurityModal, etc.
└── tests/                          # Vitest test suite (policy, SSRF, envelope, bridge, regression, remote proxy)
```
