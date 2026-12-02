# T3 Enclave Vault

English | [简体中文](./README.zh-CN.md)

**A zero-plaintext AI Credential & API Firewall** with an abstract **Vault Backend** (`Local Vault` by default, or `T3 Cloud Enclave` via Terminal 3 hardware TEE), a **Local MCP Server** for external AI Agents (Cursor, Claude Desktop, Antigravity, OpenClaw), a **Web Control Plane**, and an optional **Chrome MV3 Extension**.

---

## Why T3 Enclave Vault?

AI Agents need to call third-party APIs and internal services—but passing raw API keys, OAuth tokens, or PATs into an Agent's prompt or environment exposes them to prompt injection, destructive `DELETE` calls, and secret exfiltration.

**T3 Enclave Vault** keeps credentials completely out of the AI Agent's reach:
1. **Control Plane UI (Credentials + Audit Log)**: Add keys, configure allowed domains (`Egress Allowlist`), toggle `Read-Only (GET Only)` / `Hard-Block DELETE`, test rules in 1 click, and watch every `ALLOWED` / `DENIED` request in real time.
2. **Pluggable `VaultBackend` Abstraction**:
   - **`Local Vault` (Default)**: Zero external dependencies. Seals secrets locally with **AES-256-GCM** and signs audit logs with **ECDSA P-256**, stored in `~/.t3-enclave-vault/vault.json` (shared seamlessly between the Web Control Plane and Local MCP Server), `localStorage`, or `chrome.storage.local`.
   - **`T3 Cloud Enclave` (External Provider)**: Powered by **`@terminal3/t3n-sdk`**, switches to a Terminal 3 hardware TEE cluster (`testnet` / `sandbox` / `production`) with DKG attestation probing (`fetchDkgAttestation`), ML-KEM + SIWE or Agent Key auth, and `SessionOrgDataClient` (`secretWrite`, `setAgentEgress`).
3. **Local MCP Server**: Exposes `vault_list_capabilities`, `vault_http_request`, and `vault_audit_recent` over stdio JSON-RPC so any MCP-compatible Agent can call allowlisted APIs without ever seeing a plaintext secret.
4. **Tamper-Evident Audit Ledger**: Every vault change, allowed call, and blocked violation is chained via **SHA-256** (`prevHash → entryHash`) and signed with **ECDSA P-256**, with one-click chain verification, non-destructive tamper simulation, and exportable JSON proofs.

---

## Architecture & Flow

```mermaid
flowchart LR
    U["User<br/>(Web UI / Chrome Ext)"] -->|"Add Key + Set Allowed Hosts & Read-Only"| UI["Vault Control Plane<br/>(Credentials + Audit Log)"]
    UI <-->|"Shared ~/.t3-enclave-vault/vault.json<br/>(via Local Bridge)"| VB["VaultBackend Abstraction"]

    A["External AI Agent<br/>(Cursor / Claude / OpenClaw)"] -->|"MCP stdio: vault_http_request<br/>(holds {{vault.*}} placeholder only)"| MCP["Local MCP Server<br/>(dist-mcp/server.mjs)"]
    MCP --> VB

    VB -->|"Default: Zero External Deps"| LV["Local Vault<br/>(AES-256-GCM + ECDSA P-256)"]
    VB -->|"Optional External Provider"| T3["T3 Cloud Enclave<br/>(@terminal3/t3n-sdk Hardware TEE)"]

    LV --> FW{"Policy Firewall<br/>(Read-Only / No-Delete / Egress Allowlist)"}
    T3 --> FW

    FW -- "Denied" --> LOG["Signed Audit Ledger (403 DENIED)"]
    FW -- "Allowed" --> API["Target HTTPS API"] -->|"Scrubbed Response"| A
    FW -- "Allowed" --> LOG
```

---

## Usage Guide

### Prerequisites
- Node.js `>= 20` and `npm`

### 1. Local Web Control Plane (Recommended with Local MCP)
```bash
npm install
npm run dev
```
- Opens the clean 2-pane Control Plane (**Credentials & Domain Policies** + **Access & Denial Audit Log**).
- When started via `npm run dev` (or `npm run preview`), a built-in Vite local bridge (`/__vault_store`) automatically persists secrets and audit logs to `~/.t3-enclave-vault/vault.json`—the exact same store used by the Local MCP Server—and refreshes the Audit Log live every 2.5s.
- Click **Add Secret** to store any API key or token, customize **Allowed Hosts** and **Allowed Path Prefixes**, and use **Test Rule** on any credential card to simulate `GET` / `DELETE` / exfiltration requests.

### 2. Local MCP Server (For Cursor, Claude Desktop, Antigravity, etc.)
Build the standalone MCP server bundle:
```bash
npm run build:mcp
```
This outputs `dist-mcp/server.mjs`. Add it to your MCP client configuration (e.g. Cursor `~/.cursor/mcp.json` or Claude Desktop `claude_desktop_config.json`):
```json
{
  "mcpServers": {
    "t3-enclave-vault": {
      "command": "node",
      "args": ["/absolute/path/to/t3-enclave-vault/dist-mcp/server.mjs"],
      "env": {
        "T3_VAULT_PATH": "~/.t3-enclave-vault/vault.json"
      }
    }
  }
}
```
> **Optional — Run MCP against T3 Cloud Enclave**: Pass `T3N_ENV=testnet`, `T3N_ETH_KEY=0x...`, and optionally `T3N_ORG_DID=did:t3n:...` in `env` to automatically authenticate the MCP Server with Terminal 3 on startup.

#### MCP Tools Provided
- `vault_list_capabilities`: Returns credential IDs, `{{vault.*}}` placeholders, allowed hosts, path prefixes, and policy summaries (zero plaintext).
- `vault_http_request`: Executes an outbound HTTPS request after enforcing Read-Only / No-Delete and Egress Allowlist checks, scrubs echoed secrets, and records a signed audit entry.
- `vault_audit_recent`: Returns recent audit log entries plus SHA-256 / ECDSA ledger verification status.

### 3. Switching Vault Backend (`Local Vault` ↔ `T3 Cloud Enclave`)
Click the **Local Vault** button in the top-right header to open **Vault Backend Provider**:
- **Local Vault (Default)**: Keeps everything encrypted locally with zero external network dependencies.
- **T3 Cloud Enclave**: Enter a Terminal 3 environment (`testnet` / `sandbox` / `production`) to probe DKG hardware attestation (`fetchDkgAttestation`), authenticate via ETH Key (ML-KEM + SIWE) or Agent API Key (`discoverWhoami`), and sync secrets/egress rules to T3N.

### 4. Chrome MV3 Extension (Optional, for Browser Workflows)
```bash
npm run build:ext
```
1. Open Chrome and go to `chrome://extensions`.
2. Enable **Developer mode**.
3. Click **Load unpacked** and select `dist-extension/`.
4. Open the **T3 Enclave Vault** Popup or Side Panel (`https://*/*` requests are gated per-credential by your Egress Allowlist).

---

## Testing & Building

```bash
# Run all unit & integration tests (Policy Engine, Audit Ledger, Enclave Vault, Backend Registry, MCP Handler)
npm test

# Build Web Control Plane (dist/), Chrome Extension (dist-extension/), and MCP Server (dist-mcp/)
npm run build:all
```

---

## Project Structure

```text
├── contracts/vault-proxy/          # Reference T3N Wasmtime TEE contract (Rust + WIT)
├── public/manifest.json            # Chrome Extension Manifest V3 (general HTTPS gated by Egress Allowlist)
├── src/
│   ├── core/
│   │   ├── crypto.ts               # AES-256-GCM sealing, canonical SHA-256, ECDSA P-256
│   │   ├── storage.ts              # Unified storage (Chrome storage / Local file bridge / localStorage)
│   │   ├── fileStore.ts            # Node file store (~/.t3-enclave-vault/vault.json)
│   │   ├── policyEngine.ts         # Read-Only, Hard-Block DELETE, Egress Allowlist, path prefix, rate limit
│   │   ├── auditLedger.ts          # Hash-chained & signed audit ledger + tamper simulation
│   │   ├── t3nAdapter.ts           # @terminal3/t3n-sdk client & response scrubbing
│   │   ├── enclaveVault.ts         # Core EnclaveVault & http-with-placeholders proxy
│   │   └── vaultBackend.ts         # VaultBackend abstraction (LocalVaultBackend & T3CloudEnclaveBackend)
│   ├── mcp/
│   │   ├── handler.ts              # MCP JSON-RPC 2.0 tool router
│   │   └── server.ts               # Stdio MCP Server entrypoint
│   └── components/                 # TopBar, VaultPanel, AuditLogPanel, Modals (Add, Test Rule, MCP, Backend)
└── tests/                          # Vitest test suite
```
