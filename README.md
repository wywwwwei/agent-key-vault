# Agent Key Vault

English | [简体中文](./README.zh-CN.md)

**Zero-plaintext AI Agent credential vault & API firewall.** Runs locally out of the box with a **Local Vault + MCP Server** (for Cursor, Claude Desktop, Antigravity, OpenClaw) and supports pluggable remote hardware TEE backends such as **Terminal 3 (`T3 Cloud Enclave`)**, plus a **Web Control Plane** and optional **Chrome MV3 Extension**.

---

## Why Agent Key Vault?

AI Agents need to interact with third-party APIs and internal services—but placing raw API keys, OAuth tokens, or PATs into an Agent's prompt, `.env`, or external platform exposes them to prompt injection, destructive `DELETE` operations, and secret exfiltration.

**Agent Key Vault** enforces strict isolation between AI planning and secret usage:
1. **Control Plane UI (Credentials + Audit Log)**: Store keys, configure allowed domains (`Egress Allowlist`) and path prefixes, toggle `Read-Only (GET Only)` / `Hard-Block DELETE`, dry-run test rules in 1 click, and inspect every `ALLOWED` / `DENIED` attempt in real time.
2. **Pluggable `VaultBackend` Abstraction**:
   - **`Local Vault` (Default)**: Zero external dependencies. Seals secrets locally with **AES-256-GCM** and signs audit entries with **ECDSA P-256**, stored in `~/.agent-key-vault/vault.json` (shared between the Web Control Plane and Local MCP Server), `localStorage`, or `chrome.storage.local`.
   - **`T3 Cloud Enclave` (External Hardware TEE)**: Powered by **`@terminal3/t3n-sdk`**, switches to a Terminal 3 hardware TEE cluster (`testnet` / `sandbox` / `production`) with DKG attestation probing (`fetchDkgAttestation`), ML-KEM + SIWE or Agent Key auth, and `SessionOrgDataClient` (`secretWrite`, `setAgentEgress`).
3. **Local MCP Server**: Exposes `vault_list_capabilities`, `vault_http_request`, and `vault_audit_recent` over stdio JSON-RPC so external AI Agents only see `{{vault.*}}` placeholders and never touch raw secrets.
4. **Tamper-Evident Audit Ledger**: Every vault mutation, allowed request, and blocked violation is chained via **SHA-256** (`prevHash → entryHash`) and signed with **ECDSA P-256**, featuring one-click chain verification, non-destructive tamper simulation, and exportable JSON proofs.

---

## Architecture & Flow

```mermaid
flowchart LR
    U["User<br/>(Web UI / Chrome Ext)"] -->|"Add Key + Set Allowed Hosts & Read-Only"| UI["Vault Control Plane<br/>(Credentials + Audit Log)"]
    UI <-->|"Shared ~/.agent-key-vault/vault.json<br/>(via Local Bridge)"| VB["VaultBackend Abstraction"]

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
git clone https://github.com/wywwwwei/agent-key-vault.git
cd agent-key-vault
npm install
npm run dev
```
- Opens the 2-pane Control Plane (**Credentials & Domain Policies** + **Access & Denial Audit Log**).
- When started via `npm run dev` (or `npm run preview`), a built-in Vite local bridge (`/__vault_store`) automatically persists secrets and audit logs to `~/.agent-key-vault/vault.json`—the exact same store used by the Local MCP Server—and refreshes the Audit Log live every 2.5s.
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
> **Optional — Run MCP against T3 Cloud Enclave**: Pass `T3N_ENV=testnet`, `T3N_ETH_KEY=0x...`, and optionally `T3N_ORG_DID=did:t3n:...` in `env` to automatically authenticate the MCP Server with Terminal 3 on startup.

#### MCP Tools Provided
- `vault_list_capabilities`: Returns credential IDs, `{{vault.*}}` placeholders, allowed hosts, path prefixes, and policy summaries (zero plaintext).
- `vault_http_request`: Executes an outbound HTTPS request after enforcing Read-Only / No-Delete and Egress Allowlist checks, scrubs echoed secrets, and records a signed audit entry.
- `vault_audit_recent`: Returns recent audit log entries plus SHA-256 / ECDSA ledger verification status.

### 3. Switching Vault Backend (`Local Vault` ↔ `T3 Cloud Enclave`)
Click the **Local Vault** button in the top-right header to open **Vault Backend Provider**:
- **Local Vault (Default)**: Keeps everything encrypted locally with zero external network dependencies.
- **T3 Cloud Enclave**: Select a Terminal 3 environment (`testnet` / `sandbox` / `production`) to probe DKG hardware attestation (`fetchDkgAttestation`), authenticate via ETH Key (ML-KEM + SIWE) or Agent API Key (`discoverWhoami`), and sync secrets/egress rules to T3N.

### 4. Chrome MV3 Extension (Optional, for Browser Workflows)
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
│   │   ├── fileStore.ts            # Node file store (~/.agent-key-vault/vault.json)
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
