# Agent Key Vault

English | [简体中文](./docs/README.zh-CN.md) | [Security Model](./docs/SECURITY_MODEL.md)

**A placeholder-based AI Agent credential vault & API policy firewall.** Runs locally by default with **Authoritative `vaultd` Daemon + Thin Web Control Plane + Local MCP Server** (for Cursor, Claude Desktop, Antigravity, OpenClaw), and supports **Self-Hosted Remote `vaultd`** (Docker / LAN / cloud with TLS) and **Terminal 3** (labeled **TEE** only when hardware quote attestation is cryptographically verified).

---

## Why Agent Key Vault?

AI Agents need to call third-party APIs and internal services—but placing raw API keys, OAuth tokens, or PATs into an Agent's prompt, `.env`, or external platform exposes them to prompt injection, unintended `DELETE` calls, and secret exfiltration to untrusted hosts.

**Agent Key Vault** separates AI planning from secret injection and policy enforcement:
1. **Thin Web Control Plane (Credentials + Audit Log, `EN / 中文`)**: Manage keys, configure allowed domains (`Egress Allowlist`) and path prefixes, toggle `Read-Only (GET Only)` / `Hard-Block DELETE`, dry-run validate policy rules (`validated-not-sent`, without unsealing secrets or sending traffic), confirm credential erasure by name, manage per-credential Profiles/migrations, and inspect paginated audit logs.
2. **No Plaintext in AI Context or MCP Tool Responses**:
   - Secrets are sealed locally using **DEK/KEK envelope encryption** (`local-vault`): each secret is encrypted with a random 256-bit **DEK** (`AES-256-GCM`, unique 12-byte nonce), and the DEK is wrapped (`wrappedDek`) by a **KEK** stored in **macOS Keychain** (default on macOS) or derived from a Master Password (`>= 12` chars) via **Argon2id** (default) / **scrypt** (`vault.json` never stores plaintext passwords, KEKs, or raw DEKs).
   - AI Agents and MCP `vault_list_capabilities` receive **only** `{{vault.*}}` placeholders, `last4` character tails, and policy summaries—never raw secrets.
   - `scrubResponseForAgent()` (`responseScrubber.ts`) strips raw, JSON-escaped, URL-encoded, and Base64/Base64url secret variants plus common token patterns from upstream HTTP responses before returning text to the Agent *(defense-in-depth layer, not the core security boundary)*.
3. **Authoritative `vaultd` Kernel & Per-Credential Profiles**:
   - **`local-vault` (Default)**: Local software vault (AES-256-GCM + ECDSA P-256) with zero external dependencies, persisted via `FileAuthorityStore` (Snapshot + SHA-256 binary WAL + `0700`/`0600` `authority.lock`) alongside `~/.agent-key-vault/vault.json`, with Gateway and Authority Core isolated over a `0600` Unix Domain Socket by default (`AuthorityKernel` + single-use `ExecutionPermit` + `CredentialBindingV3`). *Not a hardware TEE.*
   - **`remote-storage` (Ciphertext CAS Store)**: Optional remote encrypted envelope store (`RemoteCiphertextStoreProvider`) storing ONLY AAD-bound `RemoteEnvelopeV1` ciphertext + CAS `etag`—never holding KEK/DEK or unsealing secrets remotely, and refusing silent fallback to Local ciphertext.
   - **`t3-remote-unattested` / `t3-hardware-tee` (`t3-cloud` via lazy-loaded `@terminal3/t3n-sdk`)**: Connects to a Terminal 3 node (`testnet` / `sandbox` / `production`). Labeled as **TEE** (`t3-hardware-tee`) **only** when a pinned `TrustAnchor` is present and hardware attestation verification (`verifyDkgAttestation` / attested `T3nClient.handshake()`) succeeds; otherwise labeled `Terminal 3 Provider (Attestation not verified · Fail Closed)`.
   - **Self-Hosted Isolated `vaultd`**: Standalone HTTP/HTTPS/Docker daemon (`dist/daemon/server.mjs`) running on loopback or a separate container, LAN host, or cloud server with Admin/Agent role-separated Bearer tokens (`POST /v1/ui/session` short-lived UI sessions; no `sessionStorage` token persistence).
4. **Hash-Chained & Signed Audit Log (`vault.json.audit.json`)**: Every vault change, allowed request, policy denial, and migration is appended to a separated **SHA-256** hash chain (`prevHash → entryHash`) signed with **ECDSA P-256** (guaranteeing single terminal per `intentSeq` across `REQUEST_INTENT` → `REQUEST_STARTED` → `COMPLETED` / `FAILED` / `DENIED` / `UNKNOWN`, plus startup recovery and cursor pagination). Detects corruption, truncation, and naive unsigned edits (and full-chain forgery when compared against externally exported JSON proofs).

---

## Security Boundaries & Non-Goals

For the full threat analysis, see **[docs/SECURITY_MODEL.md](./docs/SECURITY_MODEL.md)**.

### In Scope (What Agent Key Vault Defends Against)
- **Prompt Injection trying to leak credentials**: The AI Agent context holds only `{{vault.*}}` placeholders and `last4` masks; upstream responses are scrubbed before returning to the Agent.
- **Agent directly reading raw credentials**: No UI view, API, or MCP tool returns raw secret values or ciphertext to the Agent.
- **Agent sending authenticated requests to unauthorized hosts or internal networks (SSRF / DNS Rebinding / Open Redirects)**: `evaluatePolicy()` + `ssrfGuard.ts` block private/loopback/link-local/ULA/CGNAT/Cloud Metadata IPs, disable automatic redirects by default, block HTTPS→HTTP downgrades, strip auth headers on cross-origin redirects, and enforce timeout/body-size limits. **Full Fail-Closed DNS resolution and IP-pinned TCP/TLS connections apply ONLY to Node.js / MCP / Daemon (`vaultd`) execution paths** (`nodeNetworkTransport.ts`); the Thin Web Control Plane delegates all execution to `vaultd` so browser `fetch` never makes direct upstream requests.
- **Agent executing `DELETE` or high-risk write requests**: `readOnly` (`GET`/`HEAD` only), `blockDelete`, `blockedPathPatterns` (`/delete`, `/settings`, `/keys`, `/hooks`, `/transfer`), and `allowedPathPrefixes` reject unauthorized requests (`403 DENIED`) before secret unsealing.
- **Offline copy of `vault.json`**: `vault.json` stores only Secret ciphertexts, AES-GCM nonces, KDF salt/parameters, `wrappedDek`, and policy/audit metadata—without the macOS Keychain KEK or Master Password, an offline copy cannot be decrypted.

### Non-Goals / Out of Scope (What It Does NOT Defend Against)
- **Malicious process under the same OS user** (in `local-vault` mode): Same-UID processes can read unlocked process memory, access same-UID Keychain items, or modify local files.
- **Local `root` or Administrator attackers**: Privileged local attackers can inspect memory, read files, replace binaries, or intercept inputs. Hardware TEEs protect *remote* node memory from cloud operators, not a compromised *local* endpoint.
- **Malicious browser extensions**: Extensions with host/storage/debugging permissions can read page state or intercept `fetch`.
- **Tampered local dependencies or build chain**: Compromised `npm` packages, bundler plugins, or modified `dist/mcp/server.mjs` run in the same trust boundary and can bypass policy checks.
- **Standalone local audit anti-forgery without external anchoring**: In `local-vault` mode, the ECDSA signing private key is wrapped by the DEK inside `vault.json`; once unlocked (or with Keychain/Master Password access), a local attacker could unwrap it and re-sign the chain unless you compare against an externally exported JSON proof / head hash.

---

## Architecture & Flow

### 5-Module Engineering Structure (3 Runtime Modules + 2 Contract Boundaries)

```mermaid
flowchart LR
    Clients["packages/clients<br/>(Web / CLI / MCP / Shared)"] -->|"strict contract import"| ClientAPI["packages/client-vaultd-api<br/>(v1 DTO / Errors / Scopes / Helpers)"]
    Vaultd["packages/vaultd<br/>(Single Authority: Kernel + Workflows + 8 Modules)"] -->|"implements"| ClientAPI
    Vaultd -->|"routes via"| SPI["packages/profile-spi<br/>(v1 Ports + SPI + Contract Testkit)"]
    Profiles["packages/profiles/*<br/>(local / remote-storage / t3 / template)"] -->|"implements"| SPI
    Vaultd -. "only vaultd/bootstrap wires concrete profiles" .-> Profiles
```

### Request & Data Flow

```mermaid
flowchart LR
    U["User<br/>(Thin Web Control Plane)"] -->|"Admin Bearer: Add Key + Policies"| VD["Authoritative vaultd Daemon<br/>(Node.js, 127.0.0.1:8787 / TLS)"]
    CLI["Vault CLI<br/>(status / lock / passwd / rotate-dek)"] -->|"Routes via .vaultd.json"| VD

    A["External AI Agent<br/>(Cursor / Claude / OpenClaw)"] -->|"MCP stdio: vault_http_request<br/>(holds {{vault.*}} placeholder only)"| MCP["Local MCP Server<br/>(dist/mcp/server.mjs)"]
    MCP -->|"Agent Bearer via .vaultd.json"| VD

    VD -->|"Kernel + 8 Modules + Keychain/Argon2id"| FW{"Policy Firewall<br/>(Read-Only / No-Delete / Egress Allowlist)"}
    VD -->|"Per-Credential Profile + Provider Host"| T3["Terminal 3 TEE Profile<br/>(Fail-Closed Attestation)"]

    FW -- "Denied" --> LOG["Separated AuditJournal<br/>(vault.json.audit.json)"]
    FW -- "Allowed (DNS Pinning)" --> API["Target HTTPS API"] -->|"Scrubbed Response"| A
    FW -- "Allowed" --> LOG
    T3 --> API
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
| **1. Authoritative Daemon + Web Control Plane + MCP** *(Most Common)* | `npm run build && npm run daemon`<br/>`npm run build:mcp` | Starts `vaultd` (`http://127.0.0.1:8787`) serving the Thin Web Control Plane and authoritative vault runtime, plus builds `dist/mcp/server.mjs` for your IDE MCP config. |
| **2. Isolated Proxy Daemon (Docker / LAN / Aliyun)** | `npm run daemon`<br/>*(or `docker build` + `docker run`)* | Starts the process-isolated HTTP/HTTPS proxy daemon (`dist/daemon/server.mjs` on port `8787`) with separate Admin/Agent tokens. |
| **3. CLI Key Management (`lock`/`unlock`/`passwd`/`rotate-dek`/`migrate`)** | `npm run build:cli`<br/>`node dist/cli/vault.mjs status` | Manages vault lock state, diagnostics (`doctor`), master password, DEK rotation, and profile migrations via `vaultd` (fails closed if `vaultd` is unreachable). |
| **4. Run Tests, Security Scans & All Builds** | `npm run security:check`<br/>`npm run build:all` | Runs TypeScript check, boundary & bidirectional capability coverage checks (`check:arch`), 83 Vitest tests across 27 files, secret/SAST scans, and builds Web UI, MCP, CLI, and Daemon. |

---

### Prerequisites
- Node.js `>= 20` and `npm`

### 1. Start `vaultd` & Thin Web Control Plane (Recommended)
```bash
npm run build
npm run daemon
```
Then open `http://127.0.0.1:8787` in your browser:
- `vaultd` serves the Thin Web Control Plane (`dist/web/`) directly and auto-connects on loopback (`127.0.0.1`) with short-lived in-memory UI sessions (`/v1/ui/session`; no raw Admin tokens in `sessionStorage`). All encryption, OS Keychain / Master Password unlocking, DNS pinning, rate limits, and audit logging execute **strictly inside Node.js `vaultd`**.
- Supports **Lock** (confirmed asynchronously with `ExecutionPermit` revocation), **Idle Auto-Lock** (with explicit confirmation before disabling), **Change Master Password** (re-wraps DEK only), and **Rotate DEK** from **Lock** / **Keys**.
- For UI hot-reload development, run `npm run daemon` in one terminal and `npm run dev` in another (`vite.config.ts` proxies `/v1` to `http://127.0.0.1:8787`).
- Click **Add Secret** to store any API key or token, customize **Allowed Hosts** and **Allowed Path Prefixes**, click **Test Rule** for zero-unseal / zero-send **Dry-Run Policy Check** (`validated-not-sent`), open **MCP Setup** for copy-ready absolute paths (`/v1/setup/mcp`), and open **Profiles & Providers** to configure `defaultProfileId` (for newly created secrets) or migrate individual credentials.

### 2. Local MCP Server (For Cursor, Claude Desktop, Antigravity, etc.)
Build the standalone MCP server bundle:
```bash
npm run build:mcp
```
This outputs `dist/mcp/server.mjs`. Add it to your MCP client configuration (e.g. Cursor `~/.cursor/mcp.json` or Claude Desktop `claude_desktop_config.json`):
```json
{
  "mcpServers": {
    "agent-key-vault": {
      "command": "node",
      "args": ["/absolute/path/to/agent-key-vault/dist/mcp/server.mjs"],
      "env": {
        "AGENT_VAULT_PATH": "~/.agent-key-vault/vault.json"
      }
    }
  }
}
```
> **Optional — Remote Proxy & Terminal 3**: MCP connects strictly to a running `vaultd` authority (auto-discovered via `${vaultPath}.vaultd.json` or configured via `AGENT_VAULT_REMOTE_URL` + `AGENT_VAULT_REMOTE_TOKEN`) and fails closed if unreachable (offline mode is retired). To connect to Terminal 3, pass `T3N_ENV=testnet`, `T3N_ETH_KEY=0x...`, and optionally `T3N_ORG_DID=did:t3n:...` in `env`.

#### MCP Tools Provided
- `vault_list_capabilities`: Returns credential IDs, `{{vault.*}}` placeholders, allowed hosts, path prefixes, and policy summaries (no plaintext).
- `vault_http_request`: Executes an outbound HTTPS request after enforcing Read-Only / No-Delete and Egress Allowlist checks, scrubs echoed secrets, and records a signed audit entry bound to the authenticated token `ActorContext`.
- `vault_audit_recent`: Queries caller-scoped audit entries via `/v1/audit/self` (Agent tokens only see their own session/actor records; full Admin audit & ledger verification remain restricted to Admin tokens).

### 3. Vault CLI (`lock`, `unlock`, `passwd`, `rotate-dek`, `migrate`, `doctor`)
Build and run the Vault CLI (`dist/cli/vault.mjs`):
```bash
npm run build:cli
node dist/cli/vault.mjs status
node dist/cli/vault.mjs doctor            # Inspect Authority ID, active profile, and provider health
node dist/cli/vault.mjs init              # Uses OS Keychain if available, or --password
node dist/cli/vault.mjs unlock
node dist/cli/vault.mjs lock
node dist/cli/vault.mjs passwd            # Change master password (re-wraps DEK only)
node dist/cli/vault.mjs rotate-dek        # Rotate DEK & re-encrypt all secrets with fresh nonces
node dist/cli/vault.mjs profiles          # List registered profiles and defaultProfileId
node dist/cli/vault.mjs migrate <id> <profileId>  # Fenced Saga migration across storage profiles
```

### 4. Connecting to Remote `vaultd` Instances
Click the top-right **Profiles & Providers** pill (e.g. `local-vault`) → **Authority Host** tab to connect the Control Plane UI to a remote TLS-protected `vaultd` (`https://your-host:8787`) with an Admin Bearer Token (held strictly in JS memory for the active tab).

---

## Testing & Building

```bash
# Run all unit & integration tests (Policy Engine, SSRF/Redirect, FileStore, Envelope, Profile SPI, Security Regression)
npm test

# Run security regression checks (typecheck + architecture boundary check + tests + secret scan + SAST)
npm run security:check

# Run production dependency vulnerability audit (Fail Closed on Critical)
npm run audit:prod

# Build Web Control Plane (dist/web/), MCP Server (dist/mcp/), CLI (dist/cli/), and Isolated Daemon (dist/daemon/)
npm run build:all
```

---

## Project Structure

```text
├── architecture/
│   ├── capabilities.yaml               # Machine-checked capability matrix (owners, invariants, tests)
│   └── module-ownership.yaml           # Vertical module ownership & exclusive store ledger
├── Dockerfile                      # Container image for Self-Hosted Isolated Proxy Daemon
├── docs/
│   ├── README.zh-CN.md                 # Chinese documentation
│   ├── SECURITY_EXCEPTIONS.md          # Time-bound dependency vulnerability exceptions register
│   └── SECURITY_MODEL.md               # Formal threat model, scope matrix, and cryptographic limits
├── scripts/
│   ├── checkArchitectureBoundaries.mjs # 5-module, gateway/kernel/runtime & intra-vaultd boundary gate
│   ├── checkCapabilityCoverage.mjs     # Capability coverage verification for architecture/capabilities.yaml
│   ├── checkStateOwnership.mjs         # Exclusive store & module ownership gate (check:arch)
│   ├── checkUiMessages.mjs             # Bilingual JSON i18n key parity & placeholder verification
│   └── securityCheck.mjs               # Zero-dependency Secret Scan & SAST static checks
├── packages/
│   ├── clients/                        # Runtime Module 1: Thin clients (strictly contract-only API imports)
│   │   ├── shared/                     # vaultdClientTransport.ts & shared client API adapter
│   │   ├── web/                        # Thin Web Control Plane (App.tsx, hooks/, components/*, i18n/)
│   │   ├── cli/                        # vaultCli.ts (status, init, lock, unlock, passwd, rotate-dek, profiles, migrate, doctor)
│   │   └── mcp/                        # Stdio MCP Server (server.ts, handler.ts with /v1/audit/self)
│   ├── client-vaultd-api/              # Contract Boundary 1: Client <-> vaultd (v1 DTO, schemas, errors, testkit)
│   ├── vaultd/src/                     # Runtime Module 2: Single authoritative control daemon
│   │   ├── bootstrap/                  # Composition Root (createAuthorityStore/Kernel/Modules/Registry/Workflows/Dispatcher, authorityRuntime, daemonMain)
│   │   ├── kernel/                     # AuthorityKernel, DurableAuthorityStore, UnitOfWork, IdempotencyStore, CapabilityPermitIssuer
│   │   ├── workflows/                  # executeCredentialWorkflow, migrateCredentialWorkflow, lockAuthorityWorkflow, backupAuthorityWorkflow, restoreAuthorityWorkflow
│   │   ├── gateway/                    # Isolated HTTP/Static Gateway & CoreAuthorityPort (in-proc / 0600 UDS)
│   │   ├── runtime/                    # Scoped Provider Host isolation & supervision (providerHostSupervisor, providerHostClient, providerHostMain)
│   │   ├── modules/                    # 8 vertical capability owners (identity/lifecycle/credentials/policy/execution/audit/profiles/migration)
│   │   └── infrastructure/             # FileAuthorityStore (Snapshot + SHA-256 WAL + 0700/0600 lock), MemoryAuthorityStore, Keychain, Transport, Crypto
│   ├── profile-spi/                    # Contract Boundary 2: vaultd <-> Profile (orthogonal Ports, v1 SPI & Testkit)
│   └── profiles/                       # Runtime Module 3: Execution & ciphertext custody implementations
│       ├── local/                      # LocalProfileProvider
│       ├── remote-storage/             # RemoteCiphertextStoreProvider (encrypted CAS envelope store only; no KEK/DEK)
│       ├── t3/                         # T3ProfileProvider, t3nAdapter & TEE contract (contracts/vault-proxy)
│       └── template/                   # Third-party Profile SPI scaffold
└── tests/                              # Vitest test suite (83 tests across 27 files)
```
