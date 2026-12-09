# Security Model & Threat Boundaries

This document defines the exact security guarantees, trust boundaries, and non-goals of **Agent Key Vault**. Security claims are scoped strictly to what the current implementation enforces and can cryptographically verify.

---

## 1. Execution & Trust Modes

Agent Key Vault separates **credential storage/execution** from **AI planning** inside the single authoritative `packages/vaultd` Kernel and the Profile SPI (`packages/profile-spi`). There are distinct execution modes (`ExecutionMode`):

| Mode (`ExecutionMode`) | Where Secrets Are Stored & Unsealed | Hardware TEE? | Remote Attestation Verified? |
| :--- | :--- | :--- | :--- |
| **`local-vault`** *(Default)* | Local authoritative `vaultd` storage (`~/.agent-key-vault/vault.json`, or optional `remote-storage` ciphertext-only CAS without KEK/DEK) | **No** (software AES-256-GCM) | **No** |
| **`t3-remote-unattested`** | Remote Terminal 3 node accessed without verified hardware quote (`unsafe_trust_server` fallback or plain API-key `discoverWhoami`) | **Unverified** (treated as standard remote TLS server) | **No** |
| **`t3-hardware-tee`** | Remote Terminal 3 TEE cluster where `resolveTrustAnchor()` returned a pinned `TrustAnchor` and hardware quote verification (`verifyDkgAttestation` / verified `T3nClient.handshake()`) succeeded | **Yes** (Intel TDX / AMD SEV-SNP) | **Yes** |

> **Labeling Rule**: Only `t3-hardware-tee` (connected with verified remote attestation) represents a hardware **TEE**. `local-vault` is a local software vault and policy proxy—it does **not** provide hardware memory encryption or enclave isolation.

---

## 2. Concrete, Verifiable Guarantees (What It Actually Enforces)

Instead of blanket "zero plaintext" or "unbreakable" claims, Agent Key Vault provides these specific, testable guarantees:

1. **No Plaintext Secrets in AI Agent Context or MCP Tool Responses**
   - `listSecrets()`, `getCapabilities()`, and the MCP tool `vault_list_capabilities` return **only** `credentialId`, `{{vault.*}}` placeholders, `last4` character tails, and policy summaries.
   - `executeCredentialWorkflow()` / `executeHttpProxy()` / `vault_http_request` accepts placeholder-only request metadata from the Agent; plaintext is unsealed only inside the proxy execution function for header injection, and `scrubResponseForAgent()` (`packages/vaultd/src/modules/execution/responseScrubber.ts`) strips exact secret matches, JSON-escaped, URL-encoded, Base64/Base64url variants, plus common token prefixes (`ghp_`/`sk-`/`ya29.`) and sensitive JSON keys before returning response text to the Agent.
   - **Defense-in-Depth Notice**: `scrubResponseForAgent()` is strictly a **defense-in-depth** layer, **not** the core security boundary (an adversarial upstream server can encode, encrypt, or obfuscate secrets in arbitrary ways). The core security boundary is keeping raw credentials out of Agent context and enforcing pre-unseal policy, Egress Allowlist, and SSRF guards.
   - **Honest limit & Envelope Encryption**: Plaintext *does* exist transiently in the Vault proxy process memory while unlocked and during outbound `fetch` execution. On `vault lock` or idle auto-lock, application references to `CryptoKey` DEK / signing keys are cleared (`null`) and raw `Uint8Array` KEK/DEK byte buffers are overwritten (`zeroizeBytes`); due to JavaScript/WebCrypto runtime GC limits, physical memory scrubbing is best-effort rather than guaranteed. At rest in `local-vault` mode, secrets are encrypted with a random 256-bit **DEK** (AES-256-GCM, unique 12-byte nonce per secret), and the DEK is wrapped (`wrappedDek`) by a **KEK** stored in OS Keychain (macOS Keychain, Windows PasswordVault, or Linux Secret Service with active D-Bus) or derived from a Master Password (`>= 12` chars) via **Argon2id** (default) or **scrypt**. `vault.json` stores only ciphertexts, nonces, KDF salt/parameters, and `wrappedDek`—never the Master Password, KEK, or raw DEK. Audit entries are stored separately in `vault.json.audit.json`.

2. **Policy Firewall Enforcement Before Secret Injection**
   - **Policy Firewall (`packages/vaultd/src/modules/policy/policyEngine.ts`)**: `evaluatePolicy()` runs **before** any secret is unsealed (and `dryRun: true` hard-gates before unsealing, DNS lookup, or network send, returning `validated-not-sent` / `sent: false`):
     - **HTTPS Required**: Rejects `http://` targets (including localhost/loopback by default) and embedded URL credentials (`userinfo`).
     - **SSRF & DNS Guards (`netAddressCheck.ts`, `modules/execution/ssrfGuard.ts`, `nodeNetworkTransport.ts`)**: Denies IPv4/IPv6 loopback (`127.0.0.0/8`, `::1`, `localhost`), RFC1918 private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), Link-local (`169.254.0.0/16`, `fe80::/10`), IPv6 ULA (`fc00::/7`), CGNAT (`100.64.0.0/10`), and unconditionally blocks Cloud Metadata endpoints (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`, `metadata.google.internal`). Full Fail-Closed DNS resolution and IP-pinned TCP/TLS connections apply to **Node.js / MCP / Daemon (`vaultd`)** execution paths; Thin Web UI routes all execution strictly through `vaultd` (`https://` required for non-loopback).
     - **Redirect, Size & Timeout Guards**: Automatic redirects are disabled (`redirect: "manual"`). When `followRedirects` is enabled, each hop (up to `maxRedirects = 5`) re-evaluates protocol/host/path/DNS, blocks `HTTPS -> HTTP` downgrades, and strips authentication headers on cross-origin redirects. Enforces request timeout (`15s`), max request body (`1 MiB`), and max response body (`2 MiB`).
     - **Egress Allowlist (`enforceEgressAllowlist`)**: Exact lowercase `URL.hostname` matching against `allowedHosts` (prevents subdomain/suffix spoofing like `api.example.com.attacker.dev`).
     - **Read-Only / Method Guards**: `readOnly: true` allows only `GET` and `HEAD`; `blockDelete: true` hard-blocks `DELETE` and `blockedPathPatterns` (`/settings`, `/keys`, `/hooks`, `/delete`, `/transfer`); `allowedPathPrefixes` restricts request paths; per-credential sliding-window rate limits and optional TTL expiry are enforced.
   - If policy evaluation fails, the secret is never unsealed and no outbound `fetch` is issued.

3. **Scoped Audit Integrity Detection (`AuditLedger`)**
   - Each entry links to the previous entry via `prevHash → entryHash` (`SHA-256` over deterministic canonical JSON) and carries an **ECDSA P-256** signature over `entryHash`.
   - **What it detects**:
     - Accidental file corruption, truncation, or missing/reordered entries (`seq` / `prevHash` mismatch).
     - Naive post-hoc modification of any entry's URL, verdict, actor, or timestamp when hashes/signatures are not validly re-computed.
     - Full-chain forgery or truncation **if** the user compares against a previously exported proof (`Export JSON`) or head hash stored outside the compromised machine, **or** when signing is performed inside an attested `t3-hardware-tee`.
   - **What it does NOT detect by itself**:
     - In `local-vault` mode, the ECDSA signing private key is wrapped by the DEK (`wrappedSigningPrivateKey`) inside `VaultEnvelopeV2` (so offline `vault.json` thieves cannot unwrap it). However, once the vault is unlocked—or if an attacker holds the Master Password / same-UID Keychain access—they can unwrap the signing key, modify entries, and re-sign the entire chain unless you verify against an externally saved head hash / JSON proof.

---

## 3. Threat Model Matrix (In-Scope vs. Out-of-Scope)

| Threat Scenario | In Scope? | Status & Explanation |
| :--- | :--- | :--- |
| **1. Prompt Injection tricks Agent into leaking credentials** | **Yes** | **Mitigated.** The AI Agent context and MCP `vault_list_capabilities` only contain `{{vault.*}}` placeholders and `last4`. Even if prompted to print or exfiltrate secrets, the Agent has no raw secret to output, and `scrubResponseForAgent()` redacts echoed tokens from upstream responses. |
| **2. Agent tries to read raw credentials directly** | **Yes** | **Mitigated.** No API, UI view, or MCP tool exposes raw stored secret values or ciphertext back to the Agent. |
| **3. Agent sends authenticated requests to an unauthorized domain** | **Yes** | **Mitigated.** `evaluatePolicy()` verifies `URL.hostname` against `allowedHosts` before unsealing the secret. Requests to unapproved domains (e.g., `evil-collector.attacker.dev`) are blocked (`403 DENIED`) before secret unsealing. |
| **4. Agent attempts `DELETE` or high-risk write operations** | **Yes** | **Mitigated.** With `readOnly` (`GET`/`HEAD` only) or `blockDelete` enabled, `DELETE`, unapproved `POST`/`PUT`/`PATCH`, and blocked path patterns (`/delete`, `/settings`, etc.) are rejected (`403 DENIED`) before secret unsealing. |
| **5. Malicious process running under the same OS user** | **No** *(local-vault)* | **Out of Scope in `local-vault`.** Same-UID processes can read `~/.agent-key-vault/vault.json` (`0600` protects other OS users, not same-UID processes), inspect process memory, or modify local files. Even in `t3-hardware-tee`, a compromised local process can misuse the user's local session/auth token. |
| **6. Local `root` or Administrator attacker** | **No** | **Out of Scope.** A privileged local attacker can inspect process memory, read any file or browser storage, tamper with local binaries, or capture credentials as they are typed or injected. Hardware TEE protects *remote* node memory from remote cloud operators, not a compromised *local* endpoint. |
| **7. Offline copy of the Vault file (`vault.json`)** | **Yes** | **Mitigated (Envelope Encryption).** `vault.json` stores only AES-256-GCM ciphertexts, nonces, KDF salt/parameters, and `wrappedDek`. The KEK is held in OS Keychain (`MacOsKeychainProvider`, `WindowsCredentialManagerProvider`, or `LinuxSecretServiceProvider`) or derived from the user's Master Password (`>= 12` chars) via **Argon2id** / **scrypt** when system Keychain is unavailable (e.g. headless Linux/Docker/browser). Copying `vault.json` offline cannot decrypt any secret without the Keychain entry or Master Password. |
| **8. Malicious browser extension** | **No** | **Out of Scope.** A malicious browser extension with host/storage/debugger permissions can inspect web page DOM/memory, intercept `fetch`, or compromise browser-hosted keys. |
| **9. Tampered local dependencies or build chain** | **No** | **Out of Scope.** Compromised `npm` packages, Vite/esbuild plugins, or modified `dist/mcp/server.mjs` execute arbitrary JavaScript in the same process and can bypass policy checks or exfiltrate unsealed secrets. |

---

## 4. Operational Recommendations

- **Least Privilege**: Keep `Read-Only (GET Only)` and `Hard-Block DELETE` checked unless write access is strictly required, and narrow `allowedHosts` and `allowedPathPrefixes` to the minimum endpoints needed.
- **External Audit Anchoring**: Periodically click **Export JSON** on the Audit Log panel and store the proof/head hash outside the local host if you need to detect full-chain re-signing after a local compromise.
- **Remote Hardware Isolation**: When storing secrets outside your local machine or sharing across remote/cloud agents, connect to a verified `t3-hardware-tee` backend with a pinned `TrustAnchor` (avoiding `unsafe_trust_server` in production).
