# Agent Key Vault

[English](./README.md) | 简体中文

**零明文 AI Agent 凭证保险箱与 API 权限防火墙。** 默认以 **Local Vault（本地加密保管）+ 本地 MCP Server** 开箱即用（支持 Cursor、Claude Desktop、Antigravity、OpenClaw），并支持通过抽象后端无缝切换至 **Terminal 3（`T3 Cloud Enclave`）** 等硬件 TEE 托管环境，配套极简 **Web 控制面板** 与可选 **Chrome MV3 扩展**。

---

## 为什么做 Agent Key Vault？

AI Agent 需要调用各类第三方 API 或内部接口，但如果把 API Key、OAuth Token 或 PAT 明文塞进提示词、`.env` 或普通 AI 平台，就会面临提示词注入窃密、误执行 `DELETE` 删库、以及将 Token 外发到攻击者服务器的风险。

**Agent Key Vault** 把密钥保管与 AI 规划彻底隔离：
1. **极简控制面板（凭证策略 + 审计日志）**：存入密钥、配置 `Allowed Hosts`（出站域名白名单）与路径前缀、勾选 `Read-Only (GET Only)` / `Hard-Block DELETE`、一键演练测试规则，并实时查看每一条 `ALLOWED` / `DENIED` 记录。
2. **可插拔的 `VaultBackend` 后端抽象层**：
   - **`Local Vault`（默认，零外部依赖）**：密钥使用 **AES-256-GCM** 在本地加密密封，审计链使用 **ECDSA P-256** 签名，存储在 `~/.agent-key-vault/vault.json`（Web 控制面板与本地 MCP Server 共享同一份本地库）、`localStorage` 或 `chrome.storage.local`。
   - **`T3 Cloud Enclave`（外部硬件 TEE 接入）**：基于 **`@terminal3/t3n-sdk`**，可随时切换接入 Terminal 3 硬件 TEE 集群（`testnet` / `sandbox` / `production`），支持探测 DKG 硬件远程证明（`fetchDkgAttestation`）、ML-KEM + SIWE 或 Agent API Key 认证，并将密钥与出站白名单同步到 T3N `SessionOrgDataClient`（`secretWrite`、`setAgentEgress`）。
3. **本地 MCP Server**：通过标准 stdio JSON-RPC 暴露 `vault_list_capabilities`、`vault_http_request` 与 `vault_audit_recent`，让外部 AI Agent 只见到 `{{vault.*}}` 占位符，永远接触不到真实密钥。
4. **不可篡改审计账本**：每次 Vault 变更、放行调用和拦截记录都通过 **SHA-256 链式哈希**（`prevHash → entryHash`）关联并附带 **ECDSA P-256** 签名，支持一键账本完整性校验、非破坏性模拟篡改检测与导出 JSON 存证。

---

## 架构与数据流

```mermaid
flowchart LR
    U["用户<br/>(Web 控制面板 / Chrome 插件)"] -->|"添加 Key + 配置域名白名单与只读权限"| UI["Vault 控制面板<br/>(凭证策略 + 实时审计日志)"]
    UI <-->|"共享 ~/.agent-key-vault/vault.json<br/>(通过本地 Bridge)"| VB["VaultBackend 抽象层"]

    A["外部 AI Agent<br/>(Cursor / Claude / OpenClaw)"] -->|"MCP stdio: vault_http_request<br/>(仅持有 {{vault.*}} 占位符)"| MCP["本地 MCP Server<br/>(dist-mcp/server.mjs)"]
    MCP --> VB

    VB -->|"默认: 零外部依赖"| LV["Local Vault<br/>(本地 AES-256-GCM + ECDSA P-256)"]
    VB -->|"可选外部接入"| T3["T3 Cloud Enclave<br/>(@terminal3/t3n-sdk 硬件 TEE)"]

    LV --> FW{"策略防火墙<br/>(只读不删 / 禁 DELETE / Egress 域名白名单)"}
    T3 --> FW

    FW -- "拒绝" --> LOG["签名审计账本 (403 DENIED)"]
    FW -- "放行" --> API["目标 HTTPS API"] -->|"脱敏响应"| A
    FW -- "放行" --> LOG
```

---

## 使用方式

### 环境要求
- Node.js `>= 20` 与 `npm`

### 1. 启动本地 Web 控制面板（配合本地 MCP 使用）
```bash
git clone https://github.com/wywwwwei/agent-key-vault.git
cd agent-key-vault
npm install
npm run dev
```
- 打开双栏极简控制面板：左侧 **Credentials & Domain Policies（凭证与域名策略）**，右侧 **Access & Denial Audit Log（放行与拦截审计日志）**。
- 通过 `npm run dev`（或 `npm run preview`）启动时，内置 Vite 本地桥接插件（`/__vault_store`）会自动读写 `~/.agent-key-vault/vault.json`——与本地 MCP Server 共享同一份数据，并每 2.5 秒自动刷新审计日志。
- 点击 **Add Secret** 添加任意 API Key / Token，配置 **Allowed Hosts** 与 **Allowed Path Prefixes**，点击卡片上的 **Test Rule** 可用 `Dry-Run Mode` 一键验证 `GET` / `DELETE` / 恶意域名外发拦截效果。

### 2. 配置本地 MCP Server（接入 Cursor / Claude Desktop / Antigravity 等）
构建独立的 MCP Server 产物：
```bash
npm run build:mcp
```
生成 `dist-mcp/server.mjs` 后，在你的 MCP 客户端配置文件（例如 Cursor 的 `~/.cursor/mcp.json` 或 Claude Desktop 配置）中加入：
```json
{
  "mcpServers": {
    "agent-key-vault": {
      "command": "node",
      "args": ["/你的项目绝对路径/agent-key-vault/dist-mcp/server.mjs"],
      "env": {
        "AGENT_VAULT_PATH": "~/.agent-key-vault/vault.json"
      }
    }
  }
}
```
> **可选 — 让 MCP 直连 T3 Cloud Enclave**：在 `env` 中传入 `T3N_ENV=testnet`、`T3N_ETH_KEY=0x...`（以及可选的 `T3N_ORG_DID=did:t3n:...`），MCP 启动时会自动完成 Terminal 3 认证并切换到远端 TEE 后端。

#### 暴露给 Agent 的 MCP 工具
- `vault_list_capabilities`：列出凭证 ID、`{{vault.*}}` 占位符、允许的域名、路径前缀与权限摘要（零明文）。
- `vault_http_request`：经策略防火墙校验后代发 HTTPS 请求，自动清洗响应中可能回显的密钥并追加签名审计记录。
- `vault_audit_recent`：查询最近操作日志并校验 SHA-256 + ECDSA 账本完整性。

### 3. 切换 Vault Backend（`Local Vault` ↔ `T3 Cloud Enclave`）
点击顶部右侧的 **Local Vault** 按钮打开 **Vault Backend Provider** 面板：
- **Local Vault（默认）**：密钥只留在本地加密保管，零外部依赖。
- **T3 Cloud Enclave**：选择 Terminal 3 环境（`testnet` / `sandbox` / `production`），探测 DKG 硬件证明（`fetchDkgAttestation`），通过 ETH Key（ML-KEM + SIWE）或 Agent API Key（`discoverWhoami`）建立加密通道，实现远端硬件 TEE 托管。

### 4. Chrome MV3 扩展（可选，适合浏览器工作流）
```bash
npm run build:ext
```
1. 打开 Chrome 访问 `chrome://extensions`，开启右上角 **开发者模式（Developer mode）**。
2. 点击 **加载已解压的扩展程序（Load unpacked）**，选择 `dist-extension/` 目录。
3. 打开 **Agent Key Vault** 弹窗或侧边栏即可使用（`manifest.json` 支持通用 `https://*/*` 请求，实际可访问域名由每条凭证的 Egress Allowlist 严格限制）。

---

## 测试与构建

```bash
# 运行全部单元测试（策略引擎、不可篡改审计链、EnclaveVault、Backend 抽象层、MCP Server）
npm test

# 构建全部产物：Web 控制面板 (dist/)、Chrome 插件 (dist-extension/)、MCP Server (dist-mcp/)
npm run build:all
```

---

## 项目结构

```text
├── contracts/vault-proxy/          # T3N Wasmtime TEE 合约参考实现 (Rust + WIT)
├── public/manifest.json            # Chrome Extension Manifest V3 配置（通用 HTTPS + Egress 白名单门禁）
├── src/
│   ├── core/
│   │   ├── crypto.ts               # AES-256-GCM 密封、确定性 SHA-256、ECDSA P-256
│   │   ├── storage.ts              # 统一存储适配（Chrome storage / 本地文件桥 / localStorage）
│   │   ├── fileStore.ts            # Node 本地文件存储 (~/.agent-key-vault/vault.json)
│   │   ├── policyEngine.ts         # 只读不删、禁 DELETE、Egress 域名白名单、路径前缀、频控
│   │   ├── auditLedger.ts          # 哈希链 + 签名审计账本与篡改演练
│   │   ├── t3nAdapter.ts           # @terminal3/t3n-sdk 客户端与响应脱敏
│   │   ├── enclaveVault.ts         # 核心 EnclaveVault 与占位符代理
│   │   └── vaultBackend.ts         # VaultBackend 抽象层（LocalVaultBackend & T3CloudEnclaveBackend）
│   ├── mcp/
│   │   ├── handler.ts              # MCP JSON-RPC 2.0 工具路由
│   │   └── server.ts               # Stdio MCP Server 入口
│   └── components/                 # TopBar、VaultPanel、AuditLogPanel、各类弹窗
└── tests/                          # Vitest 测试套件
```
