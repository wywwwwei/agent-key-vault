# Agent Key Vault

[English](./README.md) | 简体中文 | [安全模型 (Security Model)](./SECURITY_MODEL.md)

**基于占位符与策略防火墙的 AI Agent 凭证保险箱。** 默认以 **Local Vault（本地软件加密保管）+ 本地 MCP Server** 开箱即用（支持 Cursor、Claude Desktop、Antigravity、OpenClaw），支持 **Self-Hosted Isolated Proxy（Docker / 局域网 / 云端隔离代理守护进程）** 与 **Terminal 3** 接入（仅在真实硬件 TEE 且远程证明验证通过时标注为 **TEE**），同时提供 **Web 控制面板** 与可选 **Chrome MV3 扩展**。

---

## 为什么做 Agent Key Vault？

AI Agent 需要调用各类第三方 API 或内部接口，但如果把 API Key、OAuth Token 或 PAT 明文放进提示词、`.env` 或普通 AI 平台，就可能因提示词注入导致密钥泄露、误执行 `DELETE` 删库、或将 Token 外发到未授权域名。

**Agent Key Vault** 把密钥保管与 AI 规划隔离：
1. **极简控制面板（凭证策略 + 审计日志）**：存入密钥、配置 `Allowed Hosts`（出站域名白名单）与路径前缀、勾选 `Read-Only (GET Only)` / `Hard-Block DELETE`、一键模拟测试规则，并实时查看每一条 `ALLOWED` / `DENIED` 记录。
2. **AI 上下文与 MCP 返回中不包含凭证明文**：
   - 本地模式（`local-vault`）采用 **DEK/KEK 信封加密**：每条 Secret 由随机 256 位 **DEK**（`AES-256-GCM`，每条独立 12 字节 Nonce）加密，DEK 再由 **KEK** 包装（`wrappedDek`）。macOS 默认将 KEK 存入系统钥匙串（`MacOsKeychainProvider`）；无系统 Keychain 时要求用户设置主密码并通过 **Argon2id**（默认）或 **scrypt** 派生 KEK（`vault.json` 永不写入明文密码、KEK 或原始 DEK）。外部接入模式可同步至 Terminal 3。
   - AI Agent 与 MCP 工具 `vault_list_capabilities` **仅可见** `{{vault.*}}` 占位符、末 4 位掩码（`last4`）与权限摘要，无法读回真实密钥。
   - `scrubResponseForAgent()`（`responseScrubber.ts`）会在上游 HTTP 响应返回给 Agent 前清洗掉原始、JSON 转义、URL 编码、Base64/Base64url 变体及常见 Token 模式*（属纵深防御层，而非核心安全边界）*。
3. **可插拔的 `VaultBackend` 三层后端抽象**：
   - **`local-vault`（默认，零外部依赖）**：本地软件加密库（AES-256-GCM + ECDSA P-256），存储在 `~/.agent-key-vault/vault.json`、`localStorage` 或 `chrome.storage.local`。**不属于硬件 TEE。**
   - **`remote-isolated-proxy`（自托管隔离代理守护进程）**：运行在独立 Docker 容器、局域网主机或云服务器（如阿里云 ECS）上的 HTTP 代理服务（`dist-daemon/server.mjs`），提供 Admin / Agent 双角色 Token 鉴权，将密钥与 DEK 与本地 Agent 进程彻底隔离。
   - **`t3-remote-unattested` / `t3-hardware-tee`（Terminal 3 接入）**：按需懒加载 `@terminal3/t3n-sdk` 连接 Terminal 3 节点（`testnet` / `sandbox` / `production`）。**仅当**存在受信 `TrustAnchor` 且硬件 Quote 远程证明验证通过（`verifyDkgAttestation` / 已验证的 `T3nClient.handshake()`）时才标注为 **`TEE`**（`t3-hardware-tee`）；否则明确标注为 `T3 Remote (Unattested)`。
4. **SHA-256 哈希链与 ECDSA 签名审计日志**：每次 Vault 变更、放行调用和策略拦截均写入链式日志（`prevHash → entryHash`）并附带 **ECDSA P-256** 签名，可检测文件损坏、截断和未重新签名的事后篡改（若配合外部备份的头部哈希或远程已验证 TEE 签名者，可进一步检测整链重签伪造）。

---

## 安全边界与非目标

完整威胁分析与技术边界请见 **[SECURITY_MODEL.md](./SECURITY_MODEL.md)**。

### 防御范围（In Scope）
- **Prompt Injection 诱导 Agent 泄露凭据**：AI 上下文与 MCP 能力列表仅含 `{{vault.*}}` 占位符和末 4 位掩码；上游响应返回 Agent 前会经过密钥回显清洗。
- **Agent 直接读取原始凭据**：没有任何 UI、API 或 MCP 工具向 Agent 暴露原始密钥或密文。
- **Agent 向未授权域名或内网发送认证请求（SSRF / DNS Rebinding / 重定向绕过）**：`evaluatePolicy()` 与 `ssrfGuard.ts` 默认拒绝 Loopback、RFC1918 私网、Link-local、IPv6 ULA、CGNAT 并无条件封锁云 Metadata；默认关闭自动重定向，重校验每跳协议/Host/Path，禁止 HTTPS→HTTP 降级，跨 Origin 重定向删除认证 Header，并限制请求超时与请求/响应体大小。**完整 Fail-Closed DNS 解析与固定连接 IP（DNS Pinning）仅适用于 Node.js / MCP / Daemon（`vaultd`）执行链路**（`nodeNetworkTransport.ts`）；浏览器/扩展直连无法固定底层 DNS Socket，建议通过受信 `vaultd` 或远端代理执行最终网络请求。
- **Agent 执行删除或高风险写操作**：启用 `readOnly`（仅 `GET`/`HEAD`）或 `blockDelete` 后，`DELETE`、未授权写方法及高危路径（`/delete`、`/settings`、`/keys`、`/hooks`、`/transfer`）均在解封前被拦截。
- **Vault 文件被离线复制**：`vault.json` 仅保存 Secret 密文、AES-GCM Nonce、KDF Salt、KDF 参数、`wrappedDek` 与策略/审计元数据；仅复制 `vault.json` 无法在没有 macOS Keychain 或主密码的情况下解密任何凭证。

### 非目标与不防御范围（Out of Scope）
- **同一操作系统用户下的恶意进程**（`local-vault` 模式）：同 UID 进程可读取已解锁状态下的进程内存、访问同 UID 钥匙串或修改本地文件。
- **本机 `root` 或管理员权限攻击者**：特权攻击者可检查进程内存、读取磁盘文件、替换本地二进制或截获输入。硬件 TEE 保护的是**远端**节点内存免受云运营商窥探，无法防御已沦陷的**本地**终端。
- **恶意浏览器扩展**：拥有主机/存储/调试权限的恶意扩展可读取页面 DOM、拦截 `fetch` 或访问扩展存储。
- **本地依赖或构建链被篡改**：被污染的 `npm` 包、构建插件或被修改的 `dist-mcp/server.mjs` 运行在同一信任边界内，可直接绕过策略或窃取解封密钥。
- **无外部锚定的本地单机防整链重签**：在 `local-vault` 模式下，签名私钥由 DEK 包装后保存在 `vault.json` 内；一旦保险箱处于解锁状态（或攻击者掌握主密码/同 UID Keychain 权限），即可解封私钥并重签整条链，除非你与先前导出到本机之外的 JSON 存证 / 头部哈希进行比对。

---

## 架构与数据流

```mermaid
flowchart LR
    U["用户<br/>(Web 控制面板 / Chrome 插件)"] -->|"添加 Key + 配置域名白名单与只读权限"| UI["Vault 控制面板<br/>(凭证策略 + 审计日志)"]
    UI <-->|"共享 ~/.agent-key-vault/vault.json<br/>(通过本地 Bridge)"| VB["VaultBackend 抽象层"]

    A["外部 AI Agent<br/>(Cursor / Claude / OpenClaw)"] -->|"MCP stdio: vault_http_request<br/>(仅持有 {{vault.*}} 占位符)"| MCP["本地 MCP Server<br/>(dist-mcp/server.mjs)"]
    MCP --> VB

    VB -->|"默认: local-vault (本地软件加密)"| LV["Local Vault<br/>(AES-256-GCM + ECDSA P-256)"]
    VB -->|"隔离守护进程 (Docker/局域网/云)"| RP["Self-Hosted Isolated Proxy<br/>(remote-isolated-proxy)"]
    VB -->|"可选远端 TEE"| T3["Terminal 3 后端<br/>(证明通过为 t3-hardware-tee /<br/>未验证则为 t3-remote-unattested)"]

    LV --> FW{"策略防火墙<br/>(只读不删 / 禁 DELETE / Egress 域名白名单)"}
    RP --> FW
    T3 --> FW

    FW -- "拒绝" --> LOG["哈希链审计日志 (403 DENIED)"]
    FW -- "放行" --> API["目标 HTTPS API"] -->|"脱敏响应"| A
    FW -- "放行" --> LOG
```

---

## 使用方式

### 速查表：不同场景分别运行哪几条指令？

首次拉取项目后执行一次安装：
```bash
git clone https://github.com/wywwwwei/agent-key-vault.git
cd agent-key-vault
npm install
```

之后按你的实际使用场景选择对应指令即可：

| 使用场景 | 需要运行的指令 | 说明 |
| :--- | :--- | :--- |
| **1. 本地开发 / 个人使用（Web 面板 + Cursor/Claude MCP）** *(最常用)* | `npm run build:mcp`<br/>`npm run dev` | 构建 `dist-mcp/server.mjs` 配到 IDE 的 MCP 配置，并启动本地 Web 面板（共享 `~/.agent-key-vault/vault.json`）。 |
| **2. 独立隔离代理服务（本地 Docker / 局域网 / 阿里云）** | `npm run daemon`<br/>*(或用 `Dockerfile` 容器部署)* | 启动独立 HTTP 隔离代理守护进程（`dist-daemon/server.mjs`，端口 `8787`），自带 Admin / Agent 双角色 Token。 |
| **3. 命令行密钥运维（锁/解锁/改密/轮换 DEK）** | `npm run build:cli`<br/>`node dist-cli/vault.mjs status` | 通过 CLI 管理本地保险箱状态、主密码与 DEK 轮换。 |
| **4. Chrome MV3 浏览器扩展** *(可选)* | `npm run build:ext` | 构建 `dist-extension/`，在 `chrome://extensions` 加载。 |
| **5. 跑测试、安全扫描与全量构建** | `npm run security:check`<br/>`npm run build:all` | 执行 TypeScript 校验、Vitest 测试、Secret/SAST 扫描及全部产物打包。 |

---

### 环境要求
- Node.js `>= 20` 与 `npm`

### 1. 启动本地 Web 控制面板（配合本地 MCP 使用）
```bash
npm run dev
```
- 打开分 Tab 设计的控制面板（**Credentials & Domain Policies（凭证与域名策略）** 与 **Access & Denial Audit Log（放行与拦截审计日志）**，受 **锁定 / 解锁门禁** 保护）：
  - 支持多平台系统钥匙串（macOS `MacOsKeychainProvider`、Windows `WindowsCredentialManagerProvider`、Linux `LinuxSecretServiceProvider`）；当系统钥匙串不可用时（如无头 Linux/Docker/纯浏览器），自动降级要求设置 **Master Password**（默认 Argon2id，可选 scrypt）。
  - 顶部栏提供 **Lock** 与 **Keys** 按钮，支持手动锁定、**空闲自动锁定**、**修改主密码**（仅重包装 DEK，无需重加密每条 Secret）以及 **DEK 轮换**。
- 通过 `npm run dev`（或 `npm run preview`）启动时，内置 Vite 本地桥接插件（仅绑定 `127.0.0.1` 的 `/__vault_store` 与 `/__vault_keychain`，受启动随机 Token、`Origin` 与 `X-Vault-CSRF` 保护）会自动读写 `~/.agent-key-vault/vault.json`——与本地 MCP Server 共享同一份数据，并每 2.5 秒自动刷新审计日志。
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
> **可选 — 主密码解锁 MCP、远端代理与 Terminal 3**：若使用主密码模式（非系统钥匙串），可在 `env` 中传入 `AGENT_VAULT_PASSWORD` 让 MCP Server 启动时自动解锁；若需连接到自托管隔离代理守护进程，传入 `AGENT_VAULT_REMOTE_URL` 与 `AGENT_VAULT_REMOTE_TOKEN`；若需连接 Terminal 3，在 `env` 中传入 `T3N_ENV=testnet`、`T3N_ETH_KEY=0x...`（以及可选的 `T3N_ORG_DID=did:t3n:...`）。

#### 暴露给 Agent 的 MCP 工具
- `vault_list_capabilities`：列出凭证 ID、`{{vault.*}}` 占位符、允许的域名、路径前缀与权限摘要（无明文）。
- `vault_http_request`：经策略防火墙校验后代发 HTTPS 请求，清洗响应中可能回显的密钥并追加签名审计记录。
- `vault_audit_recent`：查询最近操作日志并校验 SHA-256 + ECDSA 链一致性。

### 3. Vault CLI（`lock`、`unlock`、`passwd`、`rotate-dek`）
构建并运行 Vault CLI（`dist-cli/vault.mjs`）：
```bash
npm run build:cli
node dist-cli/vault.mjs status
node dist-cli/vault.mjs init              # 系统钥匙串可用时默认使用，或指定 --password
node dist-cli/vault.mjs unlock
node dist-cli/vault.mjs lock
node dist-cli/vault.mjs passwd            # 修改主密码（仅重包装 DEK）
node dist-cli/vault.mjs rotate-dek        # 轮换 DEK 并用新 Nonce 重加密全部 Secret
```

### 4. 切换 Vault Backend（`Local Vault` ↔ `Isolated Proxy` ↔ `Terminal 3`）
点击顶部右侧后端按钮打开 **Vault Backend Provider**：
- **Local Vault（默认）**：本地软件 AES-256-GCM 保管，零外部依赖（非硬件 TEE）。
- **Self-Hosted Isolated Proxy（隔离代理守护进程）**：在本地 Docker、局域网主机或阿里云等云服务器上运行 `npm run daemon`（或使用仓库根目录 [Dockerfile](Dockerfile)），然后在面板填入地址与 Bearer Token 即可一键切换；若让本地 MCP 连接远端守护进程，在 MCP 的 `env` 中配置 `AGENT_VAULT_REMOTE_URL` 与 `AGENT_VAULT_REMOTE_TOKEN`。
- **Terminal 3 (T3N)**：选择环境（`testnet` / `sandbox` / `production`），探测并验证硬件证明（`fetchDkgAttestation` + `verifyDkgAttestation`），或通过 ETH Key（ML-KEM + SIWE）/ Agent API Key（`discoverWhoami`）连接。仅当硬件 Quote 对受信 `TrustAnchor` 验签通过时才显示为 **TEE**。

### 5. Chrome MV3 扩展（可选，适合浏览器工作流）
```bash
npm run build:ext
```
1. 打开 Chrome 访问 `chrome://extensions`，开启右上角 **开发者模式（Developer mode）**。
2. 点击 **加载已解压的扩展程序（Load unpacked）**，选择 `dist-extension/` 目录。
3. 打开 **Agent Key Vault** 弹窗或侧边栏即可使用（`manifest.json` 支持通用 `https://*/*` 请求，实际可访问域名由每条凭证的 Egress Allowlist 严格限制）。

---

## 测试与构建

```bash
# 运行全部单元测试与安全回归测试（策略引擎、SSRF/重定向、Bridge/文件锁、信封加密等）
npm test

# 运行安全回归全套检查（TypeScript 类型检查 + 测试 + Secret 扫描 + SAST 静态分析）
npm run security:check

# 运行依赖漏洞审计
npm run audit:deps

# 构建全部产物：Web 控制面板 (dist/)、Chrome 插件 (dist-extension/)、MCP Server (dist-mcp/)、CLI (dist-cli/)、隔离代理 (dist-daemon/)
npm run build:all
```

---

## 项目结构

```text
├── Dockerfile                      # Self-Hosted Isolated Proxy 守护进程容器镜像
├── SECURITY_MODEL.md               # 正式安全模型、威胁边界矩阵与密码学限制说明
├── contracts/vault-proxy/          # T3N Wasmtime TEE 合约参考实现 (Rust + WIT)
├── public/manifest.json            # Chrome Extension Manifest V3 配置（通用 HTTPS + Egress 白名单门禁）
├── scripts/securityCheck.mjs       # 零依赖 Secret 扫描与 SAST 静态分析脚本
├── src/
│   ├── cli/
│   │   └── vaultCli.ts             # Vault CLI（status, init, lock, unlock, passwd, rotate-dek）
│   ├── daemon/
│   │   └── server.ts               # 自托管隔离代理守护进程（Admin / Agent 双角色 Bearer Token）
│   ├── core/
│   │   ├── crypto.ts               # DEK/KEK 包装、Argon2id/scrypt KDF、AES-256-GCM、ECDSA P-256
│   │   ├── keychainTypes.ts        # 浏览器安全 KeychainProvider 接口与 Vite 桥接适配
│   │   ├── nodeKeychain.ts         # 跨平台 Keychain（macOS Keychain / Windows PasswordVault / Linux Secret Service）
│   │   ├── storage.ts              # 统一存储适配（Chrome storage / 本地文件桥 / localStorage）
│   │   ├── fileStore.ts            # 原子化 Node 本地文件存储 (0700/0600, .lock, fsync, revision 乐观锁)
│   │   ├── bridgeMiddleware.ts     # 加固版 127.0.0.1 Vite Bridge（Token、Origin、CSRF 校验）
│   │   ├── policyEngine.ts         # 只读不删、禁 DELETE、Egress 域名白名单、路径规范化、PersistentRateLimitStore
│   │   ├── ssrfGuard.ts            # IPv4/IPv6 私网/Loopback/CGNAT/Metadata 防护、重定向与大小限制
│   │   ├── nodeNetworkTransport.ts # Node Fail-Closed DNS 解析与固定 IP TLS/HTTP 传输
│   │   ├── auditLedger.ts          # 哈希链 + ECDSA 签名审计账本与乐观锁冲突重试
│   │   ├── responseScrubber.ts     # 纵深防御响应脱敏器（原文、JSON 转义、URL、Base64）
│   │   ├── t3nAdapter.ts           # 按需懒加载 @terminal3/t3n-sdk 客户端、Quote 验签与远端 TEE 代理
│   │   ├── vaultLifecycle.ts       # 信封 KDF/DEK 生命周期、锁/解锁、空闲自锁、改密与 DEK 轮换
│   │   ├── httpProxyExecutor.ts    # 策略门禁 HTTP 代理执行器（本地与远端 TEE 分流）
│   │   ├── enclaveVault.ts         # 核心信封加密凭证保险箱门面与 Secret CRUD
│   │   ├── remoteProxyBackend.ts   # 自托管隔离代理守护进程 VaultBackend 客户端
│   │   └── vaultBackend.ts         # VaultBackendRegistry（local-vault / remote-isolated-proxy / t3-remote-unattested / t3-hardware-tee）
│   ├── hooks/
│   │   └── useVaultController.ts   # 前端状态管理与轮询收敛 Hook
│   ├── mcp/
│   │   ├── handler.ts              # MCP JSON-RPC 2.0 工具路由
│   │   └── server.ts               # Stdio MCP Server 入口（支持本地与远端隔离代理）
│   └── components/                 # TopBar、VaultPanel、AuditLogPanel、VaultLockGate、VaultSecurityModal 等
└── tests/                          # Vitest 测试套件（策略、SSRF、信封、Bridge、回归、远端代理）
```
