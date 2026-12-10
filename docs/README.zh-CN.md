# Agent Key Vault

[English](../README.md) | 简体中文 | [安全模型 (Security Model)](./SECURITY_MODEL.md)

**基于占位符与策略防火墙的 AI Agent 凭证保险箱。** 默认通过 **权威 `vaultd` 守护进程 + 瘦身 Web 控制台 + 本地 MCP Server** 开箱即用（支持 Cursor、Claude Desktop、Antigravity、OpenClaw），支持 **Self-Hosted Remote `vaultd`（Docker / 局域网 / 云端 TLS 隔离代理）** 与 **Terminal 3** 接入（仅在真实硬件 TEE 且远程证明验证通过时标注为 **TEE**）。

---

## 为什么做 Agent Key Vault？

AI Agent 需要调用各类第三方 API 或内部接口，但如果把 API Key、OAuth Token 或 PAT 明文放进提示词、`.env` 或普通 AI 平台，就可能因提示词注入导致密钥泄露、误执行 `DELETE` 删库、或将 Token 外发到未授权域名。

**Agent Key Vault** 把密钥保管与 AI 规划隔离：
1. **瘦身 Web 控制面板（凭据与策略 + 审计日志）**：管理密钥、配置 `Allowed Hosts`（出站域名白名单）与路径前缀、勾选 `Read-Only (GET Only)` / `Hard-Block DELETE`、使用零解封/零外发规则预检（`validated-not-sent`）、名称二次确认删除凭据、管理每凭据 Placement Profile 与迁移，并分页检索审计日志。
2. **AI 上下文与 MCP 返回中不包含凭证明文**：
   - 本地模式（`local-vault`）采用 **DEK/KEK 信封加密**：每条 Secret 由随机 256 位 **DEK**（`AES-256-GCM`，每条独立 12 字节 Nonce）加密，DEK 再由 **KEK** 包装（`wrappedDek`）。macOS 默认将 KEK 存入系统钥匙串（`MacOsKeychainProvider`）；无系统 Keychain 时要求设置 12+ 位主密码并通过 **Argon2id**（默认）或 **scrypt** 派生 KEK（`vault.json` 永不写入明文密码、KEK 或原始 DEK）。
   - AI Agent 与 MCP 工具 `vault_list_capabilities` **仅可见** `{{vault.*}}` 占位符、末 4 位掩码（`last4`）与权限摘要，无法读回真实密钥。
   - `scrubResponseForAgent()`（`responseScrubber.ts`）会在上游 HTTP 响应返回给 Agent 前清洗掉原始、JSON 转义、URL 编码、Base64/Base64url 变体及常见 Token 模式*（属纵深防御层，而非核心安全边界）*。
3. **单一权威 Kernel 与每凭据 Profile 路由**：
   - **`local-vault`（默认，零外部依赖）**：本地软件加密库（AES-256-GCM + ECDSA P-256），由 `FileAuthorityStore`（Snapshot + SHA-256 二进制 WAL + `0700`/`0600` `authority.lock`）与 `~/.agent-key-vault/vault.json` 持久化保存，默认经 `0600` Unix Domain Socket 将 Gateway 与 Authority Core 进程隔离（通过 `AuthorityKernel`、一次性 `ExecutionPermit` 与 `CredentialBindingV3` 执行）。**不属于硬件 TEE。**
   - **`remote-storage`（纯密文 CAS 存储）**：可选的远端加密信封存储 Provider（`RemoteCiphertextStoreProvider`），仅保存带 AAD 绑定的 `RemoteEnvelopeV1` 密文与 CAS `etag`，绝不持有 KEK/DEK 或执行明文解封，且严禁静默回退读取本地密文。
   - **`t3-remote-unattested` / `t3-hardware-tee`（`t3-cloud`，按需懒加载 `@terminal3/t3n-sdk`）**：连接 Terminal 3 节点（`testnet` / `sandbox` / `production`）。**仅当**存在受信 `TrustAnchor` 且硬件 Quote 远程证明验证通过时才标注为 **`TEE`**；否则明确标注为 `Terminal 3 Provider (Attestation not verified · Fail Closed)`。
   - **自托管隔离 `vaultd`**：独立 HTTP/HTTPS/Docker 守护进程（`dist/daemon/server.mjs`），提供 Admin / Agent 双角色 Token（Web 控制面板经 `POST /v1/ui/session` 使用内存短生命周期会话，不在 `sessionStorage` 持久化管理员 Token）。
4. **SHA-256 哈希链与 ECDSA 签名审计日志（`vault.json.audit.json`）**：每次 Vault 变更、放行调用、拦截与迁移均写入独立的追加式链式账本（`prevHash → entryHash`，确保每个 `REQUEST_INTENT` 仅对应唯一终态：`COMPLETED` / `FAILED` / `DENIED` / `UNKNOWN`，并支持启动恢复与游标分页）与 **ECDSA P-256** 签名，配合外部导出 JSON 存证可检测文件损坏、截断与整链重签。

---

## 安全边界与非目标

完整威胁分析与技术边界请见 **[SECURITY_MODEL.md](./SECURITY_MODEL.md)**。

### 防御范围（In Scope）
- **Prompt Injection 诱导 Agent 泄露凭据**：AI 上下文与 MCP 能力列表仅含 `{{vault.*}}` 占位符和末 4 位掩码；上游响应返回 Agent 前会经过密钥回显清洗。
- **Agent 直接读取原始凭据**：没有任何 UI、API 或 MCP 工具向 Agent 暴露原始密钥或密文。
- **Agent 向未授权域名或内网发送认证请求（SSRF / DNS Rebinding / 重定向绕过）**：`evaluatePolicy()` 与 `ssrfGuard.ts` 默认拒绝 Loopback、RFC1918 私网、Link-local、IPv6 ULA、CGNAT 并无条件封锁云 Metadata；默认关闭自动重定向，重校验每跳协议/Host/Path，禁止 HTTPS→HTTP 降级，跨 Origin 重定向删除认证 Header，并限制请求超时与请求/响应体大小。**完整 Fail-Closed DNS 解析与固定连接 IP（DNS Pinning）仅适用于 Node.js / MCP / Daemon（`vaultd`）执行链路**（`nodeNetworkTransport.ts`）；瘦身 Web 控制面板所有请求均经由 `vaultd` 代理执行，浏览器本身不直接发起上游请求。
- **Agent 执行删除或高风险写操作**：启用 `readOnly`（仅 `GET`/`HEAD`）或 `blockDelete` 后，`DELETE`、未授权写方法及高危路径（`/delete`、`/settings`、`/keys`、`/hooks`、`/transfer`）均在解封前被拦截。
- **Vault 文件被离线复制**：`vault.json` 仅保存 Secret 密文、AES-GCM Nonce、KDF Salt、KDF 参数、`wrappedDek` 与策略/审计元数据；仅复制 `vault.json` 无法在没有 macOS Keychain 或主密码的情况下解密任何凭证。

### 非目标与不防御范围（Out of Scope）
- **同一操作系统用户下的恶意进程**（`local-vault` 模式）：同 UID 进程可读取已解锁状态下的进程内存、访问同 UID 钥匙串或修改本地文件。
- **本机 `root` 或管理员权限攻击者**：特权攻击者可检查进程内存、读取磁盘文件、替换本地二进制或截获输入。硬件 TEE 保护的是**远端**节点内存免受云运营商窥探，无法防御已沦陷的**本地**终端。
- **恶意浏览器扩展**：拥有主机/存储/调试权限的恶意扩展可读取页面 DOM、拦截 `fetch` 或访问扩展存储。
- **本地依赖或构建链被篡改**：被污染的 `npm` 包、构建插件或被修改的 `dist/mcp/server.mjs` 运行在同一信任边界内，可直接绕过策略或窃取解封密钥。
- **无外部锚定的本地单机防整链重签**：在 `local-vault` 模式下，签名私钥由 DEK 包装后保存在 `vault.json` 内；一旦保险箱处于解锁状态（或攻击者掌握主密码/同 UID Keychain 权限），即可解封私钥并重签整条链，除非你与先前导出到本机之外的 JSON 存证 / 头部哈希进行比对。

---

## 架构与数据流

### 五模块工程架构（3 个运行时模块 + 2 个纯契约边界）

```mermaid
flowchart LR
    Clients["packages/clients<br/>(Web / CLI / MCP / Shared)"] -->|"仅依赖契约"| ClientAPI["packages/client-vaultd-api<br/>(v1 DTO / 错误码 / Scope / Helpers)"]
    Vaultd["packages/vaultd<br/>(唯一权威: Kernel + Workflows + 8 模块)"] -->|"实现"| ClientAPI
    Vaultd -->|"按凭据路由"| SPI["packages/profile-spi<br/>(v1 正交 Ports + SPI + Testkit)"]
    Profiles["packages/profiles/*<br/>(local / remote-storage / t3 / template)"] -->|"实现"| SPI
    Vaultd -. "仅 vaultd/bootstrap 可装配具体 Profile" .-> Profiles
```

### 请求与数据流向

```mermaid
flowchart LR
    U["用户<br/>(瘦身 Web 控制面板)"] -->|"Admin Bearer: 添加 Key 与策略"| VD["权威 vaultd 守护进程<br/>(Node.js, 127.0.0.1:8787 / TLS)"]
    CLI["Vault CLI<br/>(status / lock / passwd / rotate-dek)"] -->|"通过 .vaultd.json 路由"| VD

    A["外部 AI Agent<br/>(Cursor / Claude / OpenClaw)"] -->|"MCP stdio: vault_http_request<br/>(仅持有 {{vault.*}} 占位符)"| MCP["本地 MCP Server<br/>(dist/mcp/server.mjs)"]
    MCP -->|"Agent Bearer via .vaultd.json"| VD

    VD -->|"Kernel + 8 模块 + Keychain/Argon2id"| FW{"策略防火墙<br/>(只读不删 / 禁 DELETE / Egress 域名白名单)"}
    VD -->|"按凭据 Profile + Provider Host"| T3["Terminal 3 TEE Profile<br/>(Fail-Closed 远程证明)"]

    FW -- "拒绝" --> LOG["独立 AuditJournal<br/>(vault.json.audit.json)"]
    FW -- "放行 (DNS Pinning)" --> API["目标 HTTPS API"] -->|"脱敏响应"| A
    FW -- "放行" --> LOG
    T3 --> API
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
| **1. 权威守护进程 + Web 控制台 + MCP** *(最常用)* | `npm run build && npm run daemon`<br/>`npm run build:mcp` | 启动 `vaultd`（`http://127.0.0.1:8787`）同时提供瘦身 Web 控制台与权威后端运行态，并构建 `dist/mcp/server.mjs` 供 IDE MCP 接入。 |
| **2. 独立隔离代理服务（本地 Docker / 局域网 / 阿里云）** | `npm run daemon`<br/>*(或用 `Dockerfile` 容器部署)* | 启动独立 HTTP/HTTPS 隔离代理守护进程（`dist/daemon/server.mjs`，端口 `8787`），自带 Admin / Agent 双角色 Token。 |
| **3. 命令行密钥运维（锁/解锁/改密/轮换 DEK/迁移）** | `npm run build:cli`<br/>`node dist/cli/vault.mjs status` | 通过 `vaultd` 管理保险箱状态、健康诊断（`doctor`）、主密码、DEK 轮换与 Profile 迁移（`vaultd` 不可达时 Fail Closed）。 |
| **4. 跑测试、安全扫描与全量构建** | `npm run security:check`<br/>`npm run build:all` | 执行 TypeScript 校验、架构边界与双向能力覆盖检查（`check:arch`）、26 个测试文件（77 个 Vitest 用例）、Secret/SAST 扫描及 Web/MCP/CLI/Daemon 全量构建。 |

---

### 环境要求
- Node.js `>= 20` 与 `npm`

### 1. 启动 `vaultd` 与瘦身 Web 控制面板（推荐）
```bash
npm run build
npm run daemon
```
然后在浏览器打开 `http://127.0.0.1:8787`：
- `vaultd` 直接托管 `dist/web/` 前端控制台并在回环地址（`127.0.0.1`）自动通过短生命周期内存会话连接（`/v1/ui/session`，不将 Admin Token 存入 `sessionStorage`）。所有加解密、系统钥匙串 / 主密码解锁、Node DNS Pinning、限流与审计日志 **100% 在 `vaultd` 进程内执行**。
- 顶部栏提供 **Lock**（异步确认锁定并撤销活跃执行许可）与 **Keys** 按钮，支持手动锁定、**空闲自动锁定**（关闭需二次确认）、**修改主密码**（仅重包装 DEK）与 **DEK 轮换**。
- 如需前端热更新开发，可在一个终端运行 `npm run daemon`，另一个终端运行 `npm run dev`（`vite.config.ts` 已自动将 `/v1` 代理到 `127.0.0.1:8787`）。
- 点击 **Add Secret** 添加任意 API Key / Token，配置 **Allowed Hosts** 与 **Allowed Path Prefixes**，点击 **Test Rule** 执行不解封密钥、不触发网络请求的 **Dry-Run 策略预检**（`validated-not-sent`），点击 **MCP Setup** 获取真实绝对路径配置（`/v1/setup/mcp`），点击 **Profiles** 按钮设置新凭据默认 Profile 或迁移单条凭据。

### 2. 配置本地 MCP Server（接入 Cursor / Claude Desktop / Antigravity 等）
构建独立的 MCP Server 产物：
```bash
npm run build:mcp
```
生成 `dist/mcp/server.mjs` 后，在你的 MCP 客户端配置文件（例如 Cursor 的 `~/.cursor/mcp.json` 或 Claude Desktop 配置）中加入：
```json
{
  "mcpServers": {
    "agent-key-vault": {
      "command": "node",
      "args": ["/你的项目绝对路径/agent-key-vault/dist/mcp/server.mjs"],
      "env": {
        "AGENT_VAULT_PATH": "~/.agent-key-vault/vault.json"
      }
    }
  }
}
```
> **可选 — 远端代理与 Terminal 3**：MCP 严格连接运行中的 `vaultd` 权威守护进程（通过 `${vaultPath}.vaultd.json` 自动发现或配置 `AGENT_VAULT_REMOTE_URL` + `AGENT_VAULT_REMOTE_TOKEN`），失联时 Fail Closed 退出（已废弃离线模式）。若需连接 Terminal 3，在 `env` 中传入 `T3N_ENV=testnet`、`T3N_ETH_KEY=0x...`（以及可选的 `T3N_ORG_DID=did:t3n:...`）。

#### 暴露给 Agent 的 MCP 工具
- `vault_list_capabilities`：列出凭证 ID、`{{vault.*}}` 占位符、允许的域名、路径前缀与权限摘要（无明文）。
- `vault_http_request`：经策略防火墙校验后代发 HTTPS 请求，清洗响应中可能回显的密钥并按已认证 Token 绑定真实 `ActorContext` 记录签名审计。
- `vault_audit_recent`：经 `/v1/audit/self` 查询当前调用方自身作用域的审计记录（Agent Token 仅能查看自己发起的请求，全量审计与全链校验仍限定 Admin Token）。

### 3. Vault CLI（`lock`、`unlock`、`passwd`、`rotate-dek`、`migrate`、`doctor`）
构建并运行 Vault CLI（`dist/cli/vault.mjs`）：
```bash
npm run build:cli
node dist/cli/vault.mjs status
node dist/cli/vault.mjs doctor            # 查看 Authority ID、默认 Profile 与 Provider 健康状态
node dist/cli/vault.mjs init              # 系统钥匙串可用时默认使用，或指定 --password
node dist/cli/vault.mjs unlock
node dist/cli/vault.mjs lock
node dist/cli/vault.mjs passwd            # 修改主密码（仅重包装 DEK）
node dist/cli/vault.mjs rotate-dek        # 轮换 DEK 并用新 Nonce 重加密全部 Secret
node dist/cli/vault.mjs profiles          # 列出已注册 Profile 与 defaultProfileId
node dist/cli/vault.mjs migrate <id> <profileId>  # 按 Fenced Saga 显式迁移凭据存储
```

### 4. 连接远端 `vaultd` 实例
点击顶部右侧 **Default / Profile** 胶囊按钮，进入 **Authority Host** 标签页，即可通过 Admin Bearer Token 将控制面板连接到任意启用 TLS 的远端 `vaultd`（`https://your-host:8787`；Token 仅保存在当前标签页 JS 内存中）。

---

## 测试与构建

```bash
# 运行全部单元测试与安全回归测试（策略引擎、SSRF/重定向、文件锁、信封加密、Profile SPI 等）
npm test

# 运行安全回归全套检查（TypeScript 类型检查 + 五模块架构边界检查 + 测试 + Secret 扫描 + SAST 静态分析）
npm run security:check

# 运行生产依赖漏洞审计（Critical 级 Fail Closed）
npm run audit:prod

# 构建全部产物：Web 控制面板 (dist/web/)、MCP Server (dist/mcp/)、CLI (dist/cli/)、隔离代理 (dist/daemon/)
npm run build:all
```

---

## 项目结构

```text
├── architecture/
│   ├── capabilities.yaml               # 机器校验的能力总账（Owner / 不变量 / 测试映射）
│   └── module-ownership.yaml           # 垂直模块所有权与独占状态存储清单
├── Dockerfile                      # Self-Hosted Isolated Proxy 守护进程容器镜像
├── docs/
│   ├── README.zh-CN.md                 # 中文文档
│   ├── SECURITY_EXCEPTIONS.md          # 有期限的依赖漏洞豁免登记表
│   └── SECURITY_MODEL.md               # 正式安全模型、威胁边界矩阵与密码学限制说明
├── scripts/
│   ├── checkArchitectureBoundaries.mjs # 五模块、Gateway/Kernel/Runtime 与内部边界校验（check:arch）
│   ├── checkCapabilityCoverage.mjs     # capabilities.yaml 覆盖率校验脚本
│   ├── checkStateOwnership.mjs         # 模块独占存储与 State Ownership 校验（check:arch）
│   └── securityCheck.mjs               # 零依赖 Secret 扫描与 SAST 静态分析脚本
├── packages/
│   ├── clients/                        # 运行时模块 1：所有薄客户端（严格仅从 client-vaultd-api 导入契约）
│   │   ├── shared/                     # vaultdClientTransport.ts 与共享客户端 API 适配
│   │   ├── web/                        # 瘦身 Web 控制面板（App.tsx、hooks/、components/*、i18n/）
│   │   ├── cli/                        # vaultCli.ts（status, init, lock, unlock, passwd, rotate-dek, profiles, migrate, doctor）
│   │   └── mcp/                        # Stdio MCP Server（server.ts、handler.ts + /v1/audit/self）
│   ├── client-vaultd-api/              # 契约边界 1：Client <-> vaultd（v1 DTO、运行时 Schema、错误码、Testkit）
│   ├── vaultd/src/                     # 运行时模块 2：唯一控制权威守护进程
│   │   ├── bootstrap/                  # Composition Root（createAuthorityStore/Kernel/Modules/Registry/Workflows/Dispatcher、authorityRuntime、daemonMain）
│   │   ├── kernel/                     # AuthorityKernel、DurableAuthorityStore、UnitOfWork、IdempotencyStore、CapabilityPermitIssuer
│   │   ├── workflows/                  # executeCredentialWorkflow、migrateCredentialWorkflow、lockAuthorityWorkflow
│   │   ├── gateway/                    # 与 Authority Core 隔离的 HTTP/Static 网关与 CoreAuthorityPort（同进程 / 0600 UDS）
│   │   ├── runtime/                    # Scoped Provider Host 进程隔离与监管（providerHostSupervisor、providerHostClient、providerHostMain）
│   │   ├── modules/                    # 8 个垂直隔离能力域模块（identity/lifecycle/credentials/policy/execution/audit/profiles/migration）
│   │   └── infrastructure/             # FileAuthorityStore（Snapshot + SHA-256 WAL + 0700/0600 文件锁）、MemoryAuthorityStore、Keychain、Transport、Crypto
│   ├── profile-spi/                    # 契约边界 2：vaultd <-> Profile（正交 Port、v1 SPI 与 Testkit）
│   └── profiles/                       # 运行时模块 3：执行与密文存储实现
│       ├── local/                      # LocalProfileProvider
│       ├── remote-storage/             # RemoteCiphertextStoreProvider（纯密文 CAS 存储，不持有 KEK/DEK）
│       ├── t3/                         # T3ProfileProvider、t3nAdapter 与 TEE 合约（contracts/vault-proxy）
│       └── template/                   # 第三方 Profile SPI 脚手架模板
└── tests/                              # Vitest 测试套件（26 个测试文件、77 个用例）
```
