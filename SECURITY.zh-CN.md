> [English](./SECURITY.md) | **简体中文**

# 安全模型与边界说明

`gemini-handoff-mcp` 把云端模型能力与本地文件系统、终端和外部工具连接在一起，因此默认按**最小权限**和**纵深防御**原则设计。

## 1. 认证与接入边界

- **OAuth 2.1 + PKCE（MCP 接入）**：云端客户端通过 OAuth 2.1 + PKCE 授权接入，支持失败限流、会话超时与活跃会话数上限。
- **管理接口鉴权**：本地 CLI 与管理面板（`/api/*`）统一走 `ADMIN_TOKEN` 鉴权，已移除绕过校验与审计的 `--local` 旁路。
- **一次性配对码**：`gemini-handoff up` 体验档生成的配对码（`XXXX-XXXX`）仅 2 分钟有效且单次核销，受公开接口限流保护。
- **Origin 与代理校验**：默认限制 `ALLOWED_ORIGINS`，支持 `TRUST_PROXY` 以便在 Cloudflare Tunnel 或反向代理后正确识别客户端来源。

## 2. 文件挂载与写保护

- **显式挂载白名单（`MOUNTS`）**：仅挂载表内的目录可见，路径规范化后严禁 `..` 越界或软链接逃逸。
- **默认只读 + 写前快照**：只有声明为 `:rw` 的挂载允许写入；可通过 `WRITE_ALLOWED_PREFIXES` 进一步收窄可写子目录。每次修改前自动保存写前快照（`snapshots`），随时支持 `gemini-handoff restore-snapshot` 回滚。
- **核心红线文件（不可覆盖）**：MCP 服务自身的 `.env`、`oauth-state.json` 等核心运行凭证永久锁定在硬红线中，任何工具或策略配置都无法放行读写。
- **项目 `.env` 分层保护**：普通项目目录下的 `.env` 文件默认拒绝访问，用户可在 `ext/harness.config.json` 中按需调整策略，但始终禁止 `grant_scope="persist"` 永久放行。

## 3. 扩展运行与审批门禁

- **高风险操作显式审批**：`cli_run`、`ext_invoke` 及本地 ACP 代理涉及敏感命令、越权路径或高风险工具时，会生成与参数 SHA-256 绑定的 `approval_id`。重试时若参数被篡改直接拒绝（`APPROVAL_PAYLOAD_MISMATCH`）。
- **四档授权粒度**：普通审批支持 `once`（仅本次）、`session`（本会话）、`persist`（持久放行）和 `deny`；强制询问（`force_ask`）类高风险门禁仅允许 `once` / `deny`，不允许提权到 `session` 或 `persist`。
- **环境变量隔离**：拉起外部 MCP 子进程和命令行任务时只透传白名单环境变量，防止父进程密钥泄漏，且内置递归深度锁（`GEMINI_HANDOFF_DEPTH`）避免代理套娃死循环。

## 4. 脱敏、防注入与审计

- **输出自动脱敏**：`REDACTION_ENABLED=true` 时，返回内容与追踪日志中的常见 API Key、Token、私钥 PEM 块会自动脱敏。
- **扫描导入明文拦截**：`gemini-handoff scan` / `import` 在导入本机扩展前自动检测明文密钥并替换为 `[BLOCKED_SECRET_USE_ENV]`，引导改用 `.env` 引用。
- **不可信外部数据隔离**：外部 MCP 工具返回内容统一包裹在 `<UNTRUSTED_EXT_DATA>` 边界内，所有云端返回的文本和代码修改在本地执行前都应视为不可信数据并人工复核。
- **结构化审计日志**：工具调用、命令退出码、批处理计数与审批结果均经脱敏后记录在 `audit.jsonl` 与每日追踪日志中。

## 5. 漏洞反馈

如发现安全边界绕过、权限提升或密钥泄漏问题，请勿直接在公开 Issue 中贴出可复现的真实密钥或私有域名；请通过仓库的 Private Vulnerability Reporting（或联系维护者）提供最小复现步骤与版本号。
