> [English](./CHANGELOG.md) | **简体中文**

# 更新日志

`gemini-handoff-mcp` 的所有重要版本变更均记录于此。

## [1.1.0] - 2026-12-01

### 破坏性命名标准化
- **全仓统一 `handoff` 命名**：清理运行时、CLI、MCP 资源 URI、测试、开源许可与文档中残留的改名前旧标识：
  - 环境变量与配置（`src/config.mjs`、`cli/handoff-cli.mjs`、`.env.example`）：将远程 CLI 目标地址配置统一为 `HANDOFF_URL`（`handoffUrl`）。
  - 服务端工厂函数（`src/server.mjs`）：将导出函数统一命名为 `createHandoffServer()`。
  - MCP Resource URI（`src/mcp.mjs`）：资源 URI 统一为 `handoff://harness/status` 与 `handoff://tasks/queue`。
  - 工具文案与文档统一（`src/tools.mjs`、`LICENSE`、`assets/logo.svg`、`README.md`、`README.zh-CN.md`、`docs/architecture-note.md`）：统一为 `gemini-handoff-mcp` / `Handoff queue`，并补齐主要说明文档的中英文对照。
- **移除历史遗留文件**：删除改名前的 CLI 别名转发文件与旧版论文文档，保留 `docs/architecture-note.md` 及对应中文版 `docs/architecture-note.zh-CN.md`。

## [1.0.1] - 2026-12-01

### 安全与可靠性加固
- **跨平面统一文件锁（`src/harness.mjs`、`src/tools.mjs`、`src/admin-api.mjs`、`src/server.mjs`、`src/mcp.mjs`）**：新增 `makeFileLockKey(fullPath)`（在 Windows 下统一规范大小写），并在 MCP 工具（`write_file`、`edit_file`）、`SnapshotStore.restore()` 以及 Admin API `/api/sync/*` 接口之间共享同一套 `AsyncKeyLock`，避免在 `TENANT_ISOLATION=false` 时发生跨账号或管理接口与 MCP 之间的并发写竞争。
- **Admin API 安全收口（`src/admin-api.mjs`）**：
  - `PUT` / `DELETE /api/sync/:bucket/:path` 全部放入 `fileLock` 内重新解析路径、校验非目录目标、为 `files` 桶写入/删除前自动留存 `SnapshotStore` 快照，并通过 `atomicWriteFile` 原子落盘。
  - 对 `/api/sync/*` 全部 3 个目录（`files`、`notes`、`repos`）统一强制执行 `READ_ONLY_MODE` 拦截（返回 `403` 并记录 `blocked` 审计日志），同时保持任务队列状态流转正常可用。
  - 为 `POST /api/tasks`、`DELETE /api/tasks/:id` 与 `/api/sync/*` 接入 `AuditLogger` 审计记录，并补充 `PolicyError -> 403`、`ENOENT -> 404` 错误映射。
- **审计日志密钥值脱敏（`src/harness.mjs`）**：在 `sanitizeForAudit()` 与 `AuditLogger.log()` 错误文本中新增 `redactSecretValues()`，清除内嵌的 `gb_adm_*`、`gb_at_*`、`gb_rt_*`、`gb_s_*`、`gbk_*`、`sk-*`、`AIza*`、`gh*` / `github_pat_*`、大小写不敏感 `Bearer` 令牌与 PEM 私钥（在截取前先对有界头部窗口脱敏，并保持原始 `sha256_prefix` 摘要准确）。

### CLI 与服务端体验优化
- **CLI `--spec-file` 与 `--local` 审计落盘（`cli/handoff-cli.mjs`）**：
  - 新增 `dispatch --spec-file <json_path>`，提供严格 JSON Schema/类型校验与显式命令行参数覆盖优先级，彻底规避 Windows 命令行引号转义与截断问题。
  - 为 `--local` 模式下的 `dispatch`、`list`、`proposals` 与 `pull` 接入 `AuditLogger` 并保证在 `finally`（含 `--json` 及空列表提前返回路径）执行 `await audit.flush()`。
  - 更新 `init-env` 与 `printHelp`，补全 `--spec-file`、HTTP 同步命令约束及安全加固环境变量说明。
- **启动端口冲突诊断与 MCP 指令（`src/server.mjs`、`src/mcp.mjs`）**：
  - 为 MCP 与 Admin 服务绑定 `error` 监听并输出清晰的 `EADDRINUSE` 端口占用提示（Admin 端口绑定失败时会先关闭主服务再退出）。
  - 在 `SERVER_INSTRUCTIONS` 补充防同参死循环重试提示，并将残留的改名前标识统一为 `"Gemini Handoff"`。

### 文档与仓库卫生
- 更新 `.env.example`，补齐 `REPO_MOUNTS`、`NOTE_MOUNTS`、`OWNER_PASSPHRASES`、`MCP_ACCOUNT_KEYS`、`READ_ONLY_MODE` 与 `WRITE_ALLOWED_PREFIXES`。
- 更新 `README.md`、`README.zh-CN.md` 与 `skills/gemini-handoff/SKILL.md`，厘清云端 Gemini APP 自定义指令/Gem/Skill 与本地 Agent Skill 边界，并补充 `--spec-file` 用法。
- 删除已废弃的旧系统服务单元文件（统一使用 `deploy/gemini-handoff.service`）。
- 扩充 `tests/integration.test.mjs` 回归测试，覆盖跨平面文件锁、Admin API 快照/审计/只读模式、密钥值脱敏、CLI `--spec-file` 与 `--local` 审计刷新及服务端 `EADDRINUSE` 处理。

## [1.0.0] - 2026-11-26

- `gemini-handoff-mcp` 首个公开发行版（零依赖 Streamable HTTP MCP 服务端、OAuth 2.1 + PKCE + `/mcp/u/<key>` 多账号隔离、确定性 Harness 防护护栏、`SnapshotStore`、`AuditLogger` 与双向 CLI）。
