> [English](./CHANGELOG.md) | **简体中文**

# 更新日志

`gemini-handoff-mcp` 的所有重要版本变更均记录于此。

## [1.2.0] - 2026-12-03

### 6 个批量复合工具与硬字节预算重构
- **MCP 工具面从 20 个收口为 6 个批量复合工具（`src/tools-compact.mjs`、`src/outline.mjs`）**：
  - `workspace_brief`：一次返回 ≤1.5 KB 快照（挂载点与 `ro/rw` 权限、2 层目录树、git 状态、脱敏状态、待办队列）。
  - `batch_search`：单次并发最多 20 条查询（`text` / `regex` / `glob` / `fuzzy` / 只读 `git`），优先基于挂载根目录调用 `rg`（`--with-filename`），无 `rg` 自动回退纯 Node.js。
  - `quick_outline`：批量提取最多 40 个文件的多语言符号与 Markdown 章节行号范围（`findBraceBlockEnd` 跳过参数括号以正确识别解构参数函数，扫描上限 1500 行）。
  - `read_slices`：批量按行段读取最多 20 个切片并附带 `sha256` 指纹。
  - `apply_edits`：仅限 `:rw` 挂载的原子（或 `best_effort`）多文件多块编辑/写入，保留 CRLF/BOM、支持轻微行号漂移容错、物理路径锁与写前自动快照。
  - `handoff_task`：合并任务交接流（`pull` 一键查单/读详情/认领，`push` 一键提案/记录进度/附带内联文件提交）。
- **硬 UTF-8 字节预算与裁剪参数**：默认单次工具返回 `MCP_INLINE_BUDGET_BYTES=8800`（≤8.8 KB）、快照 `MCP_BRIEF_BUDGET_BYTES=1536`（≤1.5 KB），截断不破坏多字节字符；支持 `--profile=compact|minimal`、`--tools=...`、`--schema-compat=minimal`。

### 统一挂载、可开关脱敏与 CLI 升级
- **统一挂载点 `MOUNTS`（`src/mounts.mjs`）**：支持 `名称[:ro|rw]=路径` 或 JSON，向下兼容 `FILES_ROOT` / `NOTES_ROOT` / `REPOS_ROOT` / `REPO_MOUNTS` / `NOTE_MOUNTS`；`tryGetGitBrief` 校验独立 `.git` 目录，避免同一父仓库下多个子挂载重复打印 git 状态。
- **可开关脱敏服务（`src/redaction.mjs`、`src/admin-api.mjs`）**：支持 `REDACTION_ENABLED=true|false`、`--no-redaction`、`GET/PUT /api/redaction` 与 CLI `redaction [status|on|off]`，对 MCP 输出与审计日志（截断前）做 6 类密钥脱敏。
- **CLI 与兼容增强（`cli/handoff-cli.mjs`、`src/server.mjs`、`src/config.mjs`）**：新增 `doctor`、`snapshots`、`restore-snapshot` 与 `redaction`；保留 `createHandoffServer` 导出别名与 `HANDOFF_URL` 回退读取。
- **容器、CI 与文档同步**：`Dockerfile` 预装 `ripgrep` 并声明默认参数，`docker-compose.yml` 补充 `MOUNTS` 只读挂载示例，CI 切换至 `npm test`，同步更新 `skills/gemini-handoff`、`README*`、`SECURITY*` 与 `docs/architecture-note*`。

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
