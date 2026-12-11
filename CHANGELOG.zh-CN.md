> [English](./CHANGELOG.md) | **简体中文**

# 更新日志

`gemini-handoff-mcp` 的所有重要版本变更均记录于此。

## [1.6.0] - 2026-12-11

### 新增
- **开放式运行态目录（`state/*`）**：取消硬编码预设视图，提供真实的只读脱敏 `state/` 目录（`state/INDEX.md`、`state/live/runtime.json`、`state/live/meter.json`、`state/live/jobs.json`、`state/traces/recent.jsonl`、`state/memory/`、`state/proposals/`、`state/anchors/`），可直接使用 `read_slices` 与 `batch_search` 自由检索。
- **JSON-RPC 2.0 并行批处理与 ETag 增量同步**：支持单次 HTTP POST 并行执行多个只读请求，并在 `harness://state/INDEX.md` 支持 `if_none_match` 增量同步。
- **自演化闭环（`src/ext/self-evolve.mjs`）**：支持轨迹蒸馏、Git 托管 `state/memory/` 写入与回滚、人工冻结评估锚点（`state/anchors/`）、锁定 `policy-hooks.mjs` 与 `tests/eval/*` 的防篡改红线，以及提案审批应用流程。
- **一键安装与快速配对**：
  - 新增跨平台一键安装脚本 `install.sh`（macOS / Linux）与 `install.ps1`（Windows PowerShell）。
  - 补全 `cli/handoff-cli.mjs` 子命令：`up`（自动初始化 `.env` + 启动服务 + Cloudflare Tunnel + 2 分钟一次性配对码）、`scan`、`import`、`push-file`、`proposals [list | apply <id>]`。
  - 补全管理接口：`GET/POST /api/pair`、`POST /api/pair/redeem`、`GET/POST /api/ext/scan`、`POST /api/ext/import`、`GET /api/proposals`、`POST /api/proposals/:id/apply`。
  - 扩展目录控制台（`/ui/extensions`）新增 2 分钟配对码生成与本地编辑器扩展一键扫描导入界面。
- **CI 工作流**：更新 `.github/workflows/test.yml`，移除已删除的 `tests/integration.test.mjs`，在 Node 22 上运行全量 ESM 语法检查、`npm test` 与 CLI 验证。

### 安全与稳定性修复
- 修复 `assets/extensions.html` 存储型 XSS，统一 HTML 转义并移除内联 `onclick`。
- 修复 `src/ext/policy-hooks.mjs` 空路径时 `[].every() === true` 导致的策略绕过。
- 修复 `src/ext/cli-run.mjs` 工作目录未解析符号链接可能导致的白名单逃逸。
- 修复 `src/ext/importer.mjs` 技能名称路径穿越漏洞。
- 修复 `src/ext/ext-invoke.mjs` 中 `stderr` 管道未消费死锁、`readline` 监听泄漏与 `timeout_ms` 未限幅问题。
- 修复 `src/oauth.mjs` Basic 认证密钥含冒号截断及非法 JSON 抛 500 问题。
- 修复 `src/server.mjs` 独立管理端口 500 内部异常泄露、`src/admin-api.mjs` 非法 URL 编码报错及 `src/ext/self-evolve.mjs` 缺失提案未捕获 `ENOENT` 问题。

## [1.5.0] - 2026-12-09

### 代码库结构性瘦身与按需懒加载（全库精简 59.2%，压至 6,746 行）
- **模块化重构（零单行压缩凑数，覆盖全部 39 个生产文件）**：
  - 核心源码 `src/`（含 `src/ext/` 及新增 `src/harness-state.mjs`、`src/ext/importer.mjs`、`src/tunnel.mjs`）从 **13,335 行精简至 5,602 行（净删 7,733 行，-58.0%）**。
  - 全部生产代码（`src + cli + scripts + assets`）从 **16,533 行精简至 6,746 行（净删 9,787 行，-59.2%）**，在装入全部新手引导与扫描导入功能后仍严格低于 `6,800` 行红线。
  - 统一策略钩子拦截响应构造、工厂化 ACP 驱动表、配置驱动阈值合并、清除重复 `.env` 回退块、收拢 CLI 与守护进程控制逻辑，保留正常代码缩进与 100% 向后兼容。
- **可选模块按需懒加载（`src/server.mjs`）**：
  - `LocalAgentManager`、`ThreadStore`、`RunStore` 与 `McpAppBoard` 改为仅在 `LOCAL_AGENT_ENABLED=true` 时按需实例化，默认关闭状态下实现零实例内存占用。

### 本机 Skills / MCP / Plugins 自动扫描与用户自选导入
- **多编辑器自动发现与精选预设（`src/ext/importer.mjs`、`src/admin-api.mjs`、`cli/handoff-cli.mjs`、`assets/extensions.html`）**：
  - 自动扫描本机 **Claude Desktop、Claude Code（`~/.claude`）、Cursor（`~/.cursor`）、Antigravity（`~/.gemini/antigravity`）、Gemini CLI（`~/.gemini`）、VS Code 与 Windsurf** 中的 **Skills（`SKILL.md`）**、**MCP 服务器** 与 **Plugins 插件**，并内置常用精选预设（`chrome-devtools`、`fetch`、`filesystem`、`doc-lint`）。
  - **扫描后由用户自由勾选**：扫描只返回候选列表，用户可在 `/ui/extensions` 新增的 **「扫描导入」** 标签页勾选所需项目，或通过 CLI `gemini-handoff scan` / `gemini-handoff import --select <uid1,uid2,...>` 按需写入 `ext/` 并自动刷新索引。
  - **导入前明文密钥拦截**：扫描和导入时自动识别 API Key / Token，发现明文密钥自动标注并在导入时屏蔽为 `[BLOCKED_SECRET_USE_ENV]`，引导改用 `.env` 管理。

### `gemini-handoff up` 一键启动、自动 Cloudflare 隧道与配对引导
- **体验档（0 配置）+ 常驻档（固定域名 3 步指南）（`src/tunnel.mjs`、`src/admin-api.mjs`、`cli/handoff-cli.mjs`、`assets/extensions.html`）**：
  - 新增 `gemini-handoff up` 命令：自动初始化 `.env`、启动本地服务、自动查找或下载 `cloudflared` 单文件至 `data/bin/` 并拉起公网 HTTPS 隧道。
  - **体验档（0 配置）**：自动分配 `*.trycloudflare.com` 临时域名并签发 **2 分钟一次性配对码（`XXXX-XXXX`）**（支持 `GET /api/pair/new` 生成与公开限流接口 `POST /api/pair` 单次核销）。
  - **常驻档（固定域名引导）**：支持 `--cf-token` / `CLOUDFLARE_TUNNEL_TOKEN`，并在终端与 `/ui/extensions` **「连接向导」** 标签页内置 **3 步固定域名配置指南**，填一次 Token 后重启永远保持固定域名不断连。

### 双向传输压缩、缓存加速与流量遥测
- **全链路 HTTP 压缩与 `TCP_NODELAY`（`src/http-utils.mjs`、`src/server.mjs`、`scripts/local-daemon.mjs`）**：
  - 对 `>= 256 B` 响应自动协商 `br`（Brotli）/ `gzip` / `deflate` 压缩，并透明解压客户端 `gzip` / `deflate` / `br` 请求体（覆盖 `POST /mcp`、`/_tunnel/reply`、`/_tunnel/hello`）。
  - 全链路开启 `TCP_NODELAY` 与长连接保活，预序列化缓存 `tools/list` JSON 响应。
  - 同机无触发限流对照压测（对比 `v1.4.2`）：核心 RPC 序列总线上字节从 **25,031 B 降至 8,407 B（-66.4%）**（其中 `initialize` **-69.0%**、`tools/list` **-78.3%**、`read_slices` **-55.6%**）；进程内热路径纯执行提速达 **38.5x**（`workspace_brief`：`0.832 ms → 0.022 ms`）与 **294.5x**（`batch_search`：`7.551 ms → 0.026 ms`）。
- **空闲感知通道心跳（`src/local-channel.mjs`、`src/config.mjs`）**：
  - 默认心跳周期 `LOCAL_CHANNEL_HEARTBEAT_MS` 从 `10,000 ms` 调整为 **`45,000 ms`**，且在有业务 RPC 往来时自动顺延心跳，空闲期上行心跳请求减少约 **78%**。
- **分接口流量与压缩率遥测（`src/http-utils.mjs`、`src/admin-api.mjs`）**：
  - 在 `GET /api/health` 与 `harness://state/telemetry` 中实时暴露线上字节、原始字节、压缩节省率、缓存命中率及分工具流量明细。

### 开放 Harness 状态树（`harness://state/*`，零新增预设工具）
- **双通道实时状态查询（`src/harness-state.mjs`、`src/mcp.mjs`、`src/tools-compact.mjs`）**：
  - 对外静态工具数量严格保持 **7 个**不变（5 基础 + `ext_invoke` + `cli_run`），同时通过标准 MCP `resources/list` + `resources/read` 与 `read_slices` 双通道开放 6 份自动脱敏只读实时状态视图：
    - `harness://state/overview`（Brotli 线上仅 `427 B`，HTTP 往返 `0.71 ms`）
    - `harness://state/jobs`
    - `harness://state/nodes`
    - `harness://state/mcp-pool`
    - `harness://state/approvals`
    - `harness://state/telemetry`

### 基于运行日志与发行门禁的可靠性修复
- **修复 `AuditLogger` 关停写入竞态（`src/harness.mjs`、`src/server.mjs`）**：新增 `AuditLogger.close()`，服务关闭时自动刷盘并停接新写入，落盘遇到清理后的 `ENOENT`/`EBUSY` 静默忽略。
- **修复 `ext_invoke` 报错头与补全结构化审计参数（`src/ext/ext-invoke.mjs`、`src/ext/mcp-ext-bridge.mjs`）**：下游工具返回 `isError: true` 时响应首行准确输出 `ext_invoke error`，并在 `audit.jsonl` 补充脱敏后的 `{ shell, command, cwd, exit_code }` 与 `{ server, tool, batch_count }`。
- **运维与权限体验优化（`src/ext/policy-hooks.mjs`、`src/ext/cli-run.mjs`、`src/tools-compact.mjs`、`src/mcp.mjs`、`src/config.mjs`）**：
  - 放行只读查看 `ext/plugins.state.json` 免审批弹窗（写入仍保持审批门禁）。
  - 重型外部 MCP 默认空闲保活 `EXT_IDLE_MS` 从 `120 s` 延长至 **`300 s`**；为 `ext/logs/*.log` 增加自动磁盘回收（保留最新 50 个文件 / 5 MB 上限）。
  - `batch_search(type="git")` 遇到失效 `.git` worktree 指针时返回友好降级说明；修复托管模式下 `ext/*` 虚拟路径误判设备离线问题及 `--env <path>` 空格参数解析错误。
- **工程验证**：新增 `tests/v1.5.0.test.mjs` 与 `tests/v1.6.0.test.mjs`，全仓 **98 / 98** 单测与评估回归（`78` 单测 + `20` 评估）及 **10 / 10** 开发计划终极核验全部通过。

## [1.4.2] - 2026-12-06

### `.env` 分层防护、配置热重载与统一扩展控制台
- **`.env` 分层保护与防误杀（`src/ext/config-loader.mjs`、`src/ext/policy-hooks.mjs`）**：普通项目 `.env` 默认 `deny` 且允许用户在 `ext/harness.config.json` 显式配置（禁止 `grant_scope="persist"` 一键放开），而 MCP 服务自身 `.env` 与 `oauth-state.json` 永久锁定在 `CORE_HARD_REDLINES`；收紧 CLI 正则排除 `process.env`、`config.env` 等代码属性误杀。
- **配置热重载与可视化控制台（`src/admin-api.mjs`、`assets/extensions.html`）**：按 `(mtimeMs, size)` 缓存并热重载 `harness.config.json`；新增 `/ui/extensions` 页面与 `/api/ext/*` 管理接口，支持查看目录、启停插件及修改策略规则。
- **跨平台加固**：索引自动过滤 `DEPRECATED` 工具，`pwsh` 强制 UTF-8 输出，补齐省略 `payload_text` 时的 SHA-256 载荷篡改校验。

## [1.4.1] - 2026-12-06

### 静态工具 8 → 7 收敛、`ext_invoke` 批量执行与原地紧凑 Schema
- **合并 `quick_outline` 至 `read_slices`（`src/tools-compact.mjs`、`src/mcp.mjs`）**：单次 `read_slices` 同时支持 `outlines`（1–40 路径）与 `slices`（1–20 切片），静态工具面收敛为 **7 个**。
- **`ext_invoke` 批量/流水线执行（`src/ext/ext-invoke.mjs`、`src/ext/mcp-ext-bridge.mjs`）**：支持 1–10 步 `parallel` / `sequence` 执行、`stop_on_error`、`return_mode: "all" | "final"`、逐步独立安全策略校验与单一 SHA-256 `approval_id` 门禁。
- **唯一 `ext/schemas/<server>.json` 原地紧凑压缩（`src/ext/index-builder.mjs`）**：原地写入 `format: "compact-v1"`（33 工具 `chrome-devtools` Schema 体积缩减 87.9%，不生成重复文件），并新增 4 选项审批交互元数据（`once` / `session` / `persist` / `deny`）。

## [1.4.0] - 2026-12-05

### 云端多设备反向通道与可选拓展 Agent Harness
- **多设备反向通道与单端口守护进程（`src/local-channel.mjs`、`scripts/local-daemon.mjs`、`scripts/stdio-lease-shim.mjs`）**：新增 SSE + HTTP 反向隧道（`/_tunnel/*`），支持多设备 `node_id` / `local/<node_id>/<mount>/...` 路由、单飞重连守护、`Retry-After` 冲突退避以及按需租约 / 常驻双模式。
- **可选拓展 Agent Harness（`src/ext/*`）**：支持按需开启（`EXT_HARNESS_ENABLED=true`）`ext_invoke` 与 `cli_run`（`pwsh`/`bash`、8s 自动转后台、>6KB 日志落盘 `ext/logs/`）、Antigravity + Claude Code 双规范插件加载、5 节点策略钩子、每日脱敏 Trace（`ext/traces/`）与 3 层确定性/端到端评估套件。

## [1.3.0] - 2026-12-04

### 内置本地 ACP 编程助手与 MCP Apps 状态侧边栏
- **本地 ACP 编程助手（`src/local-agent.mjs`、`src/acp-client.mjs`、`src/thread-store.mjs`、`src/run-store.mjs`）**：新增可选开启（`LOCAL_AGENT_ENABLED=true`）的 `agent_run` 工具，支持 6 种 ACP 驱动（`acp:agy`、`acp:gemini`、`acp:opencode`、`acp:cursor`、`acp:claude`、`acp:codex`）、独立 git worktree 隔离、SHA-256 绑定 `approval_id` 审批及 `GEMINI_HANDOFF_DEPTH=1` 防递归锁。
- **只读 MCP Apps 侧边栏与零端口终端看板（`src/mcp-app-board.mjs`、`assets/board.html`、`src/board-render.mjs`）**：新增 `ui://handoff/board`（`handoff_board` / `board_snapshot`）与 `handoff-cli watch` 终端实时看板。

## [1.2.1] - 2026-12-03

### CLI 安全收口与 `--spec-file` 支持
- 移除 `--local` 旁路参数，统一经由 HTTP API + `ADMIN_TOKEN` 鉴权与审计；新增 `dispatch --spec-file <json_path>` 严格 UTF-8 JSON 校验，解决 Windows PowerShell 引号转义问题。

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
- **容器、CI 与文档同步**：`Dockerfile` 预装 `ripgrep` 并声明默认参数，`docker-compose.yml` 补充 `MOUNTS` 只读挂载示例，CI 切换至 `npm test`，同步更新 `skills/gemini-handoff`、`README*`, `SECURITY*` 与 `docs/architecture-note*`。

## [1.1.0] - 2026-12-01

### 破坏性命名标准化
- **全仓统一 `handoff` 命名**：清理运行时、CLI、MCP 资源 URI、测试、开源许可与文档中残留的改名前旧标识：
  - 环境变量与配置（`src/config.mjs`、`cli/handoff-cli.mjs`、`.env.example`）：将远程 CLI 目标地址配置统一为 `HANDOFF_URL`（`handoffUrl`）。
  - 服务端工厂函数（`src/server.mjs`）：将导出函数统一命名为 `createHandoffServer()`。
  - MCP Resource URI（`src/mcp.mjs`）：资源 URI 统一为 `bridge://harness/status` 与 `bridge://tasks/queue`。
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
