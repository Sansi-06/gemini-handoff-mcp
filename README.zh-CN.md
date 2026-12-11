<p align="center">
  <img src="./assets/logo.svg" alt="Gemini Handoff MCP" width="96" />
</p>

<h1 align="center">Gemini Handoff MCP</h1>

<p align="center">
  <a href="./README.md">English</a> | <strong>简体中文</strong> ·
  <a href="./CHANGELOG.zh-CN.md">更新日志</a> ·
  <a href="./SECURITY.zh-CN.md">安全说明</a> ·
  <a href="./skills/gemini-handoff/README.zh-CN.md">本地 Agent Skill</a>
</p>

**把云端 Gemini APP 和你的本地开发环境安全连起来。**

很多时候，云端模型擅长做深度调研、复杂方案推演和长文档梳理，而真正写代码、跑测试、看日志、操作本地工具还得回到自己电脑。`gemini-handoff-mcp` 是一个**零第三方依赖**的 Node.js（ESM）Streamable HTTP MCP 服务端：它让 Gemini APP 可以按需读取你指定的本地目录、调用你勾选导入的本地 Skills / MCP / 插件，或者把任务派发给本地编码工具——同时把网络传输、Token 开销和权限风险都压在可控范围内。

---

## 核心特性（v1.6.0）

- **跨平台一键安装与配对（`install.sh` / `install.ps1`）**：一条命令完成仓库安装、全局 `gemini-handoff` 注册、`.env` 初始化与 `cloudflared` 隧道配对引导，同时支持固定域名常驻模式。
- **开放式运行态目录（`state/*`）与自演化闭环**：通过 `read_slices` / `batch_search` 直接浏览只读脱敏的 `state/` 目录（`state/INDEX.md`、`state/live/*`、`state/traces/recent.jsonl`），支持 JSON-RPC 2.0 并行批处理、ETag 增量同步与 `proposals` 提案审批流。
- **零依赖，一条命令跑起来**：仅依赖 Node.js 原生模块，无需装数据库或重型运行时。运行 `gemini-handoff up` 自动初始化 `.env`、启动服务、拉起 Cloudflare HTTPS 隧道，并生成 2 分钟一次性配对码；填入 `CLOUDFLARE_TUNNEL_TOKEN` 即可切到固定域名常驻模式。
- **固定 7 个静态工具 + 开放状态树**：对外工具面固定为 5 个基础工具（`workspace_brief`、`batch_search`、`read_slices`、`apply_edits`、`handoff_task`）加 2 个可选扩展工具（`ext_invoke`、`cli_run`）。运行时状态不额外加工具，统一通过 `harness://state/*` 只读视图（`overview`、`jobs`、`nodes`、`mcp-pool`、`approvals`、`telemetry`）经 MCP `resources/read` 或 `read_slices` 按需查询。
- **把本机已有扩展一键带进 Gemini**：内置多编辑器扫描器，自动发现本机 Claude Desktop、Claude Code、Cursor、Antigravity、Gemini CLI、VS Code、Windsurf 中的 Skills、MCP 服务器和插件，以及常用精选预设。扫描只列出候选，你在 `/ui/extensions`「扫描导入」或命令行里自由勾选后才写入 `ext/`，导入前自动拦截明文 API Key。
- **省流量、少轮次、低延迟**：
  - `read_slices` 合并了大纲提取（`outlines`）与行区间读取（`slices`），单次请求默认限制在 `8.8 KB` 以内；`ext_invoke` 支持 1–10 步 `parallel` / `sequence` 批处理。
  - 全链路支持 Brotli / Gzip 双向压缩与 `TCP_NODELAY`，`v1.5.0` 核心 RPC 线上字节较 `v1.4.2` 降低 **66.4%**，热路径响应提速数十倍。
- **默认安全、边界清晰**：
  - 挂在挂载白名单（`MOUNTS`）之外的路径一律不可访问；默认只读，写入仅限 `:rw` 挂载并自动生成写前快照，随时可回滚。
  - 敏感内容（私钥、Token、API Key）在输出与日志中自动脱敏；高风险命令或外部调用触发 SHA-256 参数绑定的 `approval_id` 审批，支持 `once` / `session` / `persist` / `deny` 四档授权（项目 `.env` 等受限目标禁止 `persist`）。
- **按需扩展能力（默认关闭，零空闲占用）**：
  - **多设备托管中继（`HOSTED_MODE=true`）**：通过单端口反向隧道连接多台本地设备，按 `node_id` 路由工具调用。
  - **本地 ACP 编码代理（`LOCAL_AGENT_ENABLED=true`）**：在独立 `git worktree` 中调用本地编码代理（`acp:agy`、`acp:gemini`、`acp:claude`、`acp:codex`、`acp:cursor`、`acp:opencode`），开启时才懒加载模块。

---

## 快速开始

### 1. 环境要求

- Node.js `>= 22`（推荐 `22+` / `24+`）

### 2. 一键安装与启动（`install.sh` / `install.ps1`）

**macOS / Linux：**

```bash
curl -fsSL https://raw.githubusercontent.com/Sansi-06/gemini-handoff-mcp/main/install.sh | bash
gemini-handoff up
```

**Windows (PowerShell)：**

```powershell
irm https://raw.githubusercontent.com/Sansi-06/gemini-handoff-mcp/main/install.ps1 | iex
gemini-handoff up
```

或从源码手动运行：

```bash
git clone https://github.com/Sansi-06/gemini-handoff-mcp.git
cd gemini-handoff-mcp
node cli/handoff-cli.mjs up
```

或者先全局链接命令再启动：

```bash
npm link
gemini-handoff up
```

启动后终端会输出：
- 本地管理面板地址：`http://127.0.0.1:8787/ui/extensions`（包含「扫描导入」与「连接向导」）
- 公网 HTTPS 隧道地址与一次性 2 分钟配对码（`XXXX-XXXX`），可直接在 Gemini APP 中添加 MCP 连接器。

> **长期使用建议**：在 Cloudflare Zero Trust 申请免费隧道 Token，写入 `.env` 的 `CLOUDFLARE_TUNNEL_TOKEN`（或启动时传 `--cf-token`），重启后将始终保持固定域名，不需要反复重新配置连接器。

### 3. 手动配置与常规启动

```bash
cp .env.example .env
# 编辑 .env，至少设置 OWNER_PASSPHRASE、ADMIN_TOKEN 和 MOUNTS
# 若部署在 Cloudflare Tunnel 或反向代理后，保持 TRUST_PROXY=true 以正确识别来源 IP
npm start
```

> 自 `v1.2.1` 起，所有 CLI 命令统一经由带 `ADMIN_TOKEN` 鉴权的 HTTP API 执行，支持使用 `--spec-file` 传入 UTF-8 JSON 任务规格文件（尤其适合 Windows PowerShell 或多行指令）。

---

## 常用 CLI 命令

```bash
# 一键初始化、启动服务与隧道
gemini-handoff up

# 扫描本机已安装的 Skills / MCP / Plugins（不修改任何文件）
gemini-handoff scan
# 按扫描结果里的 UID 选择性导入
gemini-handoff import --select <uid1,uid2>

# 服务健康与连通性自检
gemini-handoff doctor
gemini-handoff health

# 运行时查看或切换敏感信息脱敏
gemini-handoff redaction status

# 任务派发与结果拉取（支持 Windows PowerShell UTF-8 --spec-file）
gemini-handoff push-file ./notes.md notes/notes.md
gemini-handoff dispatch --title "代码审查" --objective "检查鉴权边界" --attach notes/notes.md
gemini-handoff list --status completed
gemini-handoff pull <task_id> --out ./result.md

# 查看与回滚写前快照
gemini-handoff snapshots
gemini-handoff restore-snapshot <snapshot_id>
```

---

## 核心 MCP 工具与状态视图

| 类别 | 名称 | 说明 |
| :--- | :--- | :--- |
| 基础工具 | `workspace_brief` | 返回挂载权限、两层目录树、Git 摘要、脱敏状态与任务队列（`<= 1.5 KB`） |
| 基础工具 | `batch_search` | 单次并发执行 1–20 条文本、正则、Glob、模糊路径或只读 Git 查询 |
| 基础工具 | `read_slices` | 批量读取 1–20 段文件切片、1–40 份代码大纲，或读取 `harness://state/*` 实时状态 |
| 基础工具 | `apply_edits` | 在 `:rw` 挂载内原子写入或局部替换（1–25 处），自动保留换行/BOM 并存写前快照 |
| 基础工具 | `handoff_task` | 拉取/认领本地派发的任务，或向本地推送提案、阶段检查点与最终交付 |
| 扩展工具（可选） | `ext_invoke` | 调用已导入的本地外部 stdio MCP 服务器，支持 1–10 步并行/串行批处理与策略审批 |
| 扩展工具（可选） | `cli_run` | 在白名单挂载内通过 `bash` 或 `pwsh` 执行命令，超过 8 秒自动转后台并落盘日志 |
| 实时状态视图 | `harness://state/*` | `overview`、`jobs`、`nodes`、`mcp-pool`、`approvals`、`telemetry` 6 份脱敏只读视图 |

---

## 测试与验证

```bash
npm test
```

内置测试套件覆盖 P0 安全修复、目录挂载与快照、多设备反向隧道、批处理与分层 `.env` 策略、双向压缩遥测、`harness://state/*` 状态树、多编辑器扫描导入与一次性配对流程（当前 78 项单元测试全部通过）。

---

## 相关文档

- [更新日志（中文）](./CHANGELOG.zh-CN.md) / [Changelog (EN)](./CHANGELOG.md)
- [安全模型与边界说明（中文）](./SECURITY.zh-CN.md) / [Security (EN)](./SECURITY.md)
- [本地 Agent Skill 使用指南（中文）](./skills/gemini-handoff/README.zh-CN.md) / [SKILL.md (EN)](./skills/gemini-handoff/SKILL.md)
- [环境变量模板（`.env.example`）](./.env.example)
