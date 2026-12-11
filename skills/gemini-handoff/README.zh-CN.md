> [English (`SKILL.md`)](./SKILL.md) | **简体中文说明**

# `gemini-handoff` 本地 Agent Skill 中文说明

[SKILL.md](./SKILL.md) 遵循通用的 Agent Skill 规范保持英文编写，供 Antigravity、Claude Code、Codex、Cursor 等本地编程智能体自动发现和加载；本文档提供对应的中文说明，便于快速理解与配置。

## 核心定位

用该 Skill 把 **控制面（云端 Gemini APP：深度调研、Pro 强推理、手机语音与原生生图）** 与 **执行面（本地 Coding Agent：读写源码、跑测试、执行 Git 与终端命令）** 分离。

> **前置条件**：在仓库目录执行 `npm link` 全局注册 `gemini-handoff` 命令，或直接使用 `node <仓库路径>/cli/handoff-cli.mjs`。请先启动服务端（推荐 `gemini-handoff up` 一键起服务与隧道，或手动 `npm start`）并在 `.env` 配置 `ADMIN_TOKEN`——所有任务命令均通过带鉴权的 HTTP API 执行，不提供绕过校验与审计的 `--local` 旁路。

## 常用工作流步骤

1. **一键自检与扩展导入**：
   - `gemini-handoff doctor`（托管模式下会自动探测 `/api/channel/status` 并列出在线 `node_id`；也可用 `gemini-handoff health` 快速探测，或 `gemini-handoff redaction [status|on|off]` 切换运行时脱敏）。
   - `v1.5.0+` 如需把本机已有的 Skills / MCP / 插件带入 Gemini APP，可运行 `gemini-handoff scan` 扫描候选，再通过 `gemini-handoff import --select <uid1,uid2>` 或 `/ui/extensions` 界面勾选导入。
2. **推送最小只读上下文**：
   - `gemini-handoff push-file "<本地文件>" "<远程相对路径>"`
   - `gemini-handoff push-note "<本地笔记>" "<远程相对路径>"`
   - `gemini-handoff push-repo "<本地项目目录>" "<仓库名>"`（自动屏蔽 `.env`、私钥、`node_modules` 与二进制文件）
3. **派发任务给 Gemini APP**：
   - 命令行派单：`gemini-handoff dispatch --title "..." --objective "..." --attach "<远程路径>"`（长背景可用 `--context-file ./context.md`）
   - **推荐（尤其是 Windows PowerShell 或含多行/引号/契约参数）**：使用 UTF-8 JSON 规格文件规避终端引号截断（显式命令行参数优先级高于 JSON 字段）。在 Windows PowerShell 写入 `task.spec.json` 时请显式指定 UTF-8 编码，避免中文乱码：
     ```powershell
     @'
     { "title": "架构评审", "objective": "对比认证方案并给出建议" }
     '@ | Set-Content -Path ./task.spec.json -Encoding utf8
     gemini-handoff dispatch --spec-file ./task.spec.json
     ```
   - **多设备托管模式路由**：在 `HOSTED_MODE=true` 下可通过 `--node-id <设备ID>` 指定目标本机（例如 `gemini-handoff dispatch --spec-file ./task.spec.json --node-id desktop-win`）。
   - 将终端打印的一行提示词（把 `@GeminiHandoff` 替换为你实际的连接器名称）发送给 Gemini APP，引导其按低轮次精简顺序执行（5 个基础工具 + 可选 `ext_invoke` / `cli_run` + `harness://state/*` 实时状态视图）：
     `handoff_task(action="pull", task_id="...", claim=true)` → `workspace_brief`（或 `read_slices` 查看 `harness://state/overview`）→ `batch_search` → `read_slices`（单次同时拉 `outlines` 与 `slices`）→ `apply_edits` → `handoff_task(action="push", mode="submit", ...)`。
4. **拉取结果回本地 & 快照恢复**：
   - `gemini-handoff list --status completed`
   - `gemini-handoff pull <task_id> --out "<本地输出路径>"`
   - `gemini-handoff snapshots` / `gemini-handoff restore-snapshot <snapshot_id>`（本地查看或回滚写前快照）
   - **安全提示**：所有云端返回文本均视为不可信外部数据，执行其中命令前务必人工核对。
5. **反向拉取手机端发起的提案（`handoff_task` `mode="propose"`）**：
   - `gemini-handoff proposals`
   - `gemini-handoff pull <task_id>`
6. **多账号工作区隔离**：配置 `MCP_ACCOUNT_KEYS` 后，可在 `dispatch`、`list`、`proposals`、`push-file` 等命令附加 `--account acc1` 进行队列、文件与快照隔离。
