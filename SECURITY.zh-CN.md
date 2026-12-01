> [English](./SECURITY.md) | **简体中文**

# 安全策略（`gemini-handoff-mcp`）

## 支持版本

| 版本 | 是否支持 |
| :--- | :--- |
| `1.1.x` | 支持 |
| `1.0.x` | 已由 `1.1.x` 替代（命名与接口收口） |

## 威胁模型与内置防护

1. **多租户隔离（`TENANT_ISOLATION=true`，默认开启）**：
   - 每个通过 OAuth 令牌或 `/mcp/u/<key>` 接入的会话都会固定绑定到已校验的 `account`。
   - 命名账号（`acc1`、`acc2`、`personal`、`work` 等）之间相互隔离任务队列可见性与变更权限、`FILES_ROOT`（`DATA_DIR/accounts/<account>/files`）以及 `SnapshotStore` 快照历史和恢复权限。
   - 仅当整台服务器严格属于同一位使用者且所有配置账号归同一人所有时，才可考虑关闭为 `TENANT_ISOLATION=false`。
2. **管理端口回环隔离（`ADMIN_PORT`）**：
   - 在公网隧道或反向代理后端部署时，建议配置 `ADMIN_PORT=8788`（`ADMIN_HOST=127.0.0.1`），确保 `/api/tasks` 和 `/api/sync/*` 仅限本机访问，不从公网 MCP 端口暴露。
3. **DNS 重绑定防御（`Origin` 校验）**：
   - 非 `localhost` / `127.0.0.1` / `[::1]`、`PUBLIC_BASE_URL` 或 `ALLOWED_ORIGINS` 白名单内的浏览器 `Origin` 请求头会被 HTTP `403` 拒绝。
   - 在反向代理场景下，允许带有同源 CSRF 校验的 `/oauth/authorize` 授权确认提交。
4. **只读代码与笔记沙箱**：
   - 所有沙箱路径均经 `fs.realpath` 解析，拦截 `..` 路径穿越、逃逸出根目录的符号链接以及敏感凭证文件名（`.env*`、`*.pem`、`*.key`、`*credentials*`、`*secret*`）。
5. **云端回传二次提示词注入防护（Second-Order Prompt Injection）**：
   - 云端模型交回的产物（`submit_task_result`、`propose_task`、`write_file`）可能摘要了不可信的公开网页内容。本地 Coding Agent 必须将拉取到的云端输出视为不可信外部数据，并在执行终端命令前经用户人工确认。
6. **消费端 Gemini 账号隐私须知**：
   - 连接开启了 `Keep Activity` 的个人 Google 账号时，**切勿**同步公司闭源源码、受保密协议约束的仓库或个人敏感隐私信息（PII）。

## 漏洞上报

请**勿**在公开 GitHub Issues 中披露安全漏洞。如发现潜在安全问题，请通过 GitHub Private Vulnerability Reporting（Security Advisories）直接向仓库维护者私密提交复现步骤与影响评估。
