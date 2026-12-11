> **English** | [简体中文](./SECURITY.zh-CN.md)

# Security Model & Boundaries

`gemini-handoff-mcp` bridges a cloud model with local files, shell commands, and external MCP tools. It is designed around **least privilege** and **defense in depth**.

## 1. Authentication & Access Control

- **OAuth 2.1 + PKCE (MCP Endpoint)**: Cloud clients authenticate via OAuth 2.1 + PKCE with failed-auth rate limits, session TTLs, and active session caps.
- **Authenticated Admin API**: CLI and management endpoints (`/api/*`) require `ADMIN_TOKEN`; the legacy `--local` bypass has been removed so validation and audit logging are always enforced.
- **Single-Use Pairing Codes**: Trial-mode pairing codes (`XXXX-XXXX`) issued by `gemini-handoff up` expire after 2 minutes, can only be redeemed once, and are rate-limited.
- **Origin & Proxy Checks**: Enforces `ALLOWED_ORIGINS` and supports `TRUST_PROXY` for accurate client IP tracking behind Cloudflare Tunnel or reverse proxies.

## 2. Mount Isolation & Write Protection

- **Explicit Mount Allowlist (`MOUNTS`)**: Only explicitly mounted directories are accessible; path normalization blocks directory traversal (`..`) and symlink escapes.
- **Read-Only by Default + Pre-Write Snapshots**: Writes are permitted only on `:rw` mounts (optionally narrowed further with `WRITE_ALLOWED_PREFIXES`). Every write stores a pre-write snapshot that can be restored via `gemini-handoff restore-snapshot`.
- **Core Hard Redlines**: The MCP server's own `.env` and `oauth-state.json` are permanently locked and cannot be exposed through tool calls or policy overrides.
- **Tiered Project `.env` Guardrails**: Project `.env` files default to `deny`; users may configure access in `ext/harness.config.json`, while `grant_scope="persist"` remains blocked on `.env` targets.

## 3. Extension Sandboxing & Approval Gates

- **Payload-Bound Approvals (`approval_id`)**: High-risk `cli_run`, `ext_invoke`, and local ACP agent calls return a SHA-256 payload-bound `approval_id`. Tampering with arguments on retry fails with `APPROVAL_PAYLOAD_MISMATCH`.
- **Scoped Grants**: Standard gates support `once`, `session`, `persist`, and `deny`. High-risk `force_ask` gates restrict scopes to `once` / `deny` and reject escalation.
- **Environment & Recursion Isolation**: External MCP workers and CLI jobs receive a sanitized allowlist environment, and `GEMINI_HANDOFF_DEPTH` prevents recursive agent loops.

## 4. Redaction, Data Isolation & Auditing

- **Automatic Redaction**: With `REDACTION_ENABLED=true`, common API keys, bearer tokens, and private key PEM blocks are redacted from outputs and traces.
- **Importer Secret Interception**: `gemini-handoff scan` / `import` flags plaintext secrets and replaces them with `[BLOCKED_SECRET_USE_ENV]` during import.
- **Untrusted External Data Boundary**: External tool results are wrapped in `<UNTRUSTED_EXT_DATA>`. Review all cloud-generated text, edits, and suggested shell commands before executing them locally.
- **Redacted Audit Trail**: Tool invocations, sanitized command metadata, batch counts, and approval decisions are logged to `audit.jsonl` and daily trace files.

## 5. Reporting a Vulnerability

If you find an auth bypass, mount escape, or secret leak, please do not post live credentials or private hostnames in a public issue. Report minimal reproduction steps and the affected version via GitHub Private Vulnerability Reporting or by contacting the maintainers directly.
