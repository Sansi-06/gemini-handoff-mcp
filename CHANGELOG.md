> **English** | [简体中文](./CHANGELOG.zh-CN.md)

# Changelog

All notable changes to `gemini-handoff-mcp` are documented in this file.

## [1.6.0] - 2026-12-11

### Added
- **Open Harness State Tree (`state/*`)**: Replaced rigid preset state views with a real, redacted, read-only `state/` directory (`state/INDEX.md`, `state/live/runtime.json`, `state/live/meter.json`, `state/live/jobs.json`, `state/traces/recent.jsonl`, `state/memory/`, `state/proposals/`, `state/anchors/`) browseable via `read_slices` and `batch_search`.
- **JSON-RPC 2.0 Parallel Batch Pipelining & ETag Delta Sync**: Execute parallel read-only tool batches in a single HTTP POST and support `if_none_match` ETag delta sync on `harness://state/INDEX.md`.
- **Self-Evolution Closed Loop (`src/ext/self-evolve.mjs`)**: Sleep-time trace distillation, Git-tracked `state/memory/` updates with rollback, frozen human-verified anchors (`state/anchors/`), anti-hack redlines locking `policy-hooks.mjs` and `tests/eval/*`, and proposal approval workflow.
- **One-Click Install & Pairing Flow**:
  - Cross-platform installers `install.sh` (macOS/Linux) and `install.ps1` (Windows PowerShell).
  - CLI commands in `cli/handoff-cli.mjs`: `up` (auto `.env` init + local MCP server + Cloudflare Tunnel + 2-minute one-time pairing code), `scan`, `import`, `push-file`, and `proposals [list | apply <id>]`.
  - Admin API endpoints: `GET/POST /api/pair`, `POST /api/pair/redeem`, `GET/POST /api/ext/scan`, `POST /api/ext/import`, `GET /api/proposals`, and `POST /api/proposals/:id/apply`.
  - Extensions Console UI (`/ui/extensions`) upgraded with 2-minute pairing code generator and one-click local editor extension scan & import.
- **CI Workflow**: Updated `.github/workflows/test.yml` to run ESM syntax checks, full `npm test`, and CLI smoke verification on Node 22.

### Security & Stability Fixes
- Fixed Stored XSS in `assets/extensions.html` via HTML escaping and `addEventListener` event delegation.
- Fixed empty-path policy bypass (`[].every() === true`) in `src/ext/policy-hooks.mjs`.
- Fixed symlink `cwd` whitelist escape in `src/ext/cli-run.mjs` using `fs.realpathSync`.
- Fixed skill name path traversal in `src/ext/importer.mjs`.
- Fixed `stderr` pipe deadlock, `readline` listener leak, and unclamped `timeout_ms` in `src/ext/ext-invoke.mjs`.
- Fixed OAuth Basic Auth secret truncation on `:` and malformed JSON error codes in `src/oauth.mjs`.
- Fixed raw 500 error message leakage on `adminServer` in `src/server.mjs`, safe URL segment decoding in `src/admin-api.mjs`, and clean missing-proposal handling in `src/ext/self-evolve.mjs`.

## [1.5.0] - 2026-12-09

### Structural Codebase Slimming & Lazy Loading (-59.2% Total Lines)
- **Modular Refactoring with Zero Line-Compression Tricks (39 production files)**:
  - Core `src/` (including `src/ext/`, `src/harness-state.mjs`, `src/ext/importer.mjs`, and `src/tunnel.mjs`) reduced from **13,335 lines → 5,602 lines (-7,733 lines, -58.0%)**.
  - Full production codebase (`src + cli + scripts + assets`) reduced from **16,533 lines → 6,746 lines (-9,787 lines, -59.2%)**, beating the `< 6,800` line target even after adding all new plug-and-play capabilities.
  - Deduplicated policy hook gate formatting, unified ACP driver tables, consolidated config threshold merging, eliminated duplicate `.env` fallback blocks, and streamlined CLI/daemon control loops while keeping readable indentation and 100% backward compatibility.
- **On-Demand Lazy Loading (`src/server.mjs`)**:
  - `LocalAgentManager`, `ThreadStore`, `RunStore`, and `McpAppBoard` are now lazily instantiated only when `LOCAL_AGENT_ENABLED=true`, keeping idle memory footprint at zero when disabled.

### Local Skills / MCP / Plugins Scanner & User-Selective Importer
- **Multi-Editor Auto-Discovery & Curated Presets (`src/ext/importer.mjs`, `src/admin-api.mjs`, `cli/handoff-cli.mjs`, `assets/extensions.html`)**:
  - Automatically scans installed **Skills (`SKILL.md`)**, **MCP servers**, and **Plugins** across **Claude Desktop, Claude Code (`~/.claude`), Cursor (`~/.cursor`), Antigravity (`~/.gemini/antigravity`), Gemini CLI (`~/.gemini`), VS Code, and Windsurf**, alongside curated one-click presets (`chrome-devtools`, `fetch`, `filesystem`, `doc-lint`).
  - **User-Controlled Selection**: Scanning never mutates `ext/` automatically—users inspect candidates and selectively import only what they want via the `/ui/extensions` **「扫描导入」** tab or `gemini-handoff scan` / `gemini-handoff import --select <uid,...>`.
  - **Plaintext Secret Interception**: Detects API keys/tokens during scan and blocks/redacts them (`[BLOCKED_SECRET_USE_ENV]`) on import with clear `.env` guidance.

### One-Command `gemini-handoff up`, Auto Cloudflare Tunnel & Pairing Guide
- **Zero-Config Trial & Persistent Custom Domain Modes (`src/tunnel.mjs`, `src/admin-api.mjs`, `cli/handoff-cli.mjs`, `assets/extensions.html`)**:
  - Added `gemini-handoff up` to auto-initialize `.env`, start the MCP server, locate or auto-download `cloudflared` into `data/bin/`, and launch a Cloudflare HTTPS tunnel.
  - **Trial Mode (Zero Config)**: Opens a `*.trycloudflare.com` tunnel and issues a single-use **2-minute pairing code (`XXXX-XXXX`)** (`GET /api/pair/new` & public rate-limited `POST /api/pair`).
  - **Persistent Mode (Fixed Domain Guide)**: Supports `--cf-token` / `CLOUDFLARE_TUNNEL_TOKEN` and embeds a 3-step fixed-domain setup guide in both CLI output and the `/ui/extensions` **「连接向导」** tab so reconnects keep a permanent URL.

### Transport Compression, Caching & Telemetry
- **Bidirectional HTTP Compression & `TCP_NODELAY` (`src/http-utils.mjs`, `src/server.mjs`, `scripts/local-daemon.mjs`)**:
  - Automatic `br` (Brotli) / `gzip` / `deflate` response compression for payloads `>= 256 B` and transparent `gzip` / `deflate` / `br` request decompression (`POST /mcp`, `/_tunnel/reply`, `/_tunnel/hello`).
  - Enabled `TCP_NODELAY` across HTTP/tunnel sockets and cached pre-serialized `tools/list` JSON responses.
  - Head-to-head benchmark vs `v1.4.2`: total HTTP wire bytes across core RPC sequence dropped from **25,031 B → 8,407 B (-66.4%)** (`initialize` **-69.0%**, `tools/list` **-78.3%**, `read_slices` **-55.6%**); in-process hot execution accelerated up to **38.5x** (`workspace_brief`: `0.832 ms → 0.022 ms`) and **294.5x** (`batch_search`: `7.551 ms → 0.026 ms`).
- **Idle-Aware Channel Heartbeat (`src/local-channel.mjs`, `src/config.mjs`)**:
  - Raised default `LOCAL_CHANNEL_HEARTBEAT_MS` from `10,000 ms` to **`45,000 ms`** and suppressed redundant pings while RPC traffic is active, cutting idle uplink chatter by **~78%**.
- **Per-Tool Traffic & Compression Telemetry (`src/http-utils.mjs`, `src/admin-api.mjs`)**:
  - Exposed live wire vs. raw bytes, compression savings ratio, cache hit rate, and per-RPC traffic buckets on `GET /api/health` and `harness://state/telemetry`.

### Open Harness State Tree (`harness://state/*`, Zero Extra Tools)
- **Dual-Channel Live State Inspection (`src/harness-state.mjs`, `src/mcp.mjs`, `src/tools-compact.mjs`)**:
  - Kept the static MCP tool surface strictly locked at **7 tools** (`5` base + `ext_invoke` + `cli_run`) while exposing 6 redacted, read-only live runtime views via both standard MCP `resources/list` + `resources/read` and `read_slices`:
    - `harness://state/overview` (`427 B` Brotli wire size, `0.71 ms` HTTP)
    - `harness://state/jobs`
    - `harness://state/nodes`
    - `harness://state/mcp-pool`
    - `harness://state/approvals`
    - `harness://state/telemetry`

### Log- & Release-Gate-Driven Reliability Fixes
- **`AuditLogger.close()` Teardown Race Fix (`src/harness.mjs`, `src/server.mjs`)**: Flushes pending audit/trace batches and blocks post-close writes on server shutdown while gracefully ignoring `ENOENT`/`EBUSY` during temporary directory cleanup.
- **Accurate `ext_invoke` Error Headers & Structured Ext Audit Args (`src/ext/ext-invoke.mjs`, `src/ext/mcp-ext-bridge.mjs`)**: Emits `ext_invoke error` when downstream tools return `isError: true` and records redacted `{ shell, command, cwd, exit_code }` / `{ server, tool, batch_count }` metadata in `audit.jsonl`.
- **Operational Ergonomics (`src/ext/policy-hooks.mjs`, `src/ext/cli-run.mjs`, `src/tools-compact.mjs`, `src/mcp.mjs`, `src/config.mjs`)**:
  - Allowed read-only `read_slices`/`batch_search` on `ext/plugins.state.json` without triggering approval prompts (writes remain gated).
  - Extended default `EXT_IDLE_MS` worker keepalive from `120 s` to **`300 s`**; added automatic disk pruning for `ext/logs/*.log` (retaining newest 50 files / 5 MB).
  - Graceful fallback message on broken `.git` worktree pointers in `batch_search(type="git")`, fixed hosted-mode mount recognition for `ext/*` virtual paths, and fixed space-separated `--env <path>` CLI argument parsing.
- **Verification**: Added `tests/v1.5.0.test.mjs` and `tests/v1.6.0.test.mjs`; all **98 / 98** unit/eval tests (`78` unit + `20` eval) and **10 / 10** ultimate plan checks pass.

## [1.4.2] - 2026-12-06

### Layered `.env` Guardrails, Hot Reload & Unified Extensions Console
- **Tiered `.env` Protection (`src/ext/config-loader.mjs`, `src/ext/policy-hooks.mjs`)**: Project `.env` files default to `deny` while remaining user-configurable in `ext/harness.config.json` (and blocking `grant_scope="persist"`), whereas the MCP server's own `.env` and `oauth-state.json` remain permanently locked in `CORE_HARD_REDLINES`; tightened CLI regex to avoid false positives on JS properties (`process.env`, `config.env`).
- **Config Hot Reload & UI Console (`src/admin-api.mjs`, `assets/extensions.html`)**: Cached `harness.config.json` loading keyed by `(mtimeMs, size)` with automatic reload; added `/ui/extensions` console and `/api/ext/*` endpoints for inspecting catalogs, toggling plugins, and updating policy rules.
- **Cross-Platform Hardening**: Filtered `DEPRECATED` tools in `index-builder.mjs`, enforced UTF-8 console output in `pwsh`, and verified SHA-256 payload binding when `payload_text` is omitted.

## [1.4.1] - 2026-12-06

### 8 → 7 Static Tools, Batch `ext_invoke` & In-Place Compact Schemas
- **Consolidated `quick_outline` into `read_slices` (`src/tools-compact.mjs`, `src/mcp.mjs`)**: Single `read_slices` calls now accept `outlines` (1–40 paths) and/or `slices` (1–20 ranges), reducing the static tool count from 8 to **7**.
- **Batch / Pipeline `ext_invoke` (`src/ext/ext-invoke.mjs`, `src/ext/mcp-ext-bridge.mjs`)**: Added 1–10 step `parallel` / `sequence` execution with `stop_on_error`, `return_mode: "all" | "final"`, per-step policy evaluation, and single SHA-256 `approval_id` gating.
- **In-Place Compact Server Schemas (`src/ext/index-builder.mjs`)**: Writes `format: "compact-v1"` directly into `ext/schemas/<server>.json` (reducing a 33-tool `chrome-devtools` schema by 87.9% without generating duplicate files) and added 4-choice approval metadata (`once` / `session` / `persist` / `deny`).

## [1.4.0] - 2026-12-05

### Hosted Multi-Device Relay & Extension Agent Harness
- **Hosted Multi-Device Reverse Channel (`src/local-channel.mjs`, `scripts/local-daemon.mjs`, `scripts/stdio-lease-shim.mjs`)**: Added SSE + HTTP reverse tunnel (`/_tunnel/*`) with multi-device `node_id` / `local/<node_id>/<mount>/...` routing, single-flight reconnect supervision, `Retry-After` conflict backoff, and lease-gated vs. `always_on` local daemon lifecycle.
- **Optional Extension Agent Harness (`src/ext/*`)**: Added opt-in (`EXT_HARNESS_ENABLED=true`) `ext_invoke` and `cli_run` (`pwsh`/`bash`, 8 s auto-backgrounding, >6 KB log spill to `ext/logs/`), dual-standard Plugin/Skill/MCP loader (Antigravity + Claude Code), 5-node policy hooks (`PreToolUse`, `PostToolUse`, `OnLoopError`, `OnContextChange`, `PreInstall`), daily redacted JSONL traces (`ext/traces/`), and 3-layer deterministic/E2E evaluation suites.

## [1.3.0] - 2026-12-04

### Built-In Local ACP Coding Assistant & MCP Apps Status Sidebar
- **Local ACP Coding Assistant (`src/local-agent.mjs`, `src/acp-client.mjs`, `src/thread-store.mjs`, `src/run-store.mjs`)**: Added opt-in (`LOCAL_AGENT_ENABLED=true`) `agent_run` tool supporting 6 ACP drivers (`acp:agy`, `acp:gemini`, `acp:opencode`, `acp:cursor`, `acp:claude`, `acp:codex`), isolated git worktrees, SHA-256 bound `approval_id` confirmation, and `GEMINI_HANDOFF_DEPTH=1` anti-recursion guard.
- **Read-Only MCP Apps Sidebar & Zero-Port TUI (`src/mcp-app-board.mjs`, `assets/board.html`, `src/board-render.mjs`)**: Added `ui://handoff/board` (`handoff_board` / `board_snapshot`) and interactive terminal dashboard (`handoff-cli watch`).

## [1.2.1] - 2026-12-03

### CLI Hardening & `--spec-file` Support
- Removed the `--local` CLI bypass so all task commands enforce authenticated HTTP API + `ADMIN_TOKEN` auditing, and added `dispatch --spec-file <json_path>` with strict UTF-8 JSON validation for Windows PowerShell compatibility.

## [1.2.0] - 2026-12-03

### Compact 6-Tool Architecture & Hard Byte Budgets
- **20 Tools Consolidated into 6 Batched Compound Tools (`src/tools-compact.mjs`, `src/outline.mjs`)**:
  - `workspace_brief`: One-call `<=1.5 KB` snapshot (mounts & `ro/rw` permissions, 2-level tree, git branch/changes, redaction state, pending queue).
  - `batch_search`: Up to 20 concurrent queries (`text`, `regex`, `glob`, `fuzzy`, read-only `git`), preferring `rg` (`--with-filename` in mount `cwd`) with pure Node.js fallback.
  - `quick_outline`: Multi-language symbol and Markdown heading line ranges across up to 40 files (`findBraceBlockEnd` skips parameter lists for destructured-parameter functions up to 1500 lines).
  - `read_slices`: Batch-read up to 20 line slices with `sha256` fingerprints.
  - `apply_edits`: Atomic or `best_effort` multi-file hunk edits/writes on `:rw` mounts with CRLF/BOM preservation, line-drift tolerance, physical path locks, and automatic pre-write snapshots.
  - `handoff_task`: Unified `pull` (list/get/claim) and `push` (propose/checkpoint/submit with inline deliverables).
- **Hard UTF-8 Inline Budgets & Trimming Controls**: Default `MCP_INLINE_BUDGET_BYTES=8800` (`<=8.8 KB`) and `MCP_BRIEF_BUDGET_BYTES=1536` (`<=1.5 KB`) without mid-character UTF-8 corruption; supports `--profile=compact|minimal`, `--tools=...`, and `--schema-compat=minimal`.

### Unified Mounts, Toggleable Redaction & CLI Upgrades
- **Unified `MOUNTS` (`src/mounts.mjs`)**: Supports `name[:ro|rw]=/path` or JSON while preserving backward compatibility with `FILES_ROOT`, `NOTES_ROOT`, `REPOS_ROOT`, `REPO_MOUNTS`, and `NOTE_MOUNTS`; `tryGetGitBrief` checks `.git` directly on each mount to avoid duplicate parent git status across submounts.
- **Toggleable Secret Redaction (`src/redaction.mjs`, `src/admin-api.mjs`)**: Controlled via `REDACTION_ENABLED=true|false`, `--no-redaction`, `GET/PUT /api/redaction`, and `handoff-cli.mjs redaction [status|on|off]`; masks 6 secret classes in MCP outputs and audit logs prior to truncation.
- **CLI & Compatibility (`cli/handoff-cli.mjs`, `src/server.mjs`, `src/config.mjs`)**: Added `doctor`, `snapshots`, `restore-snapshot`, and `redaction`; retained `createHandoffServer` export alias and `HANDOFF_URL` fallback.
- **Docker, CI & Docs**: Added `ripgrep` and v1.2.0 env defaults to `Dockerfile`, `MOUNTS` example to `docker-compose.yml`, updated `.github/workflows/test.yml` to `npm test`, and updated `skills/gemini-handoff`, `README*`, `SECURITY*`, and `docs/architecture-note*`.

## [1.1.0] - 2026-12-01

### Breaking Naming Standardization
- **Complete `handoff` Standardization**: Removed all pre-rename legacy identifiers across runtime, CLI, MCP resources, tests, license, and documentation:
  - Environment & config (`src/config.mjs`, `cli/handoff-cli.mjs`, `.env.example`): renamed `HANDOFF_URL` (`handoffUrl`) as the canonical remote CLI target variable.
  - Server factory (`src/server.mjs`): renamed exported factory function to `createHandoffServer()`.
  - MCP resource URIs (`src/mcp.mjs`): standardized resource URIs to `bridge://harness/status` and `bridge://tasks/queue`.
  - Tool & documentation cleanup (`src/tools.mjs`, `LICENSE`, `assets/logo.svg`, `README.md`, `README.zh-CN.md`, `docs/architecture-note.md`): unified remaining project branding to `gemini-handoff-mcp` / `Handoff queue`.
- **Removed Legacy Artifacts**: Deleted the pre-rename CLI alias wrapper and legacy technical paper files, keeping `docs/architecture-note.md`.

## [1.0.1] - 2026-12-01

### Security & Reliability
- **Unified Cross-Plane File Locking (`src/harness.mjs`, `src/tools.mjs`, `src/admin-api.mjs`, `src/server.mjs`, `src/mcp.mjs`)**: Added `makeFileLockKey(fullPath)` (case-normalized on Windows) and shared `AsyncKeyLock` across MCP tools (`write_file`, `edit_file`), `SnapshotStore.restore()`, and Admin API `/api/sync/*` endpoints, preventing cross-account or admin/MCP write races when `TENANT_ISOLATION=false`.
- **Admin API Hardening (`src/admin-api.mjs`)**:
  - `PUT` / `DELETE /api/sync/:bucket/:path` now re-resolve paths, validate non-directory targets, capture pre-write/pre-delete `SnapshotStore` backups for `files`, and write atomically via `atomicWriteFile` inside `fileLock`.
  - Enforced `READ_ONLY_MODE` (`403` + `blocked` audit entry) across all `/api/sync/*` buckets (`files`, `notes`, `repos`) while keeping task queue transitions active.
  - Added `AuditLogger` recording for `POST /api/tasks`, `DELETE /api/tasks/:id`, and `/api/sync/*`, plus `PolicyError -> 403` and `ENOENT -> 404` mapping.
- **Audit Value Redaction (`src/harness.mjs`)**: Added `redactSecretValues()` in `sanitizeForAudit()` and `AuditLogger.log()` error strings to scrub embedded `gb_adm_*`, `gb_at_*`, `gb_rt_*`, `gb_s_*`, `gbk_*`, `sk-*`, `AIza*`, `gh*` / `github_pat_*`, case-insensitive `Bearer` tokens, and PEM private keys (redacting bounded head windows before preview truncation while keeping `sha256_prefix` accurate).

### CLI & Server UX
- **CLI `--spec-file` & `--local` Auditing (`cli/handoff-cli.mjs`)**:
  - Added `dispatch --spec-file <json_path>` with strict JSON schema/type validation and explicit CLI flag override precedence (avoiding Windows shell quoting/truncation issues).
  - Wired `AuditLogger` with `await audit.flush()` (including early-return `--json` / empty-list paths) for `--local` `dispatch`, `list`, `proposals`, and `pull`.
  - Updated `init-env` and `printHelp` to document `--spec-file`, HTTP-only sync commands, and hardening env vars.
- **Startup & MCP Instructions (`src/server.mjs`, `src/mcp.mjs`)**:
  - Added `error` listeners with clear `EADDRINUSE` diagnostics for both MCP and Admin servers (closing the primary server if Admin fails to bind).
  - Added anti-retry-loop guidance to `SERVER_INSTRUCTIONS` and standardized remaining pre-rename strings to `"Gemini Handoff"`.

### Documentation & Repository Hygiene
- Updated `.env.example` with `REPO_MOUNTS`, `NOTE_MOUNTS`, `OWNER_PASSPHRASES`, `MCP_ACCOUNT_KEYS`, `READ_ONLY_MODE`, and `WRITE_ALLOWED_PREFIXES`.
- Updated `README.md`, `README.zh-CN.md`, and `skills/gemini-handoff/SKILL.md` (clarifying cloud Gemini APP custom-instruction/Gem/Skill entry points vs local agent skills, and documenting `--spec-file`).
- Removed obsolete legacy systemd unit file (superseded by `deploy/gemini-handoff.service`).
- Expanded `tests/integration.test.mjs` with regression tests covering cross-plane locking, Admin API snapshots/auditing/read-only enforcement, secret value redaction, CLI `--spec-file` & `--local` audit flushing, and server `EADDRINUSE` handling.

## [1.0.0] - 2026-11-26

- Initial release of `gemini-handoff-mcp` (zero-dependency Streamable HTTP MCP server, OAuth 2.1 + PKCE + `/mcp/u/<key>` multi-account isolation, deterministic harness guardrails, `SnapshotStore`, `AuditLogger`, and two-way CLI).
