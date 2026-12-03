> **English** | [简体中文](./CHANGELOG.zh-CN.md)

# Changelog

All notable changes to `gemini-handoff-mcp` are documented in this file.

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
  - MCP resource URIs (`src/mcp.mjs`): standardized resource URIs to `handoff://harness/status` and `handoff://tasks/queue`.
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
