# Changelog

All notable changes to `gemini-handoff-mcp` are documented in this file.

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
  - Added anti-retry-loop guidance to `SERVER_INSTRUCTIONS` and standardized remaining `"Gemini Bridge"` strings to `"Gemini Handoff"`.

### Documentation & Repository Hygiene
- Updated `.env.example` with `REPO_MOUNTS`, `NOTE_MOUNTS`, `OWNER_PASSPHRASES`, `MCP_ACCOUNT_KEYS`, `READ_ONLY_MODE`, and `WRITE_ALLOWED_PREFIXES`.
- Updated `README.md`, `README.zh-CN.md`, and `skills/gemini-handoff/SKILL.md` (clarifying cloud Gemini APP custom-instruction/Gem/Skill entry points vs local agent skills, and documenting `--spec-file`).
- Removed obsolete legacy bridge systemd unit file (superseded by `deploy/gemini-handoff.service`).
- Expanded `tests/integration.test.mjs` with regression tests covering cross-plane locking, Admin API snapshots/auditing/read-only enforcement, secret value redaction, CLI `--spec-file` & `--local` audit flushing, and server `EADDRINUSE` handling.

## [1.0.0] - 2026-11-26

- Initial release of `gemini-handoff-mcp` (zero-dependency Streamable HTTP MCP server, OAuth 2.1 + PKCE + `/mcp/u/<key>` multi-account isolation, deterministic harness guardrails, `SnapshotStore`, `AuditLogger`, and two-way CLI).
