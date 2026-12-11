<p align="center">
  <img src="./assets/logo.svg" alt="Gemini Handoff MCP" width="96" />
</p>

<h1 align="center">Gemini Handoff MCP</h1>

<p align="center">
  <strong>English</strong> | <a href="./README.zh-CN.md">简体中文</a> ·
  <a href="./CHANGELOG.md">Changelog</a> ·
  <a href="./SECURITY.md">Security</a> ·
  <a href="./skills/gemini-handoff/SKILL.md">Local Agent Skill</a>
</p>

**Connect Google Gemini APP to your local workspace, tools, and coding agents—safely and without extra bloat.**

Cloud models excel at deep research, architecture planning, and digesting large specs, while actual file edits, tests, logs, and local tools live on your machine. `gemini-handoff-mcp` is a **zero-dependency** Node.js (ESM) Streamable HTTP MCP server that bridges the two: Gemini APP reads only the directories you mount, invokes only the local Skills / MCP servers / plugins you choose to import, and stays strictly within tight bandwidth and permission boundaries.

---

## Highlights (v1.6.0)

- **One-Click Cross-Platform Install & Pairing (`install.sh` / `install.ps1`)**: Install the CLI globally, initialize `.env`, launch `cloudflared`, and issue a single-use 2-minute pairing code—or connect via `CLOUDFLARE_TUNNEL_TOKEN` for a permanent custom domain.
- **Open Harness State Tree (`state/*`) & Self-Evolution**: Inspect live redacted runtime files (`state/INDEX.md`, `state/live/*`, `state/traces/recent.jsonl`) via `read_slices` / `batch_search`, execute JSON-RPC 2.0 parallel batches, and review self-evolution proposals via `proposals` / `/api/proposals`.
- **Zero Dependencies, One-Command Startup**: Runs on Node.js built-ins alone. Run `gemini-handoff up` to initialize `.env`, start the server, launch a Cloudflare HTTPS tunnel, and generate a single-use 2-minute pairing code—or set `CLOUDFLARE_TUNNEL_TOKEN` for a permanent custom domain.
- **Fixed 7-Tool Surface + Open Harness State Tree**: Keeps the static MCP tool list compact—5 base tools (`workspace_brief`, `batch_search`, `read_slices`, `apply_edits`, `handoff_task`) plus 2 optional extension tools (`ext_invoke`, `cli_run`). Live runtime telemetry and state are exposed without adding tools via 6 read-only `harness://state/*` views (`overview`, `jobs`, `nodes`, `mcp-pool`, `approvals`, `telemetry`) over both MCP `resources/read` and `read_slices`.
- **Bring Your Existing Local Extensions**: Scans installed Skills (`SKILL.md`), MCP servers, and plugins across Claude Desktop, Claude Code, Cursor, Antigravity, Gemini CLI, VS Code, and Windsurf, alongside curated presets. Nothing is imported automatically—you pick what you want in `/ui/extensions` or via CLI, and plaintext API keys are intercepted before import.
- **Low Bandwidth & Fewer Round-Trips**:
  - `read_slices` combines symbol outlines (`outlines`) and line slices (`slices`) within an `8.8 KB` default inline cap; `ext_invoke` batches 1–10 `parallel` or `sequence` steps in one call.
  - Bidirectional Brotli / Gzip compression and `TCP_NODELAY` cut core RPC wire bytes by **66.4%** compared to `v1.4.2`, with hot-path caching for repeated queries.
- **Safe by Default**:
  - Strict mount allowlist (`MOUNTS`), read-only by default, and automatic pre-write snapshots on `:rw` mounts for instant rollback.
  - Automatic secret redaction in tool outputs and logs; high-risk CLI or external MCP actions require SHA-256 payload-bound `approval_id` confirmation (`once` / `session` / `persist` / `deny`, with `persist` blocked on sensitive targets like project `.env`).
- **Opt-In Extensions (Lazy-Loaded, Zero Idle Overhead)**:
  - **Hosted Multi-Device Relay (`HOSTED_MODE=true`)**: Connect multiple local machines over a single-port reverse tunnel and route calls by `node_id`.
  - **Built-In Local ACP Coding Agent (`LOCAL_AGENT_ENABLED=true`)**: Run local coding agents (`acp:agy`, `acp:gemini`, `acp:claude`, `acp:codex`, `acp:cursor`, `acp:opencode`) inside isolated git worktrees; modules are instantiated only when enabled.

---

## Quick Start

### 1. Prerequisites

- Node.js `>= 22` (`22+` / `24+` recommended)

### 2. One-Click Install (`install.sh` / `install.ps1`)

**macOS / Linux:**

```bash
curl -fsSL https://raw.githubusercontent.com/Sansi-06/gemini-handoff-mcp/main/install.sh | bash
gemini-handoff up
```

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/Sansi-06/gemini-handoff-mcp/main/install.ps1 | iex
gemini-handoff up
```

Or run manually from source:

```bash
git clone https://github.com/Sansi-06/gemini-handoff-mcp.git
cd gemini-handoff-mcp
node cli/handoff-cli.mjs up
```

Or link the CLI globally first:

```bash
npm link
gemini-handoff up
```

The command prints:
- Local management console: `http://127.0.0.1:8787/ui/extensions` (scan/import & connection guide)
- Public HTTPS tunnel URL and a 2-minute single-use pairing code (`XXXX-XXXX`) for connecting Gemini APP.

> **Persistent Setup**: Create a free Cloudflare Zero Trust tunnel token and save it as `CLOUDFLARE_TUNNEL_TOKEN` in `.env` (or pass `--cf-token`) so restarts keep a fixed domain.

### 3. Manual Configuration

```bash
cp .env.example .env
# Edit .env and set at least OWNER_PASSPHRASE, ADMIN_TOKEN, and MOUNTS
# Keep TRUST_PROXY=true when running behind Cloudflare Tunnel or a reverse proxy
npm start
```

> Since `v1.2.1`, all CLI commands talk to the authenticated HTTP API using `ADMIN_TOKEN` and support `--spec-file` for UTF-8 JSON task specs (especially helpful on Windows PowerShell or multiline prompts).

---

## Common CLI Commands

```bash
# Auto-init .env, start server, and open Cloudflare tunnel
gemini-handoff up

# Discover local Skills / MCP servers / Plugins (read-only scan)
gemini-handoff scan
# Import selected entries by UID
gemini-handoff import --select <uid1,uid2>

# Connectivity and environment diagnostics
gemini-handoff doctor
gemini-handoff health

# Inspect or toggle runtime secret redaction
gemini-handoff redaction status

# Push context, dispatch a task, and pull distilled results
gemini-handoff push-file ./notes.md notes/notes.md
gemini-handoff dispatch --title "Auth review" --objective "Audit token boundaries" --attach notes/notes.md
gemini-handoff list --status completed
gemini-handoff pull <task_id> --out ./result.md

# List and restore pre-write snapshots
gemini-handoff snapshots
gemini-handoff restore-snapshot <snapshot_id>
```

---

## MCP Tools & State Views

| Group | Name | Purpose |
| :--- | :--- | :--- |
| Base | `workspace_brief` | Mounts (`ro`/`rw`), 2-level tree, git summary, redaction status, and queue counts (`<= 1.5 KB`) |
| Base | `batch_search` | Run 1–20 concurrent text, regex, glob, fuzzy path, or read-only git queries |
| Base | `read_slices` | Read 1–20 file slices, 1–40 symbol outlines, or live `harness://state/*` views |
| Base | `apply_edits` | Atomic multi-file writes or hunk edits (1–25 ops) in `:rw` mounts with pre-write snapshots |
| Base | `handoff_task` | Pull/claim dispatched tasks or push proposals, checkpoints, and completed deliverables |
| Extension (opt-in) | `ext_invoke` | Invoke imported local stdio MCP servers with 1–10 step `parallel`/`sequence` batching and policy hooks |
| Extension (opt-in) | `cli_run` | Run `bash` or `pwsh` commands inside allowed mounts; auto-backgrounds after 8 s with log spill |
| Live State | `harness://state/*` | 6 redacted read-only views: `overview`, `jobs`, `nodes`, `mcp-pool`, `approvals`, `telemetry` |

---

## Testing

```bash
npm test
```

Runs the built-in Node test suite covering security redlines, mounts and snapshots, multi-device reverse channels, batch execution, tiered `.env` protection, compression telemetry, `harness://state/*`, extension scanning/importing, and pairing flows (78 unit tests passing).

---

## Documentation

- [Changelog (EN)](./CHANGELOG.md) / [更新日志（中文）](./CHANGELOG.zh-CN.md)
- [Security (EN)](./SECURITY.md) / [安全说明（中文）](./SECURITY.zh-CN.md)
- [Local Agent Skill (EN)](./skills/gemini-handoff/SKILL.md) / [中文说明](./skills/gemini-handoff/README.zh-CN.md)
- [Environment Template (`.env.example`)](./.env.example)
