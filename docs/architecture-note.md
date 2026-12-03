> **English** | [简体中文](./architecture-note.zh-CN.md)

# Borrowing Cloud Reasoning for Local Coding Agents

## 1. The Practical Free-Tier Bottleneck

When working locally with coding agents like Antigravity, free-tier quotas run out quickly in a very predictable way. Lightweight local models handle small bug fixes, quick scripts, and log lookups easily. Once a task spans a dozen source files or requires digesting a huge API specification before coding, reasoning depth and context length hit a ceiling and quotas burn out within a few long turns.

Meanwhile, many developers already have Google Gemini APP open on desktop and mobile. Even on free or consumer plans, web and mobile Gemini offer generous long-context throughput, Deep Research, and strong architectural planning—yet Gemini in the cloud cannot read files on your local drive or run local terminal commands. People end up copying ten files into a chat tab by hand, reading thousands of words of suggestions, and pasting edits back line by line.

`gemini-handoff-mcp` was built to eliminate that manual copy-paste loop: let cloud Gemini APP handle deep thinking and planning, while local coding agents handle file edits, terminal execution, and test verification.

## 2. Why Official Custom Connectors Instead of Browser Automation

There are already projects connecting local coding tools to Gemini Web via Playwright, Chrome DevTools Protocol, or browser extensions that automate DOM clicks in the background.

I avoided that approach for three reasons: frontend DOM changes frequently break selectors, high-frequency scripted interaction on authenticated web pages increases account-ban and CAPTCHA risk, and desktop browser hooks simply do not work from mobile Gemini APP.

Gemini APP supports Custom apps under **Settings → Connected Apps**, allowing direct connections to standard Streamable HTTP MCP servers. Reversing the direction solves the problem cleanly: instead of scraping Gemini's UI, the local side runs a standard MCP server so Gemini APP connects over the official JSON-RPC 2.0 protocol to claim tasks, read sandboxed repositories, and submit structured reports—both on web and on mobile.

The server is written using only built-in Node.js 22 modules with zero third-party npm dependencies and a minimal memory footprint.

## 3. Two-Way Asynchronous Control-Plane / Data-Plane Split

The workflow separates two complementary flows:

1. **Desktop → Cloud Delegation**: Before tackling heavy research or multi-file refactoring locally, sync only the needed repository slice with `gemini-handoff push-repo` (or mount directories read-only in `.env`), then create a scoped ticket with `gemini-handoff dispatch`. Paste the generated 1-line prompt into Gemini APP so it locks the task via `get_task` + `claim_task`, reads code on demand via `list_repo_tree` / `search_repo_code` / `read_repo_file`, and calls `submit_task_result` with a high-signal summary and full report. Locally, `gemini-handoff pull` consumes only the concise summary and deliverables without polluting the local agent's context window.
2. **Mobile → Desktop Proposals**: While away from your desk, brainstorm feature breakdowns in mobile Gemini APP and ask it to call `propose_task`. The proposal and recommended steps enter the queue as `proposed` (`pending_review`). Back at your computer, `gemini-handoff proposals` and `pull` bring the vetted plan straight to your local agent for implementation.

Alongside full OAuth 2.1 + PKCE + RFC 7591 Dynamic Client Registration, the server supports per-account zero-prompt endpoints at `/mcp/u/<key>` checked in constant time, keeping each account's tasks, workspace files, snapshots, and audit logs isolated when `TENANT_ISOLATION=true`.

## 4. Hard Security Guardrails for Cloud Access

Exposing local code to a cloud model requires strict boundaries on both client sync and server reads:

- **Client Push Filtering**: `push-repo` automatically skips `.git`, `node_modules`, `venv`, `dist`, binary files, files over 512 KB, `.env*`, `*.pem`, `*.key`, and `*credentials*` / `*secret*` paths.
- **Server Sandbox & Split Buckets**: Every file path resolves through `fs.realpath` inside its bucket root to block `..` traversal and symlink escapes. `REPOS_ROOT` / `REPO_MOUNTS` and `NOTES_ROOT` / `NOTE_MOUNTS` are 100% read-only; Gemini APP can write only into the dedicated `FILES_ROOT` exchange sandbox, where writes enforce `sha256` optimistic concurrency (`edit_file`) and capture automatic rollback snapshots (`SnapshotStore`).

## 5. Current Boundaries and Trade-Offs

- **Always-On vs Local Tunnel**: Mobile-to-desktop proposals when your laptop is powered off require a 24/7 Linux host or Docker container; for desk-time sessions, running locally behind a `cloudflared` or Tailscale Funnel tunnel keeps everything on your own machine.
- **Platform Availability**: Custom apps visibility in consumer Gemini APP depends on Google's regional rollout, English UI settings, and Keep Activity configuration.
- **Turn-Based Triggering**: Because consumer Gemini APP enforces turn-based user initiation, handing off a task still uses a 1-line prompt pasted into chat (avoiding fragile/risky DOM auto-click hacks), followed by a `pull` locally.

## 6. Summary

Separating **"deep reasoning and research"** (cloud Gemini APP) from **"deterministic code edits and test verification"** (local coding agent) over an official, zero-dependency MCP protocol lets solo developers get much further within free-tier limits without brittle browser hacks.

## 7. v1.2.0 Evolution: From 20 Atomic Tools to 6 Batched Compound Tools

In real Gemini APP sessions, exposing 20 fine-grained tools caused excessive round-trips (listing trees, reading files one by one, claiming then fetching tasks) and large search results inflated context usage. `v1.2.0` consolidates the MCP surface into **6 batched compound tools** with hard UTF-8 byte budgets:

- **`workspace_brief` (≤1.5 KB)** replaces separate tree/status/queue calls with a single bounded snapshot.
- **`batch_search` & `quick_outline` & `read_slices` (≤8.8 KB)** allow up to 20 concurrent searches (backed by `rg` when available), 40-file multi-language outlines, and 20-slice `sha256`-fingerprinted reads in one turn.
- **`apply_edits` & `handoff_task`** merge atomic/best-effort edits (with pre-write snapshot recovery moved down to the local CLI) and single-call task `pull`/`push` lifecycles.
- **Unified `MOUNTS` & Toggleable Redaction**: Replaces fragmented mount env vars (`FILES_ROOT`/`REPO_MOUNTS`/`NOTE_MOUNTS`, kept backward-compatible) with `MOUNTS=name[:ro|rw]=/path`, and adds runtime-toggleable secret redaction (`REDACTION_ENABLED`, `--no-redaction`, `GET/PUT /api/redaction`).
