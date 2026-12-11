import { execFile } from "node:child_process";
import fs from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";
import { APP_VERSION, resolveTenantFilesRoot } from "./config.mjs";
import { PolicyError, checkWriteAllowed, createUnifiedDiffPreview, resolveTaskAttachmentManifest, verifyDeliverable } from "./harness.mjs";
import { clampInt, normalizeSlashes } from "./http-utils.mjs";
import { buildEffectiveMounts, resolveMountPath, walkMounts } from "./mounts.mjs";
import { extractFileOutline } from "./outline.mjs";
import { redactText } from "./redaction.mjs";
import { compileSafeRegex, isLikelyBinary, isSensitivePath, sha256Hex } from "./security.mjs";
import { AsyncKeyLock, atomicWriteFile } from "./store.mjs";

const execFileAsync = promisify(execFile);
const MAX_READ_BYTES = 5 * 1024 * 1024;
const MAX_SEARCH_BYTES = 1 * 1024 * 1024;
const MAX_SNIPPET = 240;
const HEX_RE = /^[a-f0-9]{8,64}$/i;
const ALLOWED_GIT = new Set(["status", "diff", "log", "branch", "rev-parse", "ls-files", "show"]);
const BLOCKED_GIT_FLAGS = new Set(["--no-index", "-c", "--config-env", "--git-dir", "--work-tree", "--exec-path", "--ext-diff", "--textconv", "--output", "-o"]);

export function enforceUtf8ByteCap(text, maxBytes, note = "...[truncated to inline budget]") {
  const buf = Buffer.from(String(text ?? ""), "utf8");
  if (buf.length <= maxBytes) return String(text ?? "");
  const suffix = `\n${note}`;
  let cut = buf.subarray(0, Math.max(64, maxBytes - Buffer.byteLength(suffix, "utf8"))).toString("utf8").replace(/\uFFFD+$/, "");
  const nl = cut.lastIndexOf("\n");
  if (nl > cut.length * 0.6) cut = cut.slice(0, nl);
  return `${cut}${suffix}`;
}

export function validateReadOnlyGitArgs(args) {
  if (!args.length || !ALLOWED_GIT.has(args[0])) throw new Error(`Read-only git query must start with: ${[...ALLOWED_GIT].join(", ")}`);
  for (let i = 1; i < args.length; i += 1) {
    const a = String(args[i]);
    const flag = a.includes("=") ? a.slice(0, a.indexOf("=")) : a;
    if (BLOCKED_GIT_FLAGS.has(flag)) throw new PolicyError(`Blocked git option: ${flag}`, "git_option_blocked");
    if (isSensitivePath(a) || (a.includes(":") && isSensitivePath(a.slice(a.indexOf(":") + 1)))) {
      throw new PolicyError("Access to sensitive path in git query is blocked", "sensitive_path_blocked");
    }
  }
}

function stripSchemaMinimal(s) {
  if (!s || typeof s !== "object") return s;
  if (Array.isArray(s)) return s.map(stripSchemaMinimal);
  const out = {};
  for (const [k, v] of Object.entries(s)) if (!["additionalProperties", "minimum", "maximum"].includes(k)) out[k] = stripSchemaMinimal(v);
  return out;
}

function applyHunks(raw, hunks) {
  const hasBom = raw.startsWith("\uFEFF");
  const body = hasBom ? raw.slice(1) : raw;
  const eol = (body.match(/\r\n/g) || []).length > (body.match(/(?<!\r)\n/g) || []).length ? "\r\n" : "\n";
  let text = body.replace(/\r\n/g, "\n");
  let applied = 0;
  for (let i = 0; i < hunks.length; i += 1) {
    const h = hunks[i];
    const oldN = String(h.old_text ?? "").replace(/\r\n/g, "\n");
    const newN = String(h.new_text ?? "").replace(/\r\n/g, "\n");
    if (!oldN) throw new Error(`hunk[${i}]: 'old_text' must be non-empty`);
    if (oldN === newN) throw new Error(`hunk[${i}]: 'new_text' equals 'old_text'`);
    const pos = [];
    for (let f = 0; f <= text.length - oldN.length;) {
      const idx = text.indexOf(oldN, f);
      if (idx === -1) break;
      pos.push(idx);
      f = idx + oldN.length;
    }
    if (!pos.length) throw new Error(`hunk[${i}]: old_text not found`);
    if (pos.length > 1 && !h.replace_all) {
      if (Number.isInteger(h.start_line)) {
        const near = pos.map((p) => ({ p, line: text.slice(0, p).split("\n").length })).filter((x) => Math.abs(x.line - h.start_line) <= 50);
        if (near.length === 1) { text = text.slice(0, near[0].p) + newN + text.slice(near[0].p + oldN.length); applied += 1; continue; }
      }
      throw new Error(`hunk[${i}]: old_text matched ${pos.length} times`);
    }
    text = text.split(oldN).join(newN);
    applied += pos.length;
  }
  const restored = eol === "\r\n" ? text.replace(/\n/g, "\r\n") : text;
  return { updatedContent: (hasBom ? "\uFEFF" : "") + restored, appliedCount: applied };
}

const BASE_SPECS = [
  {
    name: "workspace_brief",
    description: "Return a compact (<=1.5 KB) workspace snapshot: mounts (ro/rw), 2-level tree, optional git status, redaction, and task queue.",
    annotations: { title: "Workspace Brief", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: { type: "object", properties: { subpath: { type: "string" }, max_depth: { type: "integer", minimum: 1, maximum: 4 }, file_glob: { type: "string" }, include_git: { type: "boolean" } }, additionalProperties: false },
  },
  {
    name: "batch_search",
    description: "Run 1-20 concurrent text, regex, glob, fuzzy, or read-only git queries across mounted directories (<=8.8 KB cap).",
    annotations: { title: "Batch Search", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: { type: "object", required: ["queries"], properties: { queries: { type: "array", items: { type: "object", required: ["query"], properties: { type: { type: "string", enum: ["text", "regex", "glob", "fuzzy", "git"] }, query: { type: "string" }, path: { type: "string" }, file_glob: { type: "string" }, case_sensitive: { type: "boolean" }, max_results: { type: "integer", minimum: 1, maximum: 50 } } } } }, additionalProperties: false },
  },
  {
    name: "read_slices",
    description: "Batch-read 1-20 file slices (including state/* open runtime tree and ext/* extensions) and/or 1-40 symbol outlines with line numbers & SHA-256 (<=8.8 KB cap).",
    annotations: { title: "Read Slices & Outlines", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    inputSchema: { type: "object", properties: { requests: { type: "array", items: { type: "object", required: ["path"], properties: { path: { type: "string" }, start_line: { type: "integer", minimum: 1 }, end_line: { type: "integer", minimum: 1 } } } }, slices: { type: "array", items: { type: "object", required: ["path"], properties: { path: { type: "string" }, start_line: { type: "integer", minimum: 1 }, end_line: { type: "integer", minimum: 1 } } } }, outlines: { type: "array", items: { type: "string" } }, line_numbers: { type: "boolean" } }, additionalProperties: false },
  },
  {
    name: "apply_edits",
    description: "Atomically apply 1-25 file creations, overwrites, or multi-hunk edits in rw mounts with CRLF/BOM preservation and snapshots.",
    annotations: { title: "Apply Atomic Edits", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    inputSchema: { type: "object", required: ["edits"], properties: { edits: { type: "array", items: { type: "object", required: ["path"], properties: { path: { type: "string" }, action: { type: "string", enum: ["edit", "write", "create_only"] }, content: { type: "string" }, expected_sha256: { type: "string" }, hunks: { type: "array", items: { type: "object", required: ["old_text", "new_text"], properties: { old_text: { type: "string" }, new_text: { type: "string" }, start_line: { type: "integer", minimum: 1 }, replace_all: { type: "boolean" } } } } } } }, dry_run: { type: "boolean" }, diff: { type: "boolean" }, best_effort: { type: "boolean" }, task_id: { type: "string" } }, additionalProperties: false },
  },
  {
    name: "handoff_task",
    description: "Cross-device task handoff: action='pull' lists/fetches/claims tasks; action='push' proposes, checkpoints, or submits completed results.",
    annotations: { title: "Handoff Task", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    inputSchema: { type: "object", required: ["action"], properties: { action: { type: "string", enum: ["pull", "push"] }, task_id: { type: "string" }, status: { type: "string", enum: ["pending", "in_progress", "needs_input", "proposed", "completed", "failed", "archived", "all"] }, limit: { type: "integer", minimum: 1, maximum: 50 }, claim: { type: "boolean" }, claim_note: { type: "string" }, mode: { type: "string", enum: ["submit", "checkpoint", "propose"] }, title: { type: "string" }, summary: { type: "string" }, content: { type: "string" }, percent: { type: "integer", minimum: 0, maximum: 100 }, questions: { type: "array", items: { type: "string" } }, artifacts: { type: "array", items: { type: "string" } }, priority: { type: "string", enum: ["low", "normal", "high"] }, tags: { type: "array", items: { type: "string" } }, suggested_actions: { type: "string" }, inline_files: { type: "array", items: { type: "object", required: ["path", "content"], properties: { path: { type: "string" }, content: { type: "string" } } } } }, additionalProperties: false },
  },
];

export function createCompactToolRegistry({ store, config, audit, snapshots, extraMountsProvider = null, stateProvider = null }) {
  const fileLock = new AsyncKeyLock();
  // Bounded mtime+size LRU cache for fast repeat reads & outlines
  const fileCache = new Map(); // fullPath -> { mtimeMs, size, text, lines, sha256, outline }
  const briefCache = new Map(); // key -> { ts, text }
  const cacheStats = { file_hits: 0, file_misses: 0, brief_hits: 0, brief_misses: 0 };

  function invalidateCaches(fullPath = null) {
    briefCache.clear();
    if (fullPath) fileCache.delete(fullPath);
    else fileCache.clear();
  }

  async function readFileCached(fullPath) {
    const st = await fs.stat(fullPath);
    if (st.size > MAX_READ_BYTES) throw new Error(`File exceeds ${MAX_READ_BYTES} bytes limit`);
    const cached = fileCache.get(fullPath);
    if (cached && cached.mtimeMs === st.mtimeMs && cached.size === st.size) {
      cacheStats.file_hits += 1;
      fileCache.delete(fullPath);
      fileCache.set(fullPath, cached);
      return cached;
    }
    cacheStats.file_misses += 1;
    const buf = await fs.readFile(fullPath);
    if (isLikelyBinary(buf)) throw new Error("Binary file cannot be read as UTF-8 text");
    const text = buf.toString("utf8");
    const entry = { mtimeMs: st.mtimeMs, size: st.size, text, lines: text.split(/\r?\n/), sha256: sha256Hex(buf), outline: null };
    fileCache.set(fullPath, entry);
    while (fileCache.size > 128) fileCache.delete(fileCache.keys().next().value);
    return entry;
  }

  function getMounts(account) {
    const map = buildEffectiveMounts(config, { filesRoot: resolveTenantFilesRoot(config, account) });
    const extraRaw = typeof extraMountsProvider === "function" ? extraMountsProvider() : null;
    const extras = Array.isArray(extraRaw) ? extraRaw : (extraRaw ? [extraRaw] : []);
    for (const extra of extras) {
      if (extra && extra.name && extra.path && !map.has(extra.name)) map.set(extra.name, extra);
    }
    return map;
  }

  const formatOut = (text, budget = config.inlineBudgetBytes || 8800) =>
    enforceUtf8ByteCap(redactText(text, Boolean(config.redactionEnabled)), budget);

  async function buildWorkspaceStatus({ includeHostPaths = false, includeAdminMeta = false, account = "default" } = {}) {
    const mounts = getMounts(account);
    const queue = await store.getQueueStats(account);
    return {
      service: "gemini-handoff-mcp",
      version: APP_VERSION,
      profile: config.mcpProfile || "compact",
      redaction_enabled: Boolean(config.redactionEnabled),
      inline_budget_bytes: config.inlineBudgetBytes || 8800,
      mounts: [...mounts.values()].map((m) => ({ name: m.name, mode: m.mode, ...(includeHostPaths ? { path: m.path } : {}) })),
      queue,
      cache: { ...cacheStats, cached_files: fileCache.size },
      ...(includeAdminMeta && audit ? { metrics: audit.getMetrics() } : {}),
    };
  }

  async function execWorkspaceBrief(args, ctx) {
    const subpath = String(args?.subpath || ".");
    const maxDepth = clampInt(args?.max_depth, 2, 1, 4);
    const fileGlob = String(args?.file_glob || "");
    const includeGit = args?.include_git !== false;
    const cacheKey = `${ctx.account}|${subpath}|${maxDepth}|${fileGlob}|${includeGit}`;
    const hit = briefCache.get(cacheKey);
    if (hit && Date.now() - hit.ts < 2000) {
      cacheStats.brief_hits += 1;
      return { text: hit.text };
    }
    cacheStats.brief_misses += 1;
    if (stateProvider && (subpath === "." || subpath === "state" || subpath.startsWith("state/"))) {
      await stateProvider.syncStateTree?.({ account: ctx.account, authMode: ctx.authMode });
    }
    const mounts = getMounts(ctx.account);
    const [{ entries, truncated }, queue, activeTasks] = await Promise.all([
      walkMounts(mounts, { subpath, maxDepth, maxEntries: 80, fileGlob, includeDirs: true }),
      store.getQueueStats(ctx.account),
      store.listTasks({ status: "all", limit: 5, account: ctx.account }),
    ]);
    const lines = [
      `# gemini-handoff-mcp v${APP_VERSION} (profile=${config.mcpProfile}, redaction=${config.redactionEnabled ? "on" : "off"}, budget=${config.inlineBudgetBytes}B)`,
      `Mounts: ${[...mounts.values()].map((m) => `${m.name}[${m.mode}]`).join(" | ")}`,
      `Queue: pending=${queue.pending} in_progress=${queue.in_progress} needs_input=${queue.needs_input} proposed=${queue.proposed}`,
    ];
    for (const t of activeTasks.filter((x) => ["pending", "in_progress", "needs_input"].includes(x.status)).slice(0, 3)) {
      lines.push(` - ${t.id} [${t.status}/${t.priority}] ${t.title}`);
    }
    if (includeGit && subpath !== ".") {
      try {
        const r = await resolveMountPath(mounts, subpath, { allowRoot: false, mustExist: true });
        await fs.stat(path.join(r.fullPath, ".git"));
        const { stdout } = await execFileAsync("git", ["status", "-sb"], { cwd: r.fullPath, timeout: 1500 });
        lines.push(`Git: ${stdout.split(/\r?\n/)[0] || "ok"}`);
      } catch {}
    }
    lines.push(`Tree (${subpath}, depth<=${maxDepth}):`);
    for (const e of entries.slice(0, 45)) lines.push(`  ${e.virtualPath}${e.type === "dir" ? "/" : ""}`);
    if (truncated || entries.length > 45) lines.push("  ...[narrow subpath or pass file_glob]");
    if (stateProvider) lines.push("State: state/INDEX.md | Extensions: ext/index.md (browse freely via read_slices / batch_search)");
    const text = formatOut(lines.join("\n"), config.briefBudgetBytes || 1536);
    briefCache.set(cacheKey, { ts: Date.now(), text });
    return { text };
  }

  async function execBatchSearch(args, ctx) {
    const queries = Array.isArray(args?.queries) ? args.queries.slice(0, 20) : [];
    if (!queries.length) throw new Error("'queries' must be a non-empty array");
    if (stateProvider && queries.some((q) => !q?.path || q.path === "." || String(q.path).startsWith("state"))) {
      await stateProvider.syncStateTree?.({ account: ctx.account, authMode: ctx.authMode });
    }
    const mounts = getMounts(ctx.account);
    const results = await Promise.all(queries.map(async (q, i) => {
      const type = q.type || "text";
      const query = String(q.query ?? q.pattern ?? "").trim();
      const maxRes = clampInt(q.max_results, 20, 1, 50);
      try {
        if (type === "git") {
          const r = await resolveMountPath(mounts, q.path || ".", { allowRoot: false, mustExist: true });
          const gitArgs = query.split(/\s+/).filter(Boolean);
          validateReadOnlyGitArgs(gitArgs);
          const { stdout, stderr } = await execFileAsync("git", gitArgs, { cwd: r.fullPath, timeout: 4000, maxBuffer: 256 * 1024 });
          return `[#${i + 1} git "${query}"]\n${(stdout || stderr || "(empty)").trim()}`;
        }
        const { entries } = await walkMounts(mounts, { subpath: q.path || ".", maxDepth: 8, maxEntries: 600, fileGlob: type === "glob" ? query : (q.file_glob || "") });
        if (type === "glob" || type === "fuzzy") {
          const needle = query.toLowerCase();
          const matched = (type === "fuzzy" ? entries.filter((e) => e.virtualPath.toLowerCase().includes(needle)) : entries).slice(0, maxRes);
          return `[#${i + 1} ${type} "${query}" (${matched.length}/${entries.length})]\n${matched.map((e) => e.virtualPath).join("\n") || "(no matches)"}`;
        }
        const matcher = type === "regex" ? compileSafeRegex(query, q.case_sensitive ? "" : "i") : null;
        const needle = q.case_sensitive ? query : query.toLowerCase();
        const hits = [];
        for (const e of entries) {
          if (hits.length >= maxRes) break;
          let cached;
          try { cached = await readFileCached(e.fullPath); } catch { continue; }
          if (cached.size > MAX_SEARCH_BYTES) continue;
          for (let ln = 0; ln < cached.lines.length && hits.length < maxRes; ln += 1) {
            const line = cached.lines[ln];
            const ok = matcher ? matcher.test(line) : (q.case_sensitive ? line.includes(needle) : line.toLowerCase().includes(needle));
            if (ok) hits.push(`${e.virtualPath}:${ln + 1}: ${line.slice(0, MAX_SNIPPET)}`);
          }
        }
        return `[#${i + 1} ${type} "${query}" (${hits.length})]\n${hits.join("\n") || "(no matches)"}`;
      } catch (err) {
        return `[#${i + 1}] error: ${err.message}`;
      }
    }));
    return { text: formatOut(results.join("\n\n")) };
  }

  async function execReadSlices(args, ctx) {
    const reqs = Array.isArray(args?.slices) ? args.slices : Array.isArray(args?.requests) ? args.requests : [];
    const outlines = Array.isArray(args?.outlines) ? args.outlines.slice(0, 40) : [];
    if (!reqs.length && !outlines.length) throw new Error("Provide 'requests'/'slices' and/or 'outlines'");
    const showNums = args?.line_numbers !== false;
    if (stateProvider && reqs.some((it) => String(it?.path || "").startsWith("state/"))) {
      await stateProvider.syncStateTree?.({ account: ctx.account, authMode: ctx.authMode, force: true });
    }
    const mounts = getMounts(ctx.account);
    const sections = [];

    for (const op of outlines) {
      try {
        const r = await resolveMountPath(mounts, op, { mustExist: true });
        const cached = await readFileCached(r.fullPath);
        if (!cached.outline) cached.outline = extractFileOutline(r.virtualPath, cached.text);
        const symLines = cached.outline.symbols.map((s) => `  ${s.kind} ${s.name} [${s.startLine}-${s.endLine}]`);
        sections.push(`${r.virtualPath} (${cached.outline.totalLines} lines):\n${symLines.join("\n") || "  (no symbols)"}`);
      } catch (err) { sections.push(`${op}: error: ${err.message}`); }
    }

    for (const item of reqs.slice(0, 20)) {
      const p = String(item?.path || "").trim();
      if (p.startsWith("harness://state/") && stateProvider) {
        try {
          const st = await stateProvider.read(p, { account: ctx.account, actor: ctx.actor, authMode: ctx.authMode });
          const allLines = st.text.split(/\r?\n/);
          const s = clampInt(item.start_line, 1, 1, Math.max(1, allLines.length));
          const e = clampInt(item.end_line, Math.min(allLines.length, s + 199), s, allLines.length);
          const body = allLines.slice(s - 1, e).map((l, idx) => (showNums ? `${s + idx} | ${l}` : l)).join("\n");
          sections.push(`=== ${p} [ro/state] lines ${s}-${e}/${allLines.length} etag=${st.etag} ===\n${body}`);
        } catch (err) { sections.push(`=== ${p} ===\nerror: ${err.message}`); }
        continue;
      }
      try {
        const r = await resolveMountPath(mounts, p, { mustExist: true });
        const cached = await readFileCached(r.fullPath);
        const total = cached.lines.length;
        const s = clampInt(item.start_line, 1, 1, Math.max(1, total));
        const e = clampInt(item.end_line, Math.min(total, s + 199), s, total);
        const body = cached.lines.slice(s - 1, e).map((l, idx) => (showNums ? `${s + idx} | ${l}` : l)).join("\n");
        sections.push(`=== ${r.virtualPath} [${r.mount.mode}] lines ${s}-${e}/${total} sha256=${cached.sha256.slice(0, 12)} ===\n${body}`);
      } catch (err) { sections.push(`=== ${p} ===\nerror: ${err.message}`); }
    }
    return { text: formatOut(sections.join("\n\n")) };
  }

  async function execApplyEdits(args, ctx) {
    const edits = Array.isArray(args?.edits) ? args.edits.slice(0, 25) : [];
    if (!edits.length) throw new Error("'edits' must be a non-empty array");
    const dryRun = Boolean(args?.dry_run);
    const wantDiff = Boolean(args?.diff);
    const mounts = getMounts(ctx.account);
    const reports = [];
    for (const ed of edits) {
      const action = ed.action || (Array.isArray(ed.hunks) ? "edit" : "write");
      const r = await resolveMountPath(mounts, ed.path, { requireWritable: true });
      checkWriteAllowed(r.virtualPath, config);
      await fileLock.withLock(r.fullPath, async () => {
        let oldContent = null;
        let oldSha = null;
        try {
          const buf = await fs.readFile(r.fullPath);
          oldContent = buf.toString("utf8");
          oldSha = sha256Hex(buf);
        } catch (err) { if (err?.code !== "ENOENT") throw err; }
        if (ed.expected_sha256) {
          const exp = String(ed.expected_sha256).trim().toLowerCase();
          if (!HEX_RE.test(exp) || !oldSha || !oldSha.startsWith(exp)) throw new Error(`SHA-256 mismatch on ${r.virtualPath}`);
        }
        if (action === "create_only" && oldContent !== null) throw new Error(`File already exists: ${r.virtualPath}`);
        let nextContent;
        if (action === "edit") {
          if (oldContent === null) throw new Error(`Cannot edit non-existent file: ${r.virtualPath}`);
          nextContent = applyHunks(oldContent, ed.hunks || []).updatedContent;
        } else {
          nextContent = String(ed.content ?? "");
        }
        let snapId = null;
        if (!dryRun) {
          if (oldContent !== null && snapshots) {
            const snap = await snapshots.capture({ virtualPath: r.virtualPath, fullPath: r.fullPath, actor: ctx.actor, account: ctx.account });
            snapId = snap?.id || null;
          }
          await atomicWriteFile(r.fullPath, nextContent);
          invalidateCaches(r.fullPath);
        }
        const newSha = sha256Hex(Buffer.from(nextContent, "utf8")).slice(0, 12);
        let line = `${dryRun ? "[dry-run] " : ""}${action} ${r.virtualPath} -> sha256=${newSha}${snapId ? ` snap=${snapId}` : ""}`;
        if (wantDiff) line += `\n${createUnifiedDiffPreview(oldContent ?? "", nextContent, r.virtualPath)}`;
        reports.push(line);
      });
    }
    return { text: formatOut(reports.join("\n")) };
  }

  async function execHandoffTask(args, ctx) {
    const action = args?.action;
    if (action === "pull") {
      if (args.task_id) {
        const task = args.claim ? await store.claimTask(args.task_id, { claimed_by: ctx.actor, claim_note: args.claim_note }) : await store.getTask(args.task_id);
        const manifest = await resolveTaskAttachmentManifest(task, getMounts(ctx.account));
        invalidateCaches();
        return { text: formatOut(JSON.stringify({ task, attachments: manifest })) };
      }
      const tasks = await store.listTasks({ status: args.status || "pending", limit: clampInt(args.limit, 10, 1, 50), account: ctx.account });
      return { text: formatOut(JSON.stringify({ count: tasks.length, tasks: tasks.map((t) => ({ id: t.id, status: t.status, priority: t.priority, title: t.title, updated_at: t.updated_at })) })) };
    }
    if (action === "push") {
      const mode = args.mode || "submit";
      if (mode === "propose") {
        const prop = await store.createProposal({ title: args.title, summary: args.summary, suggested_actions: args.suggested_actions, priority: args.priority, tags: args.tags, account: ctx.account, proposed_by: ctx.actor });
        invalidateCaches();
        return { text: formatOut(JSON.stringify({ ok: true, proposal: prop })) };
      }
      if (!args.task_id) throw new Error("'task_id' is required for push checkpoint/submit");
      if (Array.isArray(args.inline_files) && args.inline_files.length) {
        await execApplyEdits({ edits: args.inline_files.map((f) => ({ path: f.path, action: "write", content: f.content })) }, ctx);
      }
      if (mode === "checkpoint") {
        const t = await store.checkpointTask(args.task_id, { summary: args.summary, percent: args.percent, questions: args.questions, status: args.status, actor: ctx.actor });
        invalidateCaches();
        return { text: formatOut(JSON.stringify({ ok: true, task: t })) };
      }
      const existing = await store.getTask(args.task_id);
      const check = verifyDeliverable(args.content || args.summary || "", existing.contract, args.artifacts || []);
      if (!check.ok) return { isError: true, text: `Deliverable contract failed: missing ${check.missing.join(", ")}` };
      const t = await store.submitTaskResult(args.task_id, { summary: args.summary, content: args.content, artifacts: args.artifacts, status: args.status, actor: ctx.actor });
      invalidateCaches();
      return { text: formatOut(JSON.stringify({ ok: true, task: t })) };
    }
    throw new Error("action must be 'pull' or 'push'");
  }

  const handlers = { workspace_brief: execWorkspaceBrief, batch_search: execBatchSearch, read_slices: execReadSlices, apply_edits: execApplyEdits, handoff_task: execHandoffTask };

  return {
    listTools() {
      const specs = config.mcpTools ? BASE_SPECS.filter((t) => config.mcpTools.has(t.name)) : BASE_SPECS;
      return config.schemaCompat === "minimal" ? specs.map((t) => ({ ...t, inputSchema: stripSchemaMinimal(t.inputSchema) })) : specs;
    },
    async callTool(name, args, ctx) {
      const fn = handlers[name];
      if (!fn) throw new Error(`Unknown tool: ${name}`);
      const t0 = Date.now();
      try {
        const out = await fn(args ?? {}, ctx);
        audit?.log?.({ trace_id: ctx.traceId, category: "mcp", action: name, tool: name, status: out.isError ? "error" : "ok", actor: ctx.actor, account: ctx.account, duration_ms: Date.now() - t0 });
        return out;
      } catch (err) {
        audit?.log?.({ trace_id: ctx.traceId, category: "mcp", action: name, tool: name, status: err instanceof PolicyError ? "blocked" : "error", actor: ctx.actor, account: ctx.account, duration_ms: Date.now() - t0, error: err.message });
        return { isError: true, text: `${name} failed: ${err.message}` };
      }
    },
    buildWorkspaceStatus,
    getCacheStats: () => ({ ...cacheStats, cached_files: fileCache.size, cached_briefs: briefCache.size }),
    invalidateCaches,
  };
}
