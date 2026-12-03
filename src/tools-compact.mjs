import { execFile } from "node:child_process";
import fs from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";
import { APP_VERSION, resolveTenantFilesRoot } from "./config.mjs";
import { PolicyError, checkWriteAllowed, createUnifiedDiffPreview, resolveTaskAttachmentManifest, verifyDeliverable } from "./harness.mjs";
import { normalizeSlashes } from "./http-utils.mjs";
import { buildEffectiveMounts, resolveMountPath, walkMounts } from "./mounts.mjs";
import { extractFileOutline } from "./outline.mjs";
import { redactText } from "./redaction.mjs";
import { compileSafeRegex, isLikelyBinary, sha256Hex } from "./security.mjs";
import { AsyncKeyLock, atomicWriteFile } from "./store.mjs";

const execFileAsync = promisify(execFile);
const MAX_READ_FILE_BYTES = 5 * 1024 * 1024;
const MAX_SEARCH_FILE_BYTES = 1 * 1024 * 1024;
const MAX_SNIPPET_LINE_CHARS = 240;
const HEX_RE = /^[a-f0-9]{8,64}$/i;
const ALLOWED_GIT_SUBCOMMANDS = new Set(["status", "diff", "log", "branch", "rev-parse", "ls-files", "show"]);

let rgAvailableCache = null;
async function hasRipgrep() {
  if (rgAvailableCache !== null) return rgAvailableCache;
  try { await execFileAsync("rg", ["--version"], { timeout: 1500 }); rgAvailableCache = true; }
  catch { rgAvailableCache = false; }
  return rgAvailableCache;
}

function clampInt(value, fallback, min, max) {
  if (value === undefined || value === null || value === "") return fallback;
  const num = Number(value);
  return Number.isFinite(num) ? Math.max(min, Math.min(max, Math.trunc(num))) : fallback;
}

export function enforceUtf8ByteCap(text, maxBytes, note = "...[truncated to inline budget]") {
  const buf = Buffer.from(String(text ?? ""), "utf8");
  if (buf.length <= maxBytes) return String(text ?? "");
  const suffix = `\n${note}`;
  const targetBytes = Math.max(64, maxBytes - Buffer.byteLength(suffix, "utf8"));
  let cut = buf.subarray(0, targetBytes).toString("utf8").replace(/\uFFFD+$/, "");
  const lastNl = cut.lastIndexOf("\n");
  if (lastNl > cut.length * 0.6) cut = cut.slice(0, lastNl);
  return `${cut}${suffix}`;
}

function stripSchemaForMinimalCompat(schema) {
  if (!schema || typeof schema !== "object") return schema;
  if (Array.isArray(schema)) return schema.map(stripSchemaForMinimalCompat);
  const out = {};
  for (const [k, v] of Object.entries(schema)) {
    if (["additionalProperties", "minimum", "maximum"].includes(k)) continue;
    out[k] = stripSchemaForMinimalCompat(v);
  }
  return out;
}

function assertExpectedSha256(actualSha256, expectedSha256) {
  if (!expectedSha256) return;
  const expected = String(expectedSha256).trim().toLowerCase();
  if (!HEX_RE.test(expected)) throw new Error("expected_sha256 must be an 8-64 char hex string");
  if (!actualSha256) throw new Error(`SHA-256 mismatch: expected '${expected}', file does not exist`);
  if (!actualSha256.toLowerCase().startsWith(expected)) throw new Error(`SHA-256 mismatch: expected '${expected}', actual '${actualSha256.slice(0, 12)}'`);
}

function formatSnippetLine(line, needle = "") {
  if (line.length <= MAX_SNIPPET_LINE_CHARS) return line;
  let pivot = 0;
  if (needle) {
    const idx = line.toLowerCase().indexOf(needle.toLowerCase());
    if (idx !== -1) pivot = Math.max(0, idx - 80);
  }
  const slice = line.slice(pivot, pivot + MAX_SNIPPET_LINE_CHARS);
  return `${pivot > 0 ? "..." : ""}${slice}${pivot + MAX_SNIPPET_LINE_CHARS < line.length ? "..." : ""}`;
}

function detectLineEndingAndBom(rawText) {
  const hasBom = rawText.startsWith("\uFEFF");
  const body = hasBom ? rawText.slice(1) : rawText;
  const crlfCount = (body.match(/\r\n/g) || []).length;
  const lfOnlyCount = (body.match(/(?<!\r)\n/g) || []).length;
  return { hasBom, body, eol: crlfCount > lfOnlyCount ? "\r\n" : "\n" };
}

function applyHunksToContent(rawText, hunks) {
  const { hasBom, body, eol } = detectLineEndingAndBom(rawText);
  let text = body.replace(/\r\n/g, "\n");
  let appliedCount = 0;
  for (let i = 0; i < hunks.length; i += 1) {
    const hunk = hunks[i];
    const oldNorm = String(hunk.old_text ?? "").replace(/\r\n/g, "\n");
    const newNorm = String(hunk.new_text ?? "").replace(/\r\n/g, "\n");
    const replaceAll = Boolean(hunk.replace_all);
    if (!oldNorm) throw new Error(`hunk[${i}]: 'old_text' must be non-empty`);
    if (oldNorm === newNorm) throw new Error(`hunk[${i}]: 'new_text' equals 'old_text'`);
    const positions = [];
    let from = 0;
    while (from <= text.length - oldNorm.length) {
      const idx = text.indexOf(oldNorm, from);
      if (idx === -1) break;
      positions.push(idx);
      from = idx + oldNorm.length;
    }
    if (positions.length === 0) {
      const lines = text.split("\n");
      const firstNeedle = oldNorm.split("\n")[0].trim();
      let hintLine = firstNeedle.length >= 4 ? lines.findIndex((l) => l.includes(firstNeedle.slice(0, 32))) : -1;
      const startHint = hintLine >= 0 ? Math.max(0, hintLine - 2) : Math.max(0, (hunk.start_line || 1) - 3);
      const snippet = lines.slice(startHint, startHint + 6).map((l, idx) => `${startHint + idx + 1} | ${l}`).join("\n");
      throw new Error(`hunk[${i}]: old_text not found.\nNearby lines:\n${snippet}`);
    }
    if (positions.length > 1 && !replaceAll) {
      if (Number.isInteger(hunk.start_line)) {
        const withinDrift = positions.map((pos) => ({ pos, line: text.slice(0, pos).split("\n").length })).filter((s) => Math.abs(s.line - hunk.start_line) <= 50);
        if (withinDrift.length === 1) {
          text = text.slice(0, withinDrift[0].pos) + newNorm + text.slice(withinDrift[0].pos + oldNorm.length);
          appliedCount += 1;
          continue;
        }
      }
      const matchedLines = positions.map((pos) => text.slice(0, pos).split("\n").length);
      throw new Error(`hunk[${i}]: old_text matched ${positions.length} times (lines ${matchedLines.join(", ")})`);
    }
    text = text.split(oldNorm).join(newNorm);
    appliedCount += positions.length;
  }
  const restored = eol === "\r\n" ? text.replace(/\n/g, "\r\n") : text;
  return { updatedContent: (hasBom ? "\uFEFF" : "") + restored, appliedCount };
}

async function runReadOnlyGit(cwd, rawArgs) {
  const args = Array.isArray(rawArgs) ? rawArgs.map(String) : String(rawArgs || "status --short").trim().split(/\s+/).filter(Boolean);
  if (args.length === 0 || !ALLOWED_GIT_SUBCOMMANDS.has(args[0])) {
    throw new Error(`Read-only git query must start with: ${[...ALLOWED_GIT_SUBCOMMANDS].join(", ")}`);
  }
  const { stdout, stderr } = await execFileAsync("git", args, { cwd, timeout: 4000, maxBuffer: 256 * 1024 });
  return (stdout || stderr || "(empty)").trim();
}

async function tryGetGitBrief(dirPath) {
  try {
    await fs.stat(path.join(dirPath, ".git"));
    const { stdout: branch } = await execFileAsync("git", ["rev-parse", "--abbrev-ref", "HEAD"], { cwd: dirPath, timeout: 800 });
    const { stdout: status } = await execFileAsync("git", ["status", "--short"], { cwd: dirPath, timeout: 800 });
    const changed = status.trim() ? status.trim().split(/\r?\n/).length : 0;
    return `${branch.trim()} (${changed} changed)`;
  } catch { return null; }
}

export function createCompactToolRegistry({ store, config, audit, snapshots, getSessionSummary }) {
  const fileLock = new AsyncKeyLock();
  const maxWriteBytes = config.maxWriteBytes || 2 * 1024 * 1024;
  const inlineBudgetBytes = config.inlineBudgetBytes || 8800;
  const briefBudgetBytes = config.briefBudgetBytes || 1536;

  const isAdminCtx = (ctx) => ctx?.authMode === "admin";
  const isTenantIsolated = () => config?.tenantIsolation !== false;
  const getTenantFilesRoot = (ctx) => (isAdminCtx(ctx) || !isTenantIsolated() ? config.filesRoot : resolveTenantFilesRoot(config, ctx?.account || "default"));
  const getMounts = (ctx) => buildEffectiveMounts(config, { filesRoot: getTenantFilesRoot(ctx) });

  function assertTaskAccess(task, ctx) {
    if (isAdminCtx(ctx) || !isTenantIsolated()) return;
    if (String(task?.account || "default").trim().toLowerCase() !== String(ctx?.account || "default").trim().toLowerCase()) {
      throw new PolicyError(`Access denied: task '${task?.id}' belongs to another account`, "tenant_isolation_denied");
    }
  }

  function formatOutput(text, budgetBytes = inlineBudgetBytes) {
    return enforceUtf8ByteCap(redactText(String(text ?? ""), Boolean(config.redactionEnabled)), budgetBytes);
  }

  const readOnlyAnn = (title) => ({ title, readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false });

  async function buildWorkspaceStatus({ includeHostPaths = false, includeAdminMeta = false, account = "", actor = "" } = {}) {
    const scopedFilesRoot = account ? resolveTenantFilesRoot(config, account) : config.filesRoot;
    const mountsMap = buildEffectiveMounts(config, { filesRoot: scopedFilesRoot });
    const [queue, snapshotCount] = await Promise.all([store.getQueueStats({ account }), snapshots ? snapshots.count({ account }) : Promise.resolve(0)]);
    const mounts = [];
    for (const m of mountsMap.values()) {
      let available = false;
      try { available = (await fs.stat(m.path)).isDirectory(); } catch {}
      mounts.push({ name: m.name, mode: m.mode, available, ...(includeHostPaths ? { host_path: m.path } : {}) });
    }
    return {
      service: "gemini-handoff-mcp", version: APP_VERSION, profile: config.mcpProfile || "compact",
      redaction_enabled: Boolean(config.redactionEnabled), inline_budget_bytes: inlineBudgetBytes,
      mounts, queue, snapshots: { stored_count: snapshotCount },
      ...(audit ? { telemetry: audit.getMetrics() } : {}),
      ...(getSessionSummary ? { sessions: getSessionSummary({ includeDetails: includeAdminMeta, actorFilter: includeAdminMeta ? "" : actor }) } : {}),
    };
  }

  const allTools = [
    {
      name: "workspace_brief",
      description: "Return a compact (<=1.5 KB) workspace snapshot in one call: configured mounts (ro/rw), 2-level directory tree, optional git status, redaction state, and active task queue.",
      annotations: readOnlyAnn("Workspace Snapshot & Directory Brief"),
      inputSchema: {
        type: "object",
        properties: {
          subpath: { type: "string", description: "Optional mount or subdirectory path (default: '.')." },
          max_depth: { type: "integer", minimum: 1, maximum: 4, description: "Directory tree depth (default: 2)." },
          file_glob: { type: "string", description: "Optional glob/extension filter." },
          include_git: { type: "boolean", description: "Include git branch/dirty summary (default: true)." },
        },
        additionalProperties: false,
      },
      async execute(args, ctx) {
        const mountsMap = getMounts(ctx);
        const subpath = args?.subpath || ".";
        const maxDepth = clampInt(args?.max_depth, 2, 1, 4);
        const includeGit = args?.include_git === undefined ? true : Boolean(args.include_git);
        const scopedAccount = isAdminCtx(ctx) || !isTenantIsolated() ? "" : ctx?.account || "default";
        const [walkRes, queue] = await Promise.all([
          walkMounts(mountsMap, { subpath, maxDepth, maxEntries: 60, fileGlob: args?.file_glob || "" }),
          store.getQueueStats({ account: scopedAccount }),
        ]);
        const lines = [`# gemini-handoff-mcp v${APP_VERSION} (profile=${config.mcpProfile}, redaction=${config.redactionEnabled ? "on" : "off"}, budget=${inlineBudgetBytes}B)`];
        const mountSummary = [];
        for (const m of mountsMap.values()) {
          const gb = includeGit ? await tryGetGitBrief(m.path) : null;
          mountSummary.push(`${m.name}[${m.mode}${gb ? ` git:${gb}` : ""}]`);
        }
        lines.push(`Mounts: ${mountSummary.join(" | ")}`);
        const q = queue.counts;
        lines.push(`Queue: pending=${q.pending} in_progress=${q.in_progress} needs_input=${q.needs_input} proposed=${q.proposed}`);
        for (const t of queue.active_tasks.slice(0, 5)) lines.push(`  - ${t.id} [${t.status}/${t.priority}] ${t.title}`);
        lines.push(`Tree (${subpath}, depth<=${maxDepth}):`);
        for (const e of walkRes.entries.slice(0, 40)) lines.push(`  ${e.path}`);
        if (walkRes.truncated || walkRes.entries.length > 40) lines.push("  ...[narrow subpath or pass file_glob]");
        return { text: formatOutput(lines.join("\n"), subpath === "." ? briefBudgetBytes : inlineBudgetBytes) };
      },
    },
    {
      name: "batch_search",
      description: "Run up to 20 concurrent text, regex, glob, fuzzy path, or read-only git queries across mounted directories in one call (<=8.8 KB cap).",
      annotations: readOnlyAnn("Batch Search Across Mounts"),
      inputSchema: {
        type: "object",
        properties: {
          queries: {
            type: "array",
            items: {
              type: "object",
              properties: {
                type: { type: "string", enum: ["text", "regex", "glob", "fuzzy", "git"] },
                query: { type: "string" },
                path: { type: "string" },
                file_glob: { type: "string" },
                case_sensitive: { type: "boolean" },
                max_results: { type: "integer", minimum: 1, maximum: 50 },
              },
              required: ["query"],
              additionalProperties: false,
            },
          },
        },
        required: ["queries"],
        additionalProperties: false,
      },
      async execute(args, ctx) {
        const queries = Array.isArray(args?.queries) ? args.queries : [];
        if (queries.length === 0 || queries.length > 20) throw new Error("'queries' must contain 1-20 items");
        const mountsMap = getMounts(ctx);
        const rgOk = await hasRipgrep();

        const runOne = async (q, idx) => {
          const mode = q?.type || "text", rawQuery = String(q?.query ?? "").trim(), scopePath = q?.path || ".", maxResults = clampInt(q?.max_results, 15, 1, 50);
          if (!rawQuery) return `[#${idx + 1}] error: empty query`;
          if (mode === "git") {
            const target = await resolveMountPath(mountsMap, scopePath, { allowRoot: true, mustExist: true });
            if (target.isAllMountsRoot) return `[#${idx + 1} git] error: specify a mount path`;
            return `[#${idx + 1} git ${target.virtualPath}: ${rawQuery}]\n${await runReadOnlyGit(target.fullPath, rawQuery)}`;
          }
          if (mode === "glob" || mode === "fuzzy") {
            const walk = await walkMounts(mountsMap, { subpath: scopePath, maxDepth: 10, maxEntries: 2000, fileGlob: mode === "glob" ? rawQuery : q?.file_glob || "" });
            let files = walk.entries.filter((e) => e.type === "file");
            if (mode === "fuzzy") files = files.filter((f) => f.path.toLowerCase().includes(rawQuery.toLowerCase()));
            const hits = files.slice(0, maxResults).map((f) => f.path);
            return `[#${idx + 1} ${mode} "${rawQuery}" (${hits.length}/${files.length})]\n${hits.join("\n") || "(no matches)"}`;
          }
          const isRegex = mode === "regex", caseSensitive = Boolean(q?.case_sensitive);
          let matcher, literalNeedle = "";
          if (isRegex) { const re = compileSafeRegex(rawQuery, { caseSensitive }); matcher = (line) => re.test(line); }
          else { literalNeedle = rawQuery; const lower = rawQuery.toLowerCase(); matcher = caseSensitive ? (l) => l.includes(rawQuery) : (l) => l.toLowerCase().includes(lower); }
          if (rgOk && scopePath !== ".") {
            try {
              const target = await resolveMountPath(mountsMap, scopePath, { allowRoot: true, mustExist: true });
              if (!target.isAllMountsRoot) {
                const relTarget = path.relative(target.mount.path, target.fullPath) || ".";
                const rgArgs = ["--no-heading", "--with-filename", "--line-number", "--color=never", "--max-filesize", "1M"];
                if (!caseSensitive) rgArgs.push("-i");
                if (!isRegex) rgArgs.push("-F");
                if (q?.file_glob) for (const g of String(q.file_glob).split(/[,|]/).map((s) => s.trim()).filter(Boolean)) rgArgs.push("-g", g.startsWith(".") ? `*${g}` : g);
                rgArgs.push("--", rawQuery, relTarget);
                const { stdout } = await execFileAsync("rg", rgArgs, { cwd: target.mount.path, timeout: 4000, maxBuffer: 512 * 1024 }).catch((err) => (err.code === 1 ? { stdout: "" } : Promise.reject(err)));
                const lines = stdout.split(/\r?\n/).filter(Boolean).slice(0, maxResults).map((l) => {
                  const m = l.match(/^(.*?):(\d+):(.*)$/);
                  if (!m) return `${target.mount.name}/${l}`;
                  const cleanRel = normalizeSlashes(m[1]).replace(/^\.\//, "");
                  return `${target.mount.name}/${cleanRel}:${m[2]}: ${formatSnippetLine(m[3], literalNeedle)}`;
                });
                return `[#${idx + 1} ${mode} "${rawQuery}" (rg, ${lines.length} hits)]\n${lines.join("\n") || "(no matches)"}`;
              }
            } catch {}
          }
          const walk = await walkMounts(mountsMap, { subpath: scopePath, maxDepth: 10, maxEntries: 3000, fileGlob: q?.file_glob || "" });
          const hits = [];
          for (const item of walk.entries) {
            if (item.type !== "file" || hits.length >= maxResults || item.size > MAX_SEARCH_FILE_BYTES) continue;
            let buf; try { buf = await fs.readFile(item.fullPath); } catch { continue; }
            if (isLikelyBinary(buf)) continue;
            const fileLines = buf.toString("utf8").split(/\r?\n/);
            for (let li = 0; li < fileLines.length; li += 1) {
              if (matcher(fileLines[li])) {
                hits.push(`${item.path}:${li + 1}: ${formatSnippetLine(fileLines[li], literalNeedle)}`);
                if (hits.length >= maxResults) break;
              }
            }
          }
          return `[#${idx + 1} ${mode} "${rawQuery}" (${hits.length} hits)]\n${hits.join("\n") || "(no matches)"}`;
        };

        const blocks = await Promise.all(queries.map((q, idx) => runOne(q, idx).catch((err) => `[#${idx + 1}] error: ${err?.message || String(err)}`)));
        return { text: formatOutput(blocks.join("\n\n")) };
      },
    },
    {
      name: "quick_outline",
      description: "Extract compact [startLine-endLine] symbol/heading outlines for up to 40 files in one call.",
      annotations: readOnlyAnn("Quick Multi-File Symbol Outline"),
      inputSchema: {
        type: "object",
        properties: { paths: { type: "array", items: { type: "string" } } },
        required: ["paths"],
        additionalProperties: false,
      },
      async execute(args, ctx) {
        const paths = Array.isArray(args?.paths) ? args.paths : [];
        if (paths.length === 0 || paths.length > 40) throw new Error("'paths' must contain 1-40 items");
        const mountsMap = getMounts(ctx);
        const sections = [];
        for (const p of paths) {
          try {
            const resolved = await resolveMountPath(mountsMap, p, { allowRoot: false, mustExist: true });
            const st = await fs.stat(resolved.fullPath);
            if (!st.isFile()) { sections.push(`${resolved.virtualPath}: (directory)`); continue; }
            if (st.size > MAX_READ_FILE_BYTES) { sections.push(`${resolved.virtualPath}: (too large)`); continue; }
            const buf = await fs.readFile(resolved.fullPath);
            if (isLikelyBinary(buf)) { sections.push(`${resolved.virtualPath}: (binary)`); continue; }
            const { totalLines, symbols } = extractFileOutline(resolved.virtualPath, buf.toString("utf8"));
            sections.push(symbols.length === 0
              ? `${resolved.virtualPath} (${totalLines} lines): (no symbols)`
              : `${resolved.virtualPath} (${totalLines} lines):\n${symbols.map((s) => `  ${s.kind} ${s.name} [${s.startLine}-${s.endLine}]`).join("\n")}`);
          } catch (err) {
            sections.push(`${p}: error (${err?.message || String(err)})`);
          }
        }
        return { text: formatOutput(sections.join("\n\n")) };
      },
    },
    {
      name: "read_slices",
      description: "Batch-read up to 20 file slices across any mount with line numbers and SHA-256 fingerprints, capped to inline byte budget.",
      annotations: readOnlyAnn("Batch Read File Slices"),
      inputSchema: {
        type: "object",
        properties: {
          requests: {
            type: "array",
            items: {
              type: "object",
              properties: { path: { type: "string" }, start_line: { type: "integer", minimum: 1 }, end_line: { type: "integer", minimum: 1 } },
              required: ["path"],
              additionalProperties: false,
            },
          },
          line_numbers: { type: "boolean" },
        },
        required: ["requests"],
        additionalProperties: false,
      },
      async execute(args, ctx) {
        const requests = Array.isArray(args?.requests) ? args.requests : [];
        if (requests.length === 0 || requests.length > 20) throw new Error("'requests' must contain 1-20 items");
        const numbered = args?.line_numbers === undefined ? true : Boolean(args.line_numbers);
        const mountsMap = getMounts(ctx);
        const perSliceBudget = Math.max(400, Math.floor((inlineBudgetBytes - 200) / requests.length));
        const blocks = [];
        for (const req of requests) {
          try {
            const resolved = await resolveMountPath(mountsMap, req?.path, { allowRoot: false, mustExist: true });
            const st = await fs.stat(resolved.fullPath);
            if (!st.isFile()) { blocks.push(`=== ${resolved.virtualPath} ===\nerror: directory`); continue; }
            if (st.size > MAX_READ_FILE_BYTES) { blocks.push(`=== ${resolved.virtualPath} ===\nerror: exceeds 5MB`); continue; }
            const buf = await fs.readFile(resolved.fullPath);
            if (isLikelyBinary(buf)) { blocks.push(`=== ${resolved.virtualPath} ===\nerror: binary`); continue; }
            const digest = sha256Hex(buf).slice(0, 12);
            const allLines = buf.length === 0 ? [] : buf.toString("utf8").split(/\r?\n/);
            const totalLines = allLines.length;
            const startLine = clampInt(req?.start_line, 1, 1, Math.max(1, totalLines));
            const reqEnd = req?.end_line !== undefined ? Math.min(totalLines, clampInt(req.end_line, totalLines, 1, 10_000_000)) : totalLines;
            const outLines = [];
            let usedBytes = 0, actualEnd = startLine - 1, truncated = false;
            for (let ln = startLine; ln <= reqEnd; ln += 1) {
              const formatted = numbered ? `${ln} | ${allLines[ln - 1]}` : allLines[ln - 1];
              const lineBytes = Buffer.byteLength(formatted, "utf8") + 1;
              if (usedBytes + lineBytes > perSliceBudget && outLines.length > 0) { truncated = true; break; }
              outLines.push(formatted); usedBytes += lineBytes; actualEnd = ln;
            }
            const footer = truncated ? `\n...[capped; next_start_line=${actualEnd + 1}]` : actualEnd < totalLines ? `\n...[more lines from ${actualEnd + 1}]` : "";
            blocks.push(`=== ${resolved.virtualPath} [${resolved.mount.mode}] lines ${startLine}-${actualEnd}/${totalLines} sha256=${digest} ===\n${outLines.join("\n")}${footer}`);
          } catch (err) {
            blocks.push(`=== ${req?.path || "(missing)"} ===\nerror: ${err?.message || String(err)}`);
          }
        }
        return { text: formatOutput(blocks.join("\n\n")) };
      },
    },
    {
      name: "apply_edits",
      description: "Atomically apply up to 25 file creations, overwrites, or multi-hunk edits inside writable (rw) mounts with CRLF/BOM preservation and pre-write snapshots.",
      annotations: { title: "Atomic Batch File Edits", readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
      inputSchema: {
        type: "object",
        properties: {
          edits: {
            type: "array",
            items: {
              type: "object",
              properties: {
                path: { type: "string" },
                action: { type: "string", enum: ["edit", "write", "create_only"] },
                content: { type: "string" },
                hunks: {
                  type: "array",
                  items: {
                    type: "object",
                    properties: { old_text: { type: "string" }, new_text: { type: "string" }, start_line: { type: "integer", minimum: 1 }, replace_all: { type: "boolean" } },
                    required: ["old_text", "new_text"],
                    additionalProperties: false,
                  },
                },
                expected_sha256: { type: "string" },
              },
              required: ["path"],
              additionalProperties: false,
            },
          },
          dry_run: { type: "boolean" },
          best_effort: { type: "boolean" },
          diff: { type: "boolean" },
          task_id: { type: "string" },
        },
        required: ["edits"],
        additionalProperties: false,
      },
      async execute(args, ctx) {
        const edits = Array.isArray(args?.edits) ? args.edits : [];
        if (edits.length === 0 || edits.length > 25) throw new Error("'edits' must contain 1-25 items");
        const dryRun = Boolean(args?.dry_run), bestEffort = Boolean(args?.best_effort), includeDiff = Boolean(args?.diff);
        const mountsMap = getMounts(ctx);
        let taskContract = null;
        if (args?.task_id) {
          const task = await store.getTask(args.task_id, { includeResultMarkdown: false });
          assertTaskAccess(task, ctx);
          taskContract = task.contract || null;
        }
        const planned = [], errors = [];
        for (let i = 0; i < edits.length; i += 1) {
          const item = edits[i];
          try {
            const action = item?.action || (Array.isArray(item?.hunks) ? "edit" : "write");
            const resolved = await resolveMountPath(mountsMap, item?.path, { allowRoot: false, mustExist: action === "edit", requireWritable: true });
            checkWriteAllowed(resolved.relPath, config, { taskContract });
            let beforeText = "", beforeSha = null;
            if (resolved.exists) {
              if ((await fs.stat(resolved.fullPath)).isDirectory()) throw new Error(`Cannot modify directory`);
              if (action === "create_only") throw new Error(`File already exists`);
              const buf = await fs.readFile(resolved.fullPath);
              if (isLikelyBinary(buf)) throw new Error(`Cannot edit binary file`);
              beforeSha = sha256Hex(buf); beforeText = buf.toString("utf8");
            }
            assertExpectedSha256(beforeSha, item?.expected_sha256);
            let afterText, replacements = 0;
            if (action === "edit") {
              if (!Array.isArray(item.hunks) || item.hunks.length === 0) throw new Error("edit requires non-empty hunks");
              const res = applyHunksToContent(beforeText, item.hunks);
              afterText = res.updatedContent; replacements = res.appliedCount;
            } else {
              if (typeof item?.content !== "string") throw new Error(`${action} requires string content`);
              afterText = item.content;
            }
            const afterBytes = Buffer.byteLength(afterText, "utf8");
            if (afterBytes > maxWriteBytes) throw new Error(`Exceeds MAX_WRITE_BYTES (${maxWriteBytes}B)`);
            planned.push({ resolved, action, beforeText, beforeSha, afterText, afterSha: sha256Hex(afterText), afterBytes, replacements });
          } catch (err) {
            errors.push({ index: i, path: item?.path, error: err?.message || String(err) });
          }
        }
        if (errors.length > 0 && !bestEffort) {
          throw new Error(`Atomic validation failed (0 files modified):\n${errors.map((e) => `- [${e.index}] ${e.path}: ${e.error}`).join("\n")}`);
        }
        const receipts = [];
        for (const p of planned) {
          if (dryRun) {
            receipts.push({ path: p.resolved.virtualPath, action: p.action, dry_run: true, bytes: p.afterBytes, sha256: p.afterSha.slice(0, 12), ...(includeDiff ? { diff: createUnifiedDiffPreview(p.beforeText, p.afterText, p.resolved.virtualPath) } : {}) });
            continue;
          }
          const lockKey = `${ctx.account}:${path.resolve(p.resolved.fullPath).toLowerCase()}`;
          receipts.push(await fileLock.withLock(lockKey, async () => {
            let backupId = null;
            if (p.resolved.exists && snapshots) {
              const snap = await snapshots.capture({ fullPath: p.resolved.fullPath, relPath: p.resolved.relPath, mountName: p.resolved.mount.name, reason: `apply_edits:${p.action}`, tool: "apply_edits", actor: ctx.actor, account: ctx.account, taskId: args?.task_id || null });
              backupId = snap?.id || null;
            }
            if (p.action === "create_only") { await fs.mkdir(path.dirname(p.resolved.fullPath), { recursive: true }); await fs.writeFile(p.resolved.fullPath, p.afterText, { encoding: "utf8", flag: "wx" }); }
            else { await atomicWriteFile(p.resolved.fullPath, p.afterText); }
            return { path: p.resolved.virtualPath, action: p.action, bytes: p.afterBytes, sha256: p.afterSha.slice(0, 12), ...(p.replacements ? { replacements: p.replacements } : {}), ...(backupId ? { backup_id: backupId } : {}), ...(includeDiff ? { diff: createUnifiedDiffPreview(p.beforeText, p.afterText, p.resolved.virtualPath) } : {}) };
          }));
        }
        return { text: formatOutput(JSON.stringify({ ok: errors.length === 0, dry_run: dryRun, committed: receipts, ...(errors.length > 0 ? { failed: errors } : {}) }, null, 2)) };
      },
    },
    {
      name: "handoff_task",
      description: "Intent-level task handoff: action='pull' lists/fetches/claims tasks with attachment manifests; action='push' proposes, checkpoints, or submits completed results with optional inline file writes.",
      annotations: { title: "Pull or Push Handoff Task", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
      inputSchema: {
        type: "object",
        properties: {
          action: { type: "string", enum: ["pull", "push"] },
          task_id: { type: "string" },
          status: { type: "string", enum: ["pending", "in_progress", "needs_input", "proposed", "completed", "failed", "archived", "all"] },
          claim: { type: "boolean" },
          claim_note: { type: "string" },
          mode: { type: "string", enum: ["submit", "checkpoint", "propose"] },
          title: { type: "string" },
          summary: { type: "string" },
          content: { type: "string" },
          suggested_actions: { type: "string" },
          artifacts: { type: "array", items: { type: "string" } },
          inline_files: { type: "array", items: { type: "object", properties: { path: { type: "string" }, content: { type: "string" } }, required: ["path", "content"], additionalProperties: false } },
          percent: { type: "integer", minimum: 0, maximum: 100 },
          questions: { type: "array", items: { type: "string" } },
          tags: { type: "array", items: { type: "string" } },
          priority: { type: "string", enum: ["low", "normal", "high"] },
          limit: { type: "integer", minimum: 1, maximum: 50 },
        },
        required: ["action"],
        additionalProperties: false,
      },
      async execute(args, ctx) {
        const action = args?.action;
        const scopedAccount = isAdminCtx(ctx) || !isTenantIsolated() ? "" : ctx?.account || "default";
        if (action === "pull") {
          let taskId = String(args?.task_id || "").trim();
          if (!taskId) {
            const tasks = await store.listTasks({ status: args?.status || "pending", account: scopedAccount, limit: clampInt(args?.limit, 15, 1, 50) });
            if (args?.claim && tasks.length > 0) taskId = tasks[0].id;
            else return { text: formatOutput(JSON.stringify({ count: tasks.length, tasks }, null, 2)) };
          }
          let task = await store.getTask(taskId, { includeResultMarkdown: true });
          assertTaskAccess(task, ctx);
          if (args?.claim && task.status !== "completed" && task.status !== "archived") {
            await store.claimTask(taskId, args?.claim_note || "", { actor: ctx.actor });
            task = await store.getTask(taskId, { includeResultMarkdown: true });
          }
          const attachmentManifest = await resolveTaskAttachmentManifest(task.attached_files, config, { filesRoot: getTenantFilesRoot(ctx) });
          return { text: formatOutput(JSON.stringify({ ...task, attachment_manifest: attachmentManifest }, null, 2)) };
        }
        if (action === "push") {
          const mode = args?.mode || (args?.task_id ? "submit" : "propose");
          const filesRoot = getTenantFilesRoot(ctx);
          const writtenArtifacts = [];
          if (Array.isArray(args?.inline_files) && args.inline_files.length > 0) {
            const mountsMap = getMounts(ctx);
            for (const f of args.inline_files) {
              const targetPath = f.path.includes("/") && mountsMap.has(f.path.split("/")[0]) ? f.path : `files/${f.path}`;
              const resolved = await resolveMountPath(mountsMap, targetPath, { allowRoot: false, mustExist: false, requireWritable: true });
              checkWriteAllowed(resolved.relPath, config);
              await atomicWriteFile(resolved.fullPath, String(f.content ?? ""));
              writtenArtifacts.push(resolved.relPath);
            }
          }
          const mergedArtifacts = [...new Set([...(args?.artifacts || []), ...writtenArtifacts])];
          if (mode === "propose") {
            const account = ctx?.account || "default";
            const res = await store.createProposal({ title: args?.title, summary: args?.summary, plan_markdown: args?.content, suggested_actions: args?.suggested_actions, attached_files: mergedArtifacts, tags: args?.tags, priority: args?.priority, account }, { actor: ctx?.actor || `gemini_app:${account}`, account });
            return { text: formatOutput(JSON.stringify({ ok: true, mode: "propose", id: res.id, status: res.status, title: res.title, artifacts: mergedArtifacts, next_handoff_prompt: `node cli/handoff-cli.mjs pull ${res.id}` }, null, 2)) };
          }
          const taskId = String(args?.task_id || "").trim();
          if (!taskId) throw new Error(`push mode='${mode}' requires 'task_id'`);
          const existing = await store.getTask(taskId, { includeResultMarkdown: false });
          assertTaskAccess(existing, ctx);
          if (mode === "checkpoint") {
            const { task, checkpoint } = await store.checkpointTask(taskId, { note: args?.summary || "progress update", status: ["in_progress", "needs_input", "failed"].includes(args?.status) ? args.status : "in_progress", percent: args?.percent, questions: args?.questions, partial_artifacts: mergedArtifacts, actor: ctx.actor });
            return { text: formatOutput(JSON.stringify({ ok: true, mode: "checkpoint", id: task.id, status: task.status, checkpoint }, null, 2)) };
          }
          const verification = await verifyDeliverable({ task: existing, summary: args?.summary, content: args?.content, artifacts: mergedArtifacts, filesRoot, config });
          if (verification.strict_failed) throw new PolicyError(`Task ${existing.id} failed strict_contract`, "strict_contract_failed");
          const res = await store.submitTaskResult(taskId, { summary: args?.summary, content: args?.content, artifacts: mergedArtifacts, artifact_manifest: verification.artifact_manifest, verification: { passed: verification.passed, verified_at: verification.verified_at, checks: verification.checks, warnings: verification.warnings }, actor: ctx.actor });
          return { text: formatOutput(JSON.stringify({ ok: true, mode: "submit", id: res.id, status: res.status, result_bytes: res.result_bytes, artifacts: res.result_artifacts, verification: res.verification, next_handoff_prompt: `node cli/handoff-cli.mjs pull ${res.id}` }, null, 2)) };
        }
        throw new Error(`Unsupported action '${action}'`);
      },
    },
  ];

  let activeTools = allTools;
  if (config.mcpProfile === "minimal") activeTools = allTools.filter((t) => t.name !== "handoff_task");
  if (Array.isArray(config.mcpTools) && config.mcpTools.length > 0) {
    const allow = new Set(config.mcpTools);
    activeTools = activeTools.filter((t) => allow.has(t.name));
  }
  const byName = new Map(activeTools.map((t) => [t.name, t]));

  return {
    fileLock,
    buildWorkspaceStatus,
    listTools() {
      return activeTools.map(({ execute, inputSchema, ...rest }) => ({
        ...rest,
        inputSchema: config.schemaCompat === "minimal" ? stripSchemaForMinimalCompat(inputSchema) : inputSchema,
      }));
    },
    async callTool(name, args, context = {}) {
      const startMs = Date.now();
      const ctx = { actor: context.actor || "mcp", account: context.account || "default", authMode: context.authMode || "oauth", sessionId: context.sessionId || null, traceId: context.traceId || null };
      const tool = byName.get(name);
      if (!tool) {
        audit?.log({ category: "mcp_tool", action: name, status: "error", actor: ctx.actor, session_id: ctx.sessionId, trace_id: ctx.traceId, duration_ms: Date.now() - startMs, args, error: `Unknown tool: ${name}` });
        return { isError: true, text: `Unknown tool: ${name}` };
      }
      try {
        const result = await tool.execute(args ?? {}, ctx);
        audit?.log({ category: "mcp_tool", action: name, status: "ok", actor: ctx.actor, session_id: ctx.sessionId, trace_id: ctx.traceId, duration_ms: Date.now() - startMs, args, result: { chars: result?.text?.length ?? 0 } });
        return result;
      } catch (err) {
        const isPolicy = err instanceof PolicyError;
        const msg = redactText(err?.message || String(err), Boolean(config.redactionEnabled));
        audit?.log({ category: "mcp_tool", action: name, status: isPolicy ? "blocked" : "error", actor: ctx.actor, session_id: ctx.sessionId, trace_id: ctx.traceId, duration_ms: Date.now() - startMs, args, error: msg });
        return { isError: true, text: `${isPolicy ? "Policy blocked" : "Tool error"} (${name}): ${msg}` };
      }
    },
  };
}
