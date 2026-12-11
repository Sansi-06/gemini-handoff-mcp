import crypto from "node:crypto";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";
import { redactText } from "./redaction.mjs";
import { resolveSandboxedPath, sha256Hex } from "./security.mjs";
import { atomicWriteBuffer, atomicWriteFile } from "./store.mjs";

const MAX_AUDIT_LOG_BYTES = 10 * 1024 * 1024;
const SNAP_ID_RE = /^snap_[0-9]{8}_[0-9]{6}_[a-f0-9]{4,8}$/;

export class PolicyError extends Error {
  constructor(message, code = "policy_blocked") {
    super(message);
    this.name = "PolicyError";
    this.code = code;
  }
}

export class SlidingWindowRateLimiter {
  constructor({ limit = 60, windowMs = 60_000, maxKeys = 2048 } = {}) {
    this.limit = Math.max(0, Number(limit) || 0);
    this.windowMs = Math.max(1000, Number(windowMs) || 60_000);
    this.maxKeys = maxKeys;
    this.buckets = new Map();
  }
  #active(key, now) {
    const cutoff = now - this.windowMs;
    const list = (this.buckets.get(key) || []).filter((ts) => ts > cutoff);
    if (list.length) this.buckets.set(key, list);
    else this.buckets.delete(key);
    return list;
  }
  consume(key) {
    if (this.limit <= 0) return { allowed: true, remaining: Infinity, limit: 0 };
    const now = Date.now();
    const list = this.#active(key, now);
    if (list.length >= this.limit) return { allowed: false, remaining: 0, limit: this.limit };
    list.push(now);
    this.buckets.set(key, list);
    if (this.buckets.size > this.maxKeys) this.buckets.delete(this.buckets.keys().next().value);
    return { allowed: true, remaining: Math.max(0, this.limit - list.length), limit: this.limit };
  }
  peek(key) {
    if (this.limit <= 0) return { remaining: Infinity, limit: 0 };
    const list = this.#active(key, Date.now());
    return { remaining: Math.max(0, this.limit - list.length), limit: this.limit };
  }
}

function sanitizeForAudit(val, depth = 0, { redactionEnabled = true } = {}) {
  if (val === null || val === undefined) return val;
  if (typeof val === "string") {
    const s = redactionEnabled ? redactText(val, true) : val;
    return s.length > 400 ? `${s.slice(0, 400)}...` : s;
  }
  if (typeof val !== "object") return val;
  if (depth >= 3) return "[nested]";
  if (Array.isArray(val)) return val.slice(0, 12).map((x) => sanitizeForAudit(x, depth + 1, { redactionEnabled }));
  const out = {};
  for (const [k, v] of Object.entries(val).slice(0, 20)) {
    out[k] = /token|secret|passphrase|password|key/i.test(k) ? "[REDACTED]" : sanitizeForAudit(v, depth + 1, { redactionEnabled });
  }
  return out;
}

const genSpanId = () => `sp_${crypto.randomBytes(4).toString("hex")}`;
const utcDay = (d = new Date()) => d.toISOString().slice(0, 10);

export class AuditLogger {
  constructor(logFile, { redactionEnabled = true, tracesDir = "", flushIntervalMs = 250 } = {}) {
    this.logFile = logFile ? path.resolve(logFile) : "";
    this._tracesDisabled = tracesDir === false;
    this.tracesDir = this._tracesDisabled ? "" : tracesDir ? path.resolve(tracesDir) : this.logFile ? path.join(path.dirname(this.logFile), "traces") : "";
    if (this.tracesDir) try { fsSync.mkdirSync(this.tracesDir, { recursive: true }); } catch {}
    this.redactionEnabled = Boolean(redactionEnabled);
    this.startedAt = Date.now();
    this._flushMs = Math.max(20, flushIntervalMs);
    this._auditBuf = [];
    this._traceBuf = new Map();
    this._timer = null;
    this._writeQueue = Promise.resolve();
    this._metrics = { total_events: 0, ok: 0, error: 0, blocked: 0, by_action: {} };
  }
  setRedactionEnabled(v) { this.redactionEnabled = Boolean(v); }
  setTracesDir(dir) {
    if (dir === false) { this._tracesDisabled = true; this.tracesDir = ""; return; }
    if (!dir) return;
    this._tracesDisabled = false;
    this.tracesDir = path.resolve(String(dir));
    try { fsSync.mkdirSync(this.tracesDir, { recursive: true }); } catch {}
  }
  getTraceFilePath(date = new Date()) {
    if (!this.tracesDir) return "";
    const day = typeof date === "string" && /^\d{4}-\d{2}-\d{2}$/.test(date) ? date : utcDay(date instanceof Date ? date : new Date());
    return path.join(this.tracesDir, `${day}.jsonl`);
  }
  createSpan({ traceId = "", parentSpanId = null } = {}) {
    return { trace_id: traceId || `tr_${crypto.randomBytes(6).toString("hex")}`, span_id: genSpanId(), parent_span_id: parentSpanId || null };
  }
  log(entry) {
    const opts = { redactionEnabled: this.redactionEnabled };
    const now = new Date();
    const ts = now.toISOString();
    const traceId = entry.trace_id || `tr_${crypto.randomBytes(6).toString("hex")}`;
    const spanId = entry.span_id || genSpanId();
    const tool = entry.tool || entry.action || entry.category || "unknown";
    const account = entry.account || (typeof entry.actor === "string" && entry.actor.includes(":") ? entry.actor.split(":")[1] : "default");
    const safeErr = entry.error ? redactText(String(entry.error), this.redactionEnabled).slice(0, 500) : undefined;
    const safeSum = entry.summary ? redactText(String(entry.summary), this.redactionEnabled).slice(0, 300) : undefined;
    const dur = entry.duration_ms !== undefined ? Math.max(0, Math.round(entry.duration_ms)) : undefined;

    const rec = {
      ts, trace_id: traceId, span_id: spanId, parent_span_id: entry.parent_span_id ?? null,
      category: entry.category, action: entry.action, tool, status: entry.status,
      actor: entry.actor || "unknown", account,
      ...(entry.session_id ? { session_id: entry.session_id } : {}),
      ...(dur !== undefined ? { duration_ms: dur } : {}),
      ...(entry.hook_rule !== undefined ? { hook_rule: entry.hook_rule } : {}),
      ...(entry.approval_id !== undefined ? { approval_id: entry.approval_id } : {}),
      ...(entry.snapshot_id !== undefined ? { snapshot_id: entry.snapshot_id } : {}),
      ...(entry.args !== undefined ? { args: sanitizeForAudit(entry.args, 0, opts) } : {}),
      ...(entry.result !== undefined ? { result: sanitizeForAudit(entry.result, 0, opts) } : {}),
      ...(safeSum ? { summary: safeSum } : {}),
      ...(safeErr ? { error: safeErr } : {}),
    };
    this._metrics.total_events += 1;
    if (rec.status === "ok") this._metrics.ok += 1;
    else if (rec.status === "blocked") this._metrics.blocked += 1;
    else this._metrics.error += 1;
    const bk = `${rec.category}:${rec.action}`;
    const st = (this._metrics.by_action[bk] ||= { calls: 0, ok: 0, error: 0, blocked: 0, total_ms: 0 });
    st.calls += 1;
    if (rec.status === "ok") st.ok += 1; else if (rec.status === "blocked") st.blocked += 1; else st.error += 1;
    if (dur !== undefined) st.total_ms += dur;

    if (!this.logFile && !this.tracesDir) return Promise.resolve();
    if (this.logFile) this._auditBuf.push(`${JSON.stringify(rec)}\n`);
    const tf = this.getTraceFilePath(now);
    if (tf) {
      const tr = { ts, trace_id: traceId, span_id: spanId, parent_span_id: rec.parent_span_id, tool, status: rec.status || "unknown", duration_ms: dur ?? 0, hook_rule: entry.hook_rule ?? null, approval_id: entry.approval_id ?? null, snapshot_id: entry.snapshot_id ?? null, account, ...(safeSum ? { summary: safeSum } : {}), ...(safeErr ? { error: safeErr } : {}) };
      if (!this._traceBuf.has(tf)) this._traceBuf.set(tf, []);
      this._traceBuf.get(tf).push(`${JSON.stringify(tr)}\n`);
    }
    if (!this._timer) {
      this._timer = setTimeout(() => { this._timer = null; this.flush(); }, this._flushMs);
      this._timer.unref?.();
    }
    return Promise.resolve();
  }
  async flush() {
    if (this._timer) { clearTimeout(this._timer); this._timer = null; }
    const auditBatch = this._auditBuf.splice(0);
    const traceEntries = [...this._traceBuf.entries()];
    this._traceBuf.clear();
    if (!auditBatch.length && !traceEntries.length) return this._writeQueue.catch(() => {});
    this._writeQueue = this._writeQueue.catch(() => {}).then(async () => {
      try {
        if (this.logFile && auditBatch.length) {
          await fs.mkdir(path.dirname(this.logFile), { recursive: true });
          try { if ((await fs.stat(this.logFile)).size >= MAX_AUDIT_LOG_BYTES) await fs.rename(this.logFile, `${this.logFile}.1`).catch(() => {}); } catch {}
          await fs.appendFile(this.logFile, auditBatch.join(""), "utf8");
        }
        for (const [tf, lines] of traceEntries) {
          await fs.mkdir(path.dirname(tf), { recursive: true });
          await fs.appendFile(tf, lines.join(""), "utf8");
        }
      } catch (err) {
        if (err?.code !== "ENOENT") throw err;
      }
    });
    return this._writeQueue;
  }
  getMetrics() {
    const by_action = {};
    for (const [k, v] of Object.entries(this._metrics.by_action)) {
      by_action[k] = { calls: v.calls, ok: v.ok, error: v.error, blocked: v.blocked, avg_ms: v.calls ? Math.round(v.total_ms / v.calls) : 0 };
    }
    return { uptime_seconds: Math.floor((Date.now() - this.startedAt) / 1000), total_events: this._metrics.total_events, ok: this._metrics.ok, error: this._metrics.error, blocked: this._metrics.blocked, redaction_enabled: this.redactionEnabled, by_action };
  }
}

export class SnapshotStore {
  constructor(dir, { retentionPerFile = 20 } = {}) {
    this.dir = path.resolve(dir);
    this.retentionPerFile = Math.max(1, Number(retentionPerFile) || 20);
  }
  validateSnapshotId(id) {
    if (typeof id !== "string" || !SNAP_ID_RE.test(id)) throw new Error("Invalid snapshot ID format");
    return id;
  }
  #metaPath(id) { return path.join(this.dir, `${this.validateSnapshotId(id)}.json`); }
  #blobPath(id) { return path.join(this.dir, `${this.validateSnapshotId(id)}.blob`); }
  async capture({ virtualPath, fullPath, actor = "gemini_app", account = "default", reason = "apply_edits" }) {
    let buf;
    try { buf = await fs.readFile(fullPath); } catch (e) { if (e?.code === "ENOENT") return null; throw e; }
    const d = new Date();
    const p = (n) => String(n).padStart(2, "0");
    const id = `snap_${d.getUTCFullYear()}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}_${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}_${crypto.randomBytes(2).toString("hex")}`;
    const meta = { id, virtual_path: virtualPath, full_path: fullPath, sha256: sha256Hex(buf), bytes: buf.length, actor, account, reason, created_at: d.toISOString() };
    await fs.mkdir(this.dir, { recursive: true });
    await atomicWriteBuffer(this.#blobPath(id), buf);
    await atomicWriteFile(this.#metaPath(id), `${JSON.stringify(meta, null, 2)}\n`);
    return meta;
  }
  async list({ limit = 30, pathFilter = "", account = "" } = {}) {
    let entries = [];
    try { entries = await fs.readdir(this.dir, { withFileTypes: true }); } catch (e) { if (e?.code === "ENOENT") return []; throw e; }
    const wantAcc = String(account || "").trim().toLowerCase();
    const out = [];
    for (const e of entries) {
      if (!e.isFile() || !e.name.endsWith(".json")) continue;
      try {
        const m = JSON.parse(await fs.readFile(path.join(this.dir, e.name), "utf8"));
        if (wantAcc && wantAcc !== "all" && String(m.account || "default").toLowerCase() !== wantAcc) continue;
        if (pathFilter && !String(m.virtual_path || "").includes(pathFilter)) continue;
        out.push(m);
      } catch {}
    }
    return out.sort((a, b) => String(b.created_at || "").localeCompare(String(a.created_at || ""))).slice(0, Math.max(1, Math.min(200, Number(limit) || 30)));
  }
  async get(id) {
    const meta = JSON.parse(await fs.readFile(this.#metaPath(id), "utf8"));
    const content = await fs.readFile(this.#blobPath(id));
    return { meta, content };
  }
  async restore(id, targetRoot) {
    const { meta, content } = await this.get(id);
    const dest = targetRoot ? path.resolve(targetRoot, path.basename(meta.virtual_path)) : meta.full_path;
    await atomicWriteBuffer(dest, content);
    return { id: meta.id, restored_to: dest, bytes: content.length, sha256: meta.sha256 };
  }
  async count() {
    try { return (await fs.readdir(this.dir)).filter((n) => n.endsWith(".json")).length; } catch { return 0; }
  }
}

export function checkWriteAllowed(virtualPath, config) {
  if (config?.readOnlyMode) throw new PolicyError("Server is running in READ_ONLY_MODE", "read_only_mode");
  const prefixes = config?.writeAllowedPrefixes || [];
  if (!prefixes.length) return;
  const clean = String(virtualPath || "").replace(/\\/g, "/").replace(/^\/+/, "");
  if (!prefixes.some((p) => clean === p || clean.startsWith(`${p}/`))) {
    throw new PolicyError(`Write path '${clean}' is outside WRITE_ALLOWED_PREFIXES`, "write_prefix_denied");
  }
}

export async function resolveBucketPath(bucket, relPath, config, { account = "default", mustExist = false } = {}) {
  const root = bucket === "files" ? config.filesRoot : bucket === "notes" ? config.notesRoot : bucket === "repos" ? config.reposRoot : null;
  if (!root) throw new Error(`Unknown bucket: ${bucket}`);
  return resolveSandboxedPath(root, relPath, { mustExist });
}

export async function resolveTaskAttachmentManifest(task, mountsMap) {
  const files = Array.isArray(task?.context_files) ? task.context_files : [];
  const manifest = [];
  for (const f of files.slice(0, 20)) {
    const clean = String(f || "").replace(/\\/g, "/").replace(/^\/+/, "");
    const slash = clean.indexOf("/");
    const m = slash > 0 ? mountsMap.get(clean.slice(0, slash)) : null;
    if (!m) { manifest.push({ path: clean, exists: false }); continue; }
    try {
      const r = await resolveSandboxedPath(m.path, clean.slice(slash + 1), { mustExist: true });
      const st = await fs.stat(r.fullPath);
      manifest.push({ path: clean, exists: true, bytes: st.size });
    } catch { manifest.push({ path: clean, exists: false }); }
  }
  return manifest;
}

export function verifyDeliverable(content, contract, artifacts = []) {
  if (!contract) return { ok: true, missing: [] };
  const text = String(content || "");
  const missing = [];
  if (contract.min_chars && text.length < contract.min_chars) missing.push(`min_chars(${text.length}<${contract.min_chars})`);
  for (const sec of contract.required_sections || []) {
    if (!text.toLowerCase().includes(sec.toLowerCase())) missing.push(`section:${sec}`);
  }
  const artSet = new Set((artifacts || []).map(String));
  for (const a of contract.required_artifacts || []) {
    if (!artSet.has(a)) missing.push(`artifact:${a}`);
  }
  if (contract.require_citations && !/https?:\/\/|\[\d+\]/.test(text)) missing.push("citations");
  return { ok: missing.length === 0, missing };
}

export function createUnifiedDiffPreview(oldText, newText, filePath = "file", maxLines = 40) {
  const a = String(oldText ?? "").split(/\r?\n/);
  const b = String(newText ?? "").split(/\r?\n/);
  const out = [`--- a/${filePath}`, `+++ b/${filePath}`];
  const max = Math.max(a.length, b.length);
  for (let i = 0; i < max && out.length < maxLines; i += 1) {
    if (a[i] !== b[i]) {
      if (a[i] !== undefined) out.push(`- ${i + 1}: ${a[i]}`);
      if (b[i] !== undefined) out.push(`+ ${i + 1}: ${b[i]}`);
    }
  }
  return out.join("\n");
}
