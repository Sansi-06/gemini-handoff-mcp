import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { normalizeSlashes } from "./http-utils.mjs";
import { redactText } from "./redaction.mjs";
import { isLikelyBinary, isSensitivePath, resolveSandboxedPath, sha256Hex } from "./security.mjs";
import { AsyncKeyLock, atomicWriteBuffer, atomicWriteFile } from "./store.mjs";

const MAX_AUDIT_LOG_BYTES = 5 * 1024 * 1024;
const SNAPSHOT_ID_RE = /^snap_\d{8}_\d{6}_[a-f0-9]{8}$/;
const SENSITIVE_KEY_RE = /(token|secret|passphrase|password|authorization|code_verifier|api_?key)/i;
const DEFAULT_ADVISORY_SUMMARY_CHARS = 2500;

export class PolicyError extends Error {
  constructor(message, rule = "policy_denied") {
    super(message);
    this.name = "PolicyError";
    this.code = "POLICY_DENIED";
    this.rule = rule;
  }
}

export class SlidingWindowRateLimiter {
  constructor({ maxRequests, windowMs, maxKeys = 2000 }) {
    this.maxRequests = maxRequests;
    this.windowMs = windowMs;
    this.maxKeys = maxKeys;
    this._buckets = new Map();
  }
  #getActive(key, now) {
    const cutoff = now - this.windowMs;
    const existing = this._buckets.get(key);
    if (!existing) return [];
    const active = existing.filter((ts) => ts > cutoff);
    if (active.length === 0) this._buckets.delete(key);
    else if (active.length !== existing.length) this._buckets.set(key, active);
    return active;
  }
  #pruneIfNeeded(now) {
    if (this._buckets.size < this.maxKeys) return;
    const cutoff = now - this.windowMs;
    for (const [key, list] of this._buckets) {
      const active = list.filter((ts) => ts > cutoff);
      if (active.length === 0) this._buckets.delete(key);
      else this._buckets.set(key, active);
    }
  }
  consume(key) {
    if (!this.maxRequests || this.maxRequests <= 0) return { allowed: true, remaining: Infinity, limit: 0, retryAfterMs: 0 };
    const now = Date.now();
    this.#pruneIfNeeded(now);
    const active = this.#getActive(key, now);
    if (active.length >= this.maxRequests) {
      return { allowed: false, remaining: 0, limit: this.maxRequests, retryAfterMs: Math.max(1000, active[0] + this.windowMs - now) };
    }
    active.push(now);
    this._buckets.set(key, active);
    return { allowed: true, remaining: Math.max(0, this.maxRequests - active.length), limit: this.maxRequests, retryAfterMs: 0 };
  }
  peek(key) {
    if (!this.maxRequests || this.maxRequests <= 0) return { remaining: Infinity, limit: 0, used: 0 };
    const active = this.#getActive(key, Date.now());
    return { remaining: Math.max(0, this.maxRequests - active.length), limit: this.maxRequests, used: active.length };
  }
}

export function sanitizeForAudit(value, depth = 0, { redactionEnabled = true } = {}) {
  if (value === null || value === undefined) return value;
  if (depth > 4) return "[max_depth]";
  if (typeof value === "string") {
    const safeStr = redactionEnabled ? redactText(value, true) : value;
    if (safeStr.length > 240) {
      return { _omitted: true, chars: safeStr.length, bytes: Buffer.byteLength(safeStr, "utf8"), sha256_prefix: sha256Hex(safeStr).slice(0, 12), preview: `${safeStr.slice(0, 80)}...` };
    }
    return safeStr;
  }
  if (typeof value === "number" || typeof value === "boolean") return value;
  if (Array.isArray(value)) {
    const sliced = value.slice(0, 20).map((item) => sanitizeForAudit(item, depth + 1, { redactionEnabled }));
    if (value.length > 20) sliced.push(`[+${value.length - 20} more]`);
    return sliced;
  }
  if (typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (redactionEnabled && SENSITIVE_KEY_RE.test(k)) out[k] = "[REDACTED]";
      else out[k] = sanitizeForAudit(v, depth + 1, { redactionEnabled });
    }
    return out;
  }
  return String(value);
}

export class AuditLogger {
  constructor(logFile, { redactionEnabled = true } = {}) {
    this.logFile = logFile ? path.resolve(logFile) : "";
    this.redactionEnabled = Boolean(redactionEnabled);
    this.startedAt = Date.now();
    this._writeQueue = Promise.resolve();
    this._metrics = { total_events: 0, ok: 0, error: 0, blocked: 0, by_action: {} };
  }
  setRedactionEnabled(enabled) { this.redactionEnabled = Boolean(enabled); }
  log(entry) {
    const opts = { redactionEnabled: this.redactionEnabled };
    const safeError = entry.error ? (this.redactionEnabled ? redactText(String(entry.error), true) : String(entry.error)).slice(0, 500) : undefined;
    const record = {
      ts: new Date().toISOString(),
      trace_id: entry.trace_id || crypto.randomBytes(6).toString("hex"),
      category: entry.category, action: entry.action, status: entry.status, actor: entry.actor || "unknown",
      ...(entry.session_id ? { session_id: entry.session_id } : {}),
      ...(entry.duration_ms !== undefined ? { duration_ms: Math.max(0, Math.round(entry.duration_ms)) } : {}),
      ...(entry.args !== undefined ? { args: sanitizeForAudit(entry.args, 0, opts) } : {}),
      ...(entry.result !== undefined ? { result: sanitizeForAudit(entry.result, 0, opts) } : {}),
      ...(safeError ? { error: safeError } : {}),
    };
    this._metrics.total_events += 1;
    if (record.status === "ok") this._metrics.ok += 1;
    else if (record.status === "blocked") this._metrics.blocked += 1;
    else this._metrics.error += 1;
    const bucketKey = `${record.category}:${record.action}`;
    if (!this._metrics.by_action[bucketKey]) this._metrics.by_action[bucketKey] = { calls: 0, ok: 0, error: 0, blocked: 0, total_ms: 0 };
    const stat = this._metrics.by_action[bucketKey];
    stat.calls += 1;
    if (record.status === "ok") stat.ok += 1; else if (record.status === "blocked") stat.blocked += 1; else stat.error += 1;
    if (typeof record.duration_ms === "number") stat.total_ms += record.duration_ms;
    if (!this.logFile) return Promise.resolve();
    const line = `${JSON.stringify(record)}\n`;
    this._writeQueue = this._writeQueue.catch(() => {}).then(async () => {
      await fs.mkdir(path.dirname(this.logFile), { recursive: true });
      try { if ((await fs.stat(this.logFile)).size >= MAX_AUDIT_LOG_BYTES) await fs.rename(this.logFile, `${this.logFile}.1`).catch(() => {}); } catch {}
      await fs.appendFile(this.logFile, line, "utf8");
    });
    return this._writeQueue;
  }
  async flush() { await this._writeQueue.catch(() => {}); }
  getMetrics() {
    const byAction = {};
    for (const [k, v] of Object.entries(this._metrics.by_action)) {
      byAction[k] = { calls: v.calls, ok: v.ok, error: v.error, blocked: v.blocked, avg_ms: v.calls > 0 ? Math.round(v.total_ms / v.calls) : 0 };
    }
    return { uptime_seconds: Math.floor((Date.now() - this.startedAt) / 1000), total_events: this._metrics.total_events, ok: this._metrics.ok, error: this._metrics.error, blocked: this._metrics.blocked, redaction_enabled: this.redactionEnabled, by_action: byAction };
  }
}

function formatSnapTimestamp(date = new Date()) {
  const pad = (n) => String(n).padStart(2, "0");
  return `${date.getUTCFullYear()}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}_${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}`;
}

export class SnapshotStore {
  constructor(snapshotsDir, { retentionPerFile = 20 } = {}) {
    this.snapshotsDir = path.resolve(snapshotsDir);
    this.retentionPerFile = Math.max(0, Math.min(200, Number(retentionPerFile) ?? 20));
    this._lock = new AsyncKeyLock();
  }
  validateSnapshotId(snapshotId) {
    if (typeof snapshotId !== "string" || !SNAPSHOT_ID_RE.test(snapshotId)) throw new Error("Invalid snapshot_id format");
    return snapshotId;
  }
  #metaPath(id) { this.validateSnapshotId(id); return path.join(this.snapshotsDir, `${id}.meta.json`); }
  #blobPath(id) { this.validateSnapshotId(id); return path.join(this.snapshotsDir, `${id}.blob`); }

  async capture({ fullPath, relPath, reason = "overwrite", tool = "apply_edits", actor = "mcp", account = "default", taskId = null, mountName = "files" }) {
    if (this.retentionPerFile === 0) return null;
    const cleanRel = normalizeSlashes(relPath);
    const cleanAccount = String(account || "default").trim().toLowerCase() || "default";
    return this._lock.withLock(`${cleanAccount}:${mountName}:${cleanRel}`, async () => {
      const buf = await fs.readFile(fullPath);
      const now = new Date();
      const id = `snap_${formatSnapTimestamp(now)}_${crypto.randomBytes(4).toString("hex")}`;
      const meta = { id, mount: mountName, rel_path: cleanRel, sha256: sha256Hex(buf), bytes: buf.length, created_at: now.toISOString(), reason, tool, actor, account: cleanAccount, task_id: taskId || null };
      await fs.mkdir(this.snapshotsDir, { recursive: true });
      await atomicWriteBuffer(this.#blobPath(id), buf);
      await atomicWriteFile(this.#metaPath(id), `${JSON.stringify(meta, null, 2)}\n`);
      const entries = await this.list({ path: cleanRel, account: cleanAccount, limit: 500 });
      for (const snap of entries.slice(this.retentionPerFile)) {
        await fs.unlink(this.#metaPath(snap.id)).catch(() => {});
        await fs.unlink(this.#blobPath(snap.id)).catch(() => {});
      }
      return meta;
    });
  }

  async list({ path: filterPath = "", limit = 30, account = "" } = {}) {
    await fs.mkdir(this.snapshotsDir, { recursive: true });
    const dirents = await fs.readdir(this.snapshotsDir, { withFileTypes: true });
    const normalizedFilter = filterPath ? normalizeSlashes(filterPath).replace(/^\/+/, "") : "";
    const normalizedAccount = String(account || "").trim().toLowerCase();
    const results = [];
    for (const entry of dirents) {
      if (!entry.isFile() || !entry.name.endsWith(".meta.json")) continue;
      try {
        const meta = JSON.parse(await fs.readFile(path.join(this.snapshotsDir, entry.name), "utf8"));
        if (normalizedFilter && normalizeSlashes(meta.rel_path) !== normalizedFilter) continue;
        if (normalizedAccount && String(meta.account || "default").toLowerCase() !== normalizedAccount) continue;
        results.push(meta);
      } catch {}
    }
    results.sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));
    return results.slice(0, Math.max(1, Math.min(200, Number(limit) || 30)));
  }

  async get(snapshotId) {
    this.validateSnapshotId(snapshotId);
    let rawMeta;
    try { rawMeta = await fs.readFile(this.#metaPath(snapshotId), "utf8"); }
    catch (err) { if (err?.code === "ENOENT") throw new Error(`Snapshot not found: ${snapshotId}`); throw err; }
    return { meta: JSON.parse(rawMeta), contentBuffer: await fs.readFile(this.#blobPath(snapshotId)) };
  }

  async restore({ snapshotId, filesRoot, config, actor = "mcp", account = "", taskId = null, fileLock = null }) {
    const { meta, contentBuffer } = await this.get(snapshotId);
    const metaAccount = String(meta.account || "default").trim().toLowerCase() || "default";
    const callerAccount = String(account || "").trim().toLowerCase();
    if (callerAccount && metaAccount !== callerAccount) throw new PolicyError(`Snapshot belongs to another account`, "tenant_isolation_denied");
    const relPath = normalizeSlashes(meta.rel_path);
    checkWriteAllowed(relPath, config);
    const exec = async () => {
      const resolved = await resolveSandboxedPath(filesRoot, relPath, { allowRoot: false, mustExist: false });
      let preRestoreBackup = null;
      if (resolved.exists && (await fs.stat(resolved.fullPath)).isFile()) {
        preRestoreBackup = await this.capture({ fullPath: resolved.fullPath, relPath: resolved.relPath, reason: `pre_restore:${snapshotId}`, tool: "restore_file_snapshot", actor, account: metaAccount, taskId, mountName: meta.mount || "files" });
      }
      await atomicWriteBuffer(resolved.fullPath, contentBuffer);
      return { ok: true, restored_path: resolved.relPath, snapshot_id: snapshotId, restored_sha256: sha256Hex(contentBuffer), bytes: contentBuffer.length, pre_restore_backup_id: preRestoreBackup?.id || null };
    };
    return fileLock ? fileLock.withLock(`${metaAccount}:${path.resolve(filesRoot, relPath).toLowerCase()}`, exec) : exec();
  }

  async count({ account = "" } = {}) {
    try {
      if (account) return (await this.list({ account, limit: 200 })).length;
      return (await fs.readdir(this.snapshotsDir, { withFileTypes: true })).filter((d) => d.isFile() && d.name.endsWith(".meta.json")).length;
    } catch { return 0; }
  }
}

export function checkWriteAllowed(relPath, config, { taskContract = null } = {}) {
  if (config?.readOnlyMode) throw new PolicyError("Harness is in READ_ONLY_MODE.", "read_only_mode");
  const normalized = normalizeSlashes(relPath).replace(/^\/+/, "");
  const matches = (prefixes) => prefixes.some((p) => normalized === p || normalized.startsWith(`${p}/`));
  if (Array.isArray(config?.writeAllowedPrefixes) && config.writeAllowedPrefixes.length > 0 && !matches(config.writeAllowedPrefixes)) {
    throw new PolicyError(`Write path '${normalized}' is outside WRITE_ALLOWED_PREFIXES.`, "write_prefix_denied");
  }
  if (Array.isArray(taskContract?.allowed_write_prefixes) && taskContract.allowed_write_prefixes.length > 0 && !matches(taskContract.allowed_write_prefixes)) {
    throw new PolicyError(`Write path '${normalized}' is outside task allowed_write_prefixes.`, "task_write_prefix_denied");
  }
}

export async function resolveBucketPath(rootDir, mounts = {}, relPath = ".", { allowRoot = false, mustExist = false } = {}) {
  if (typeof relPath !== "string") throw new Error("Path must be a string");
  if (relPath.includes("\0")) throw new Error("Invalid null byte in path");
  const normalizedInput = normalizeSlashes(relPath);
  if (normalizedInput.startsWith("/") || /^[a-zA-Z]:/.test(normalizedInput) || path.isAbsolute(relPath)) {
    throw new Error("Absolute paths are not allowed");
  }
  const mountMap = mounts && typeof mounts === "object" ? mounts : {};
  if (Object.keys(mountMap).length > 0) {
    const cleanPosix = path.posix.normalize(normalizedInput || ".");
    if (cleanPosix === ".." || cleanPosix.startsWith("../")) throw new Error("Path traversal forbidden");
    if (cleanPosix !== "." && isSensitivePath(cleanPosix)) throw new Error("Sensitive file blocked");
    if (cleanPosix !== ".") {
      const slashIdx = cleanPosix.indexOf("/");
      const head = slashIdx === -1 ? cleanPosix : cleanPosix.slice(0, slashIdx);
      const tail = slashIdx === -1 ? "" : cleanPosix.slice(slashIdx + 1);
      if (Object.prototype.hasOwnProperty.call(mountMap, head)) {
        const mountRoot = mountMap[head];
        if (!tail && !allowRoot) throw new Error(`Path is a mounted directory: ${head}`);
        const inner = await resolveSandboxedPath(mountRoot, tail || ".", { allowRoot: true, mustExist });
        return { fullPath: inner.fullPath, relPath: inner.relPath === "." ? head : `${head}/${inner.relPath}`, exists: inner.exists, mountAlias: head, mountRoot };
      }
    }
  }
  const local = await resolveSandboxedPath(rootDir, relPath, { allowRoot, mustExist });
  return { ...local, mountAlias: null, mountRoot: path.resolve(rootDir) };
}

export async function resolveTaskAttachmentManifest(attachedFiles = [], config, { filesRoot } = {}) {
  const manifest = [];
  const activeFilesRoot = filesRoot || config.filesRoot;
  const buckets = [
    { name: "files", root: activeFilesRoot, mounts: {} },
    { name: "notes", root: config.notesRoot, mounts: config.noteMounts || {} },
    { name: "repos", root: config.reposRoot, mounts: config.repoMounts || {} },
  ];
  for (const rawRef of attachedFiles) {
    const ref = String(rawRef || "").trim();
    if (!ref) continue;
    let explicitBucket = null, relPath = ref;
    const prefixMatch = ref.match(/^(files|notes|repos):(.+)$/i);
    if (prefixMatch) { explicitBucket = prefixMatch[1].toLowerCase(); relPath = prefixMatch[2].trim(); }
    const candidates = explicitBucket ? buckets.filter((b) => b.name === explicitBucket) : buckets;
    let resolvedInfo = null;
    for (const bucket of candidates) {
      try {
        const res = await resolveBucketPath(bucket.root, bucket.mounts, relPath, { allowRoot: false, mustExist: true });
        const st = await fs.stat(res.fullPath);
        if (!st.isFile()) { resolvedInfo = { ref, path: `${bucket.name}/${res.relPath}`, exists: true, type: "directory" }; break; }
        let lines = null, sha256 = null, binary = false;
        if (st.size <= 5 * 1024 * 1024) {
          const buf = await fs.readFile(res.fullPath);
          binary = isLikelyBinary(buf);
          sha256 = sha256Hex(buf).slice(0, 12);
          if (!binary) lines = buf.length === 0 ? 0 : buf.toString("utf8").split(/\r?\n/).length;
        }
        resolvedInfo = { ref, path: `${bucket.name}/${res.relPath}`, exists: true, type: "file", bytes: st.size, lines, binary, sha256 };
        break;
      } catch {}
    }
    manifest.push(resolvedInfo || { ref, path: `${explicitBucket || "files"}/${relPath}`, exists: false });
  }
  return manifest;
}

function hasMarkdownSection(markdown, sectionName) {
  const needle = String(sectionName).replace(/^#+\s*/, "").replace(/[*_`]/g, "").trim().toLowerCase().replace(/\s+/g, " ");
  if (!needle) return true;
  for (const rawLine of String(markdown).split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    const m = trimmed.match(/^#{1,6}\s+(.+?)\s*#*$/) || trimmed.match(/^\*\*(.+?)\*\*:?$/);
    if (m && m[1].replace(/[*_`]/g, "").trim().toLowerCase().replace(/\s+/g, " ").includes(needle)) return true;
  }
  return false;
}

export async function verifyDeliverable({ task, summary, content, artifacts = [], filesRoot }) {
  const cleanSummary = String(summary ?? "").trim();
  const cleanContent = String(content ?? "");
  const contract = task?.contract || {};
  const checks = [], warnings = [], artifactManifest = [];

  for (const artPathRaw of [...new Set((artifacts || []).map((a) => String(a ?? "").trim()).filter(Boolean))]) {
    const artPath = artPathRaw.replace(/^files\//, "");
    let resolved;
    try { resolved = await resolveSandboxedPath(filesRoot, artPath, { allowRoot: false, mustExist: false }); }
    catch (err) { throw new PolicyError(`Invalid artifact path '${artPath}': ${err.message}`, "invalid_artifact_path"); }
    let exists = false, bytes = 0, sha256 = null;
    if (resolved.exists && (await fs.stat(resolved.fullPath)).isFile()) {
      exists = true;
      const buf = await fs.readFile(resolved.fullPath);
      bytes = buf.length;
      sha256 = sha256Hex(buf);
    }
    artifactManifest.push({ path: resolved.relPath, exists, bytes, sha256 });
    checks.push({ name: `artifact_exists:${resolved.relPath}`, passed: exists, detail: exists ? `Verified (${bytes}B)` : `Missing` });
    if (!exists) warnings.push(`Declared artifact '${resolved.relPath}' not found.`);
  }

  for (const section of Array.isArray(contract.required_sections) ? contract.required_sections : []) {
    const found = hasMarkdownSection(cleanContent, section);
    checks.push({ name: `required_section:${section}`, passed: found, detail: found ? "Found" : "Missing" });
    if (!found) warnings.push(`Missing section '${section}'.`);
  }
  if (contract.max_summary_chars) {
    const ok = cleanSummary.length <= contract.max_summary_chars;
    checks.push({ name: "max_summary_chars", passed: ok, detail: `${cleanSummary.length}/${contract.max_summary_chars}` });
  } else if (cleanSummary.length > DEFAULT_ADVISORY_SUMMARY_CHARS) {
    warnings.push(`Summary is long (${cleanSummary.length} chars).`);
  }
  if (contract.min_content_chars) {
    const ok = cleanContent.length >= contract.min_content_chars;
    checks.push({ name: "min_content_chars", passed: ok, detail: `${cleanContent.length}/${contract.min_content_chars}` });
  }
  const passed = checks.every((c) => c.passed);
  return {
    passed, strict_failed: Boolean(contract.strict_contract) && !passed, verified_at: new Date().toISOString(),
    checks, warnings, artifact_manifest: artifactManifest,
    metrics: { summary_chars: cleanSummary.length, content_chars: cleanContent.length, content_lines: cleanContent ? cleanContent.split(/\r?\n/).length : 0, content_sha256: sha256Hex(cleanContent) },
  };
}

export function createUnifiedDiffPreview(beforeText, afterText, relPath, { maxLines = 30 } = {}) {
  const beforeLines = beforeText.split(/\r?\n/);
  const afterLines = afterText.split(/\r?\n/);
  let start = 0;
  while (start < beforeLines.length && start < afterLines.length && beforeLines[start] === afterLines[start]) start += 1;
  let endBefore = beforeLines.length - 1, endAfter = afterLines.length - 1;
  while (endBefore >= start && endAfter >= start && beforeLines[endBefore] === afterLines[endAfter]) { endBefore -= 1; endAfter -= 1; }
  const out = [`--- a/${relPath}`, `+++ b/${relPath}`];
  const ctxStart = Math.max(0, start - 2), ctxEndBefore = Math.min(beforeLines.length - 1, endBefore + 2), ctxEndAfter = Math.min(afterLines.length - 1, endAfter + 2);
  out.push(`@@ -${ctxStart + 1},${Math.max(0, ctxEndBefore - ctxStart + 1)} +${ctxStart + 1},${Math.max(0, ctxEndAfter - ctxStart + 1)} @@`);
  const body = [];
  for (let i = ctxStart; i < start; i += 1) body.push(` ${beforeLines[i]}`);
  for (let i = start; i <= endBefore; i += 1) body.push(`-${beforeLines[i]}`);
  for (let i = start; i <= endAfter; i += 1) body.push(`+${afterLines[i]}`);
  for (let i = endBefore + 1; i <= ctxEndBefore; i += 1) body.push(` ${beforeLines[i]}`);
  out.push(...(body.length > maxLines ? [...body.slice(0, maxLines), `...[${body.length - maxLines} more diff lines]`] : body));
  return out.join("\n");
}
