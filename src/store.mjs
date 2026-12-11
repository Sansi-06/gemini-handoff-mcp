import crypto from "node:crypto";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";

const TASK_ID_RE = /^task_[0-9]{8}_[0-9]{6}_[a-f0-9]{4,8}$/;
const VALID_STATUSES = new Set(["proposed", "pending", "in_progress", "needs_input", "completed", "failed", "archived"]);
const VALID_PRIORITIES = new Set(["low", "normal", "high"]);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export class AsyncKeyLock {
  constructor() { this.chains = new Map(); }
  async withLock(key, fn) {
    const prev = this.chains.get(key) || Promise.resolve();
    let release;
    const gate = new Promise((r) => { release = r; });
    const tail = prev.catch(() => {}).then(() => gate);
    this.chains.set(key, tail);
    await prev.catch(() => {});
    try { return await fn(); }
    finally {
      release();
      if (this.chains.get(key) === tail) this.chains.delete(key);
    }
  }
}

export async function atomicWriteBuffer(targetPath, buffer) {
  await fs.mkdir(path.dirname(targetPath), { recursive: true });
  const tmp = `${targetPath}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`;
  await fs.writeFile(tmp, buffer);
  for (let i = 0; i < 6; i += 1) {
    try { await fs.rename(tmp, targetPath); return; }
    catch (err) {
      if ((err.code === "EPERM" || err.code === "EACCES" || err.code === "EBUSY") && i < 5) {
        await sleep(30 * (i + 1));
        continue;
      }
      await fs.unlink(tmp).catch(() => {});
      throw err;
    }
  }
}

export const atomicWriteFile = (targetPath, content) =>
  atomicWriteBuffer(targetPath, Buffer.from(String(content), "utf8"));

export function atomicWriteFileSync(targetPath, content) {
  fsSync.mkdirSync(path.dirname(targetPath), { recursive: true });
  const tmp = `${targetPath}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`;
  fsSync.writeFileSync(tmp, Buffer.from(String(content), "utf8"));
  try { fsSync.renameSync(tmp, targetPath); }
  catch (err) {
    try { fsSync.unlinkSync(tmp); } catch {}
    throw err;
  }
}

function formatTimestampId(date = new Date()) {
  const p = (n) => String(n).padStart(2, "0");
  return `task_${date.getUTCFullYear()}${p(date.getUTCMonth() + 1)}${p(date.getUTCDate())}_${p(date.getUTCHours())}${p(date.getUTCMinutes())}${p(date.getUTCSeconds())}_${crypto.randomBytes(2).toString("hex")}`;
}

function normalizeTaskContract(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const list = (v) => (Array.isArray(v) ? v.map((x) => String(x || "").trim()).filter(Boolean).slice(0, 20) : []);
  const out = {
    required_sections: list(raw.required_sections),
    required_artifacts: list(raw.required_artifacts),
    min_chars: Number.isFinite(Number(raw.min_chars)) ? Math.max(0, Math.trunc(Number(raw.min_chars))) : 0,
    require_citations: Boolean(raw.require_citations),
  };
  return out.required_sections.length || out.required_artifacts.length || out.min_chars || out.require_citations ? out : null;
}

const isTaskLeaseStale = (m, now = Date.now()) =>
  m?.status === "in_progress" && Boolean(m.lease_expires_at && Date.parse(m.lease_expires_at) < now);

function appendTaskEvent(meta, type, detail = {}) {
  const ev = Array.isArray(meta.events) ? meta.events : [];
  ev.push({ at: new Date().toISOString(), type, ...detail });
  meta.events = ev.slice(-40);
}

const cleanOpt = (v, max = 200) => {
  const s = String(v ?? "").trim();
  return s ? s.slice(0, max) : "";
};

export class TaskStore {
  constructor(tasksDir) {
    this.tasksDir = path.resolve(tasksDir);
    this.lock = new AsyncKeyLock();
  }
  validateTaskId(id) {
    if (typeof id !== "string" || !TASK_ID_RE.test(id)) throw new Error("Invalid task ID format");
    return id;
  }
  #metaPath(id) { return path.join(this.tasksDir, `${this.validateTaskId(id)}.json`); }
  #resultPath(id) { return path.join(this.tasksDir, `${this.validateTaskId(id)}.result.md`); }

  async #readMeta(id) {
    try { return JSON.parse(await fs.readFile(this.#metaPath(id), "utf8")); }
    catch (err) {
      if (err?.code === "ENOENT") throw new Error(`Task not found: ${id}`);
      throw err;
    }
  }
  async #writeMeta(meta) { await atomicWriteFile(this.#metaPath(meta.id), `${JSON.stringify(meta, null, 2)}\n`); }

  async createTask({ title, prompt, context_files = [], priority = "normal", tags = [], account = "default", created_by = "cli", contract = null, thread_id = "", target_node = "" }) {
    if (!title?.trim()) throw new Error("Task 'title' is required");
    if (!prompt?.trim()) throw new Error("Task 'prompt' is required");
    const id = formatTimestampId();
    const now = new Date().toISOString();
    const meta = {
      id, title: title.trim(), prompt: prompt.trim(),
      context_files: Array.isArray(context_files) ? context_files.map(String).filter(Boolean) : [],
      priority: VALID_PRIORITIES.has(priority) ? priority : "normal",
      tags: Array.isArray(tags) ? tags.map(String).filter(Boolean) : [],
      account: cleanOpt(account, 64) || "default",
      thread_id: cleanOpt(thread_id, 64) || null,
      target_node: cleanOpt(target_node, 64) || null,
      contract: normalizeTaskContract(contract),
      status: "pending", created_by, created_at: now, updated_at: now,
      claimed_by: null, claimed_at: null, lease_expires_at: null,
      completed_at: null, summary: "", artifacts: [], checkpoints: [], events: [],
    };
    appendTaskEvent(meta, "created", { by: created_by });
    await this.#writeMeta(meta);
    return meta;
  }

  async createProposal({ title, summary = "", suggested_actions = "", priority = "normal", tags = [], account = "default", proposed_by = "gemini_app" }) {
    if (!title?.trim()) throw new Error("Proposal 'title' is required");
    const id = formatTimestampId();
    const now = new Date().toISOString();
    const meta = {
      id, title: title.trim(), prompt: String(suggested_actions || summary || title).trim(),
      context_files: [], priority: VALID_PRIORITIES.has(priority) ? priority : "normal",
      tags: Array.isArray(tags) ? tags.map(String).filter(Boolean) : [],
      account: cleanOpt(account, 64) || "default",
      status: "proposed", created_by: proposed_by, created_at: now, updated_at: now,
      summary: String(summary || "").trim(), suggested_actions: String(suggested_actions || "").trim(),
      artifacts: [], checkpoints: [], events: [],
    };
    appendTaskEvent(meta, "proposed", { by: proposed_by });
    await this.#writeMeta(meta);
    return meta;
  }

  async listTasks({ status = "all", limit = 50, account = "" } = {}) {
    let entries = [];
    try { entries = await fs.readdir(this.tasksDir, { withFileTypes: true }); }
    catch (err) { if (err?.code === "ENOENT") return []; throw err; }
    const wantAcc = cleanOpt(account, 64).toLowerCase();
    const tasks = [];
    const now = Date.now();
    for (const e of entries) {
      if (!e.isFile() || !e.name.endsWith(".json")) continue;
      try {
        const m = JSON.parse(await fs.readFile(path.join(this.tasksDir, e.name), "utf8"));
        if (wantAcc && wantAcc !== "all" && String(m.account || "default").toLowerCase() !== wantAcc) continue;
        if (status !== "all" && m.status !== status) continue;
        tasks.push({ ...m, lease_stale: isTaskLeaseStale(m, now) });
      } catch {}
    }
    tasks.sort((a, b) => String(b.updated_at || b.created_at || "").localeCompare(String(a.updated_at || a.created_at || "")));
    return tasks.slice(0, Math.max(1, Math.min(200, Number(limit) || 50)));
  }

  async getQueueStats(account = "") {
    const tasks = await this.listTasks({ status: "all", limit: 200, account });
    const counts = { proposed: 0, pending: 0, in_progress: 0, needs_input: 0, completed: 0, failed: 0, archived: 0 };
    for (const t of tasks) if (counts[t.status] !== undefined) counts[t.status] += 1;
    return { total: tasks.length, ...counts };
  }

  async getTask(id) {
    const meta = await this.#readMeta(id);
    let result_content = null;
    try { result_content = await fs.readFile(this.#resultPath(id), "utf8"); } catch {}
    return { ...meta, lease_stale: isTaskLeaseStale(meta), result_content };
  }

  async claimTask(id, { claimed_by = "gemini_app", claim_note = "", lease_ms = 30 * 60 * 1000 } = {}) {
    return this.lock.withLock(this.validateTaskId(id), async () => {
      const meta = await this.#readMeta(id);
      if (meta.status === "completed" || meta.status === "archived") throw new Error(`Cannot claim task in '${meta.status}' status`);
      const now = new Date();
      meta.status = "in_progress";
      meta.claimed_by = claimed_by;
      meta.claimed_at = now.toISOString();
      meta.lease_expires_at = new Date(now.getTime() + Math.max(60_000, Number(lease_ms) || 1_800_000)).toISOString();
      if (claim_note) meta.claim_note = String(claim_note).slice(0, 500);
      meta.updated_at = now.toISOString();
      appendTaskEvent(meta, "claimed", { by: claimed_by });
      await this.#writeMeta(meta);
      return meta;
    });
  }

  async checkpointTask(id, { summary = "", percent = null, questions = [], status = null, actor = "gemini_app" } = {}) {
    return this.lock.withLock(this.validateTaskId(id), async () => {
      const meta = await this.#readMeta(id);
      const now = new Date().toISOString();
      const nextStatus = status && VALID_STATUSES.has(status) ? status : (Array.isArray(questions) && questions.length ? "needs_input" : "in_progress");
      meta.status = nextStatus;
      if (summary) meta.summary = String(summary).slice(0, 2000);
      const cp = { at: now, actor, summary: String(summary || "").slice(0, 1000), ...(Number.isFinite(Number(percent)) ? { percent: Math.max(0, Math.min(100, Number(percent))) } : {}), ...(Array.isArray(questions) && questions.length ? { questions: questions.map(String) } : {}) };
      meta.checkpoints = [...(meta.checkpoints || []), cp].slice(-30);
      meta.updated_at = now;
      appendTaskEvent(meta, "checkpoint", { by: actor, status: nextStatus });
      await this.#writeMeta(meta);
      return meta;
    });
  }

  async submitTaskResult(id, { summary = "", content = "", artifacts = [], status = "completed", actor = "gemini_app" } = {}) {
    return this.lock.withLock(this.validateTaskId(id), async () => {
      const meta = await this.#readMeta(id);
      const now = new Date().toISOString();
      meta.status = status === "failed" ? "failed" : "completed";
      meta.summary = String(summary || "").trim();
      meta.artifacts = Array.isArray(artifacts) ? artifacts.map(String).filter(Boolean) : [];
      meta.completed_at = now;
      meta.updated_at = now;
      appendTaskEvent(meta, "submitted", { by: actor, status: meta.status });
      if (content) await atomicWriteFile(this.#resultPath(id), String(content));
      await this.#writeMeta(meta);
      return meta;
    });
  }

  async reopenTask(id, { actor = "admin" } = {}) {
    return this.lock.withLock(this.validateTaskId(id), async () => {
      const meta = await this.#readMeta(id);
      meta.status = "pending";
      meta.claimed_by = null;
      meta.lease_expires_at = null;
      meta.updated_at = new Date().toISOString();
      appendTaskEvent(meta, "reopened", { by: actor });
      await this.#writeMeta(meta);
      return meta;
    });
  }

  async archiveTask(id, { actor = "admin" } = {}) {
    return this.lock.withLock(this.validateTaskId(id), async () => {
      const meta = await this.#readMeta(id);
      meta.status = "archived";
      meta.updated_at = new Date().toISOString();
      appendTaskEvent(meta, "archived", { by: actor });
      await this.#writeMeta(meta);
      return meta;
    });
  }
}
