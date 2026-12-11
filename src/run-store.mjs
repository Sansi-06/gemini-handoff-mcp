import fs from "node:fs/promises";
import path from "node:path";
import { AsyncKeyLock, atomicWriteFile } from "./store.mjs";

const RUN_ID_RE = /^[a-zA-Z0-9_-]{3,80}$/;

export class RunStore {
  constructor(runsDir) { this.dir = path.resolve(runsDir); this.lock = new AsyncKeyLock(); }
  #file(id) { if (!RUN_ID_RE.test(String(id || ""))) throw new Error("Invalid run id"); return path.join(this.dir, `${id}.json`); }
  async get(id) { try { return JSON.parse(await fs.readFile(this.#file(id), "utf8")); } catch (e) { if (e?.code === "ENOENT") return null; throw e; } }
  async upsert(id, patchOrFn) {
    return this.lock.withLock(`run:${id}`, async () => {
      const cur = (await this.get(id)) || { task_id: id, kind: "handoff", status: "running", account: "default", tool_calls: [], permissions: [], started_at: new Date().toISOString() };
      const next = { ...cur, ...(typeof patchOrFn === "function" ? patchOrFn(cur) : patchOrFn), task_id: id, updated_at: new Date().toISOString() };
      next.tool_calls = (next.tool_calls || []).slice(-40);
      next.permissions = (next.permissions || []).slice(-20);
      await atomicWriteFile(this.#file(id), `${JSON.stringify(next, null, 2)}\n`);
      return next;
    });
  }
  async list({ limit = 30, account = "" } = {}) {
    let entries = [];
    try { entries = await fs.readdir(this.dir, { withFileTypes: true }); } catch (e) { if (e?.code === "ENOENT") return []; throw e; }
    const want = String(account || "").trim().toLowerCase();
    const out = [];
    for (const e of entries) {
      if (!e.isFile() || !e.name.endsWith(".json")) continue;
      try { const r = JSON.parse(await fs.readFile(path.join(this.dir, e.name), "utf8")); if (!want || want === "all" || String(r.account || "default").toLowerCase() === want) out.push(r); } catch {}
    }
    return out.sort((a, b) => String(b.started_at || "").localeCompare(String(a.started_at || ""))).slice(0, Math.max(1, Math.min(100, Number(limit) || 30)));
  }
}
