import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { AsyncKeyLock, atomicWriteFile } from "./store.mjs";

const THREAD_ID_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;

export function normalizeThreadId(raw, fallback = "thread") {
  const s = String(raw || "").trim();
  if (s && THREAD_ID_RE.test(s)) return s;
  const slug = String(fallback).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 24) || "thread";
  return `${slug}-${crypto.randomBytes(3).toString("hex")}`;
}

export class ThreadStore {
  constructor(filePath) { this.filePath = path.resolve(filePath); this.lock = new AsyncKeyLock(); }
  async #load() { try { const d = JSON.parse(await fs.readFile(this.filePath, "utf8")); return d && typeof d === "object" && !Array.isArray(d) ? d : {}; } catch (e) { if (e?.code === "ENOENT") return {}; throw e; } }
  async get(id) { return id ? (await this.#load())[id] || null : null; }
  async list({ account = "", limit = 30 } = {}) {
    const want = String(account || "").trim().toLowerCase();
    return Object.values(await this.#load()).filter((t) => !want || want === "all" || String(t.account || "default").toLowerCase() === want).sort((a, b) => String(b.updated_at || "").localeCompare(String(a.updated_at || ""))).slice(0, limit);
  }
  async upsert(id, updater) {
    return this.lock.withLock("threads", async () => {
      const all = await this.#load();
      const now = new Date().toISOString();
      const cur = all[id] || { thread_id: id, account: "default", driver: null, session_id: null, turn_count: 0, last_summary: "", created_at: now, updated_at: now };
      all[id] = { ...cur, ...(typeof updater === "function" ? updater(cur) : updater), thread_id: id, updated_at: now };
      await atomicWriteFile(this.filePath, `${JSON.stringify(all, null, 2)}\n`);
      return all[id];
    });
  }
}
