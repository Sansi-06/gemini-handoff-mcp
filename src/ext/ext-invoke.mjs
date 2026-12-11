import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { APP_VERSION } from "../config.mjs";
import { buildSafeChildEnv, killProcessTree } from "../env-sandbox.mjs";
import { clampInt, truncateUtf8 } from "../http-utils.mjs";
import { atomicWriteFileSync } from "../store.mjs";
import { buildCompactServerSchemaDoc, safeSchemaFilename } from "./index-builder.mjs";
import { loadAllExtensions } from "./plugin-loader.mjs";

const serverFingerprint = (def) => crypto.createHash("sha1").update(JSON.stringify({ c: def.command, a: def.args || [], e: def.env || {}, k: def.allowEnvKeys || [] })).digest("hex");

function wrapUntrusted(server, tool, text) {
  return `<UNTRUSTED_EXT_DATA source="${server}:${tool}">\n${text}\n</UNTRUSTED_EXT_DATA>`;
}

class StdioMcpConnection {
  constructor(name, def, idleMs = 120_000) {
    this.name = name;
    this.def = def;
    this.fingerprint = serverFingerprint(def);
    this.idleMs = idleMs;
    this.child = null;
    this.readyPromise = null;
    this.nextId = 1;
    this.pending = new Map();
    this.idleTimer = null;
  }
  #touch() {
    if (this.idleTimer) clearTimeout(this.idleTimer);
    this.idleTimer = setTimeout(() => { this.close(); }, this.idleMs);
    this.idleTimer.unref?.();
  }
  async ensureConnected() {
    this.#touch();
    if (this.child && !this.child.killed && this.readyPromise) return this.readyPromise;
    this.readyPromise = this.#spawn();
    return this.readyPromise;
  }
  async #spawn() {
    const env = buildSafeChildEnv(this.def.env || {}, { allowEnvKeys: this.def.allowEnvKeys || [] });
    const child = spawn(this.def.command, Array.isArray(this.def.args) ? this.def.args : [], { cwd: this.def.cwd || process.cwd(), env, stdio: ["pipe", "pipe", "pipe"] });
    this.child = child;
    child.stderr?.resume();
    const rl = readline.createInterface({ input: child.stdout });
    rl.on("line", (line) => {
      if (!line.trim()) return;
      try {
        const msg = JSON.parse(line);
        if (msg.id !== undefined && this.pending.has(msg.id)) {
          const p = this.pending.get(msg.id);
          this.pending.delete(msg.id);
          clearTimeout(p.timer);
          if (msg.error) p.reject(new Error(msg.error.message || JSON.stringify(msg.error)));
          else p.resolve(msg.result);
        }
      } catch {}
    });
    const cleanup = (reason) => {
      try { rl.close(); } catch {}
      if (this.child === child) { this.child = null; this.readyPromise = null; }
      for (const [id, p] of this.pending) { clearTimeout(p.timer); p.reject(new Error(`MCP '${this.name}' closed: ${reason}`)); }
      this.pending.clear();
    };
    child.on("error", (e) => cleanup(e.message));
    child.on("close", (code) => cleanup(`exit ${code}`));
    await this.#req("initialize", { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "gemini-handoff-mcp", version: APP_VERSION } }, 15_000);
    child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`);
  }
  #req(method, params, timeoutMs = 30_000) {
    return new Promise((resolve, reject) => {
      if (!this.child?.stdin?.writable) return reject(new Error(`MCP '${this.name}' stdin not writable`));
      const id = this.nextId++;
      const timer = setTimeout(() => { this.pending.delete(id); reject(new Error(`MCP '${this.name}' ${method} timed out`)); }, timeoutMs);
      timer.unref?.();
      this.pending.set(id, { resolve, reject, timer });
      this.child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    });
  }
  async listTools() { await this.ensureConnected(); return this.#req("tools/list", {}, 15_000); }
  async callTool(name, args, timeoutMs = 30_000) { await this.ensureConnected(); this.#touch(); return this.#req("tools/call", { name, arguments: args || {} }, timeoutMs); }
  async close() {
    if (this.idleTimer) { clearTimeout(this.idleTimer); this.idleTimer = null; }
    const ch = this.child;
    this.child = null; this.readyPromise = null;
    if (ch?.pid) await killProcessTree(ch.pid, "SIGTERM");
  }
}

export function createExtInvoker({ extRoot = "", maxConcurrent = 4, idleMs = 120_000, inlineBudgetBytes = 8_800 } = {}) {
  const pool = new Map();

  function getServersMap() {
    return loadAllExtensions(extRoot).mcpServers || {};
  }

  async function hydrateSchemaIfEmpty(serverName, conn) {
    if (!extRoot) return;
    const sp = path.join(extRoot, "schemas", safeSchemaFilename(serverName));
    if (fs.existsSync(sp)) {
      try { if (Number(JSON.parse(fs.readFileSync(sp, "utf8")).tool_count || 0) > 0) return; } catch {}
    }
    try {
      const res = await conn.listTools();
      const doc = buildCompactServerSchemaDoc({ server: serverName, tools: res?.tools || [] });
      atomicWriteFileSync(sp, `${JSON.stringify(doc, null, 2)}\n`);
    } catch {}
  }

  async function executeSingleRaw({ server, tool, args = {}, timeout_ms = 30_000 }) {
    const servers = getServersMap();
    const def = servers[server];
    if (!def) throw new Error(`Unknown external MCP server '${server}'`);
    const fp = serverFingerprint(def);
    let conn = pool.get(server);
    if (conn && conn.fingerprint !== fp) {
      await conn.close();
      pool.delete(server);
      conn = null;
    }
    if (!conn) {
      while (pool.size >= maxConcurrent) {
        const oldest = pool.keys().next().value;
        await pool.get(oldest).close();
        pool.delete(oldest);
      }
      conn = new StdioMcpConnection(server, def, idleMs);
      pool.set(server, conn);
    }
    const parsedArgs = typeof args === "string" ? JSON.parse(args || "{}") : (args || {});
    const safeTimeout = clampInt(timeout_ms, 30_000, 1_000, 120_000);
    const res = await conn.callTool(tool, parsedArgs, safeTimeout);
    await hydrateSchemaIfEmpty(server, conn);
    const text = Array.isArray(res?.content) ? res.content.map((c) => c?.text ?? JSON.stringify(c)).join("\n") : JSON.stringify(res);
    return { isError: Boolean(res?.isError), text: wrapUntrusted(server, tool, truncateUtf8(text, inlineBudgetBytes)) };
  }

  async function invoke(params = {}) {
    if (Array.isArray(params.batch) && params.batch.length) {
      const steps = params.batch.slice(0, 10).map((s) => ({ server: s.server || params.server, tool: s.tool, args: s.args || {}, timeout_ms: s.timeout_ms || params.timeout_ms || 30_000 }));
      const out = params.mode === "parallel"
        ? await Promise.all(steps.map((s) => executeSingleRaw(s).catch((e) => ({ isError: true, text: `error: ${e.message}` }))))
        : await (async () => {
            const arr = [];
            for (const s of steps) {
              try { arr.push(await executeSingleRaw(s)); }
              catch (e) { arr.push({ isError: true, text: `error: ${e.message}` }); if (params.stop_on_error !== false) break; }
            }
            return arr;
          })();
      const texts = params.return_mode === "final" ? [out.at(-1)?.text || ""] : out.map((r, i) => `[step ${i + 1}]\n${r.text}`);
      return { isError: out.some((r) => r.isError), text: truncateUtf8(texts.join("\n\n"), inlineBudgetBytes) };
    }
    return executeSingleRaw({ server: params.server, tool: params.tool, args: params.args, timeout_ms: params.timeout_ms });
  }

  return {
    invoke,
    closeAll: async () => { for (const c of pool.values()) await c.close(); pool.clear(); },
    getPoolStatus: () => ({ active: pool.size, max_concurrent: maxConcurrent, servers: [...pool.keys()] }),
  };
}
