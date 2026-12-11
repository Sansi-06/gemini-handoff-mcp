import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { atomicWriteFileSync } from "../store.mjs";
import { loadAllExtensions } from "./plugin-loader.mjs";

export const safeSchemaFilename = (serverName) => `${String(serverName || "srv").replace(/[^a-zA-Z0-9._-]/g, "_")}.json`;

function shorten(s, max = 140) {
  const clean = String(s || "").replace(/\s+/g, " ").trim();
  return clean.length > max ? `${clean.slice(0, max - 1)}…` : clean;
}

export function buildCompactServerSchemaDoc({ server, tools = [] }) {
  const active = (Array.isArray(tools) ? tools : []).filter((t) => !/^DEPRECATED\b/i.test(String(t?.description || "").trim()));
  return {
    server,
    updated_at: new Date().toISOString(),
    tool_count: active.length,
    tools: active.map((t) => ({
      name: t.name,
      description: shorten(t.description, 160),
      required: Array.isArray(t.inputSchema?.required) ? t.inputSchema.required : [],
      params: Object.keys(t.inputSchema?.properties || {}),
    })),
  };
}

export function buildExtIndex(extRoot) {
  if (!extRoot) return { markdown: "", servers: [], skills: [], plugins: [] };
  fs.mkdirSync(extRoot, { recursive: true });
  const ext = loadAllExtensions(extRoot);
  const schemasDir = path.join(extRoot, "schemas");
  fs.mkdirSync(schemasDir, { recursive: true });

  const lines = ["# Local Extensions Index", ""];
  if (ext.skills.length) {
    lines.push("## Skills");
    for (const s of ext.skills) lines.push(`- **${s.name}**${s.plugin ? ` (${s.plugin})` : ""}: ${shorten(s.description, 120)}`);
    lines.push("");
  }
  const serverEntries = Object.keys(ext.mcpServers);
  if (serverEntries.length) {
    lines.push("## External MCP Servers");
    for (const name of serverEntries) {
      const sp = path.join(schemasDir, safeSchemaFilename(name));
      let ready = false, count = 0;
      if (fs.existsSync(sp)) {
        try { const doc = JSON.parse(fs.readFileSync(sp, "utf8")); count = Number(doc.tool_count || 0); ready = count > 0; } catch {}
      }
      lines.push(`- ${name}${ready ? ` (${count} tools)` : " [未就绪]"}`);
    }
    lines.push("");
  }
  if (ext.disabledPlugins.length) {
    lines.push(`Disabled Plugins: ${ext.disabledPlugins.join(", ")}`);
  }
  const markdown = `${lines.join("\n").trim()}\n`;
  atomicWriteFileSync(path.join(extRoot, "index.md"), markdown);
  return { markdown, ...ext };
}

const fpCache = new Map();
export function ensureExtIndexFresh(extRoot, { force = false } = {}) {
  if (!extRoot) return null;
  const key = path.resolve(extRoot);
  let fp = "";
  try {
    const h = crypto.createHash("sha1");
    for (const sub of ["plugins.state.json", "mcp-servers.json", "plugins", "skills", "schemas"]) {
      const p = path.join(key, sub);
      if (!fs.existsSync(p)) continue;
      const st = fs.statSync(p);
      h.update(`${sub}:${st.mtimeMs}:${st.size}`);
    }
    fp = h.digest("hex");
  } catch {}
  if (!force && fpCache.get(key) === fp && fs.existsSync(path.join(key, "index.md"))) return null;
  fpCache.set(key, fp);
  return buildExtIndex(key);
}
