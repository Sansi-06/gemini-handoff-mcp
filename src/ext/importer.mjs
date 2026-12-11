import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { atomicWriteFile } from "../store.mjs";

const SECRET_KEY_RE = /(api[_-]?key|token|secret|password|passwd|auth|bearer|credential|private[_-]?key)/i;
const SECRET_VAL_RE = /(sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[A-Za-z0-9-]{16,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/;

export function sanitizeImportedSecrets(obj) {
  let blocked = 0;
  function walk(val, key = "") {
    if (typeof val === "string") {
      if ((SECRET_KEY_RE.test(key) && val.length >= 8 && !val.startsWith("${") && !val.startsWith("$")) || SECRET_VAL_RE.test(val)) {
        blocked += 1;
        return "[BLOCKED_SECRET_USE_ENV]";
      }
      return val;
    }
    if (Array.isArray(val)) return val.map((x) => walk(x, key));
    if (val && typeof val === "object") {
      const out = {};
      for (const [k, v] of Object.entries(val)) out[k] = walk(v, k);
      return out;
    }
    return val;
  }
  return { sanitized: walk(obj), blocked_secrets: blocked };
}

export function getEditorProbePaths(home = os.homedir()) {
  const appData = home === os.homedir() ? (process.env.APPDATA || path.join(home, "AppData", "Roaming")) : path.join(home, "AppData", "Roaming");
  return [
    { source: "claude-desktop", type: "mcp", file: path.join(appData, "Claude", "claude_desktop_config.json") },
    { source: "claude-code", type: "mcp", file: path.join(home, ".claude.json") },
    { source: "cursor", type: "mcp", file: path.join(home, ".cursor", "mcp.json") },
    { source: "windsurf", type: "mcp", file: path.join(home, ".codeium", "windsurf", "mcp_config.json") },
    { source: "vscode", type: "mcp", file: path.join(home, ".vscode", "mcp.json") },
    { source: "gemini-cli", type: "mcp", file: path.join(home, ".gemini", "settings.json") },
    { source: "antigravity", type: "skills", dir: path.join(home, ".antigravity", "skills") },
    { source: "claude-code", type: "skills", dir: path.join(home, ".claude", "skills") },
  ];
}

export async function scanLocalExtensions({ home = os.homedir(), extraProbes = [] } = {}) {
  const probes = [...getEditorProbePaths(home), ...extraProbes];
  const candidates = [];
  for (const p of probes) {
    if (p.type === "mcp" && p.file) {
      try {
        const raw = JSON.parse(await fs.readFile(p.file, "utf8"));
        const servers = raw.mcpServers || raw.servers || {};
        for (const [name, cfg] of Object.entries(servers)) {
          if (!cfg || typeof cfg !== "object") continue;
          const { sanitized, blocked_secrets } = sanitizeImportedSecrets(cfg);
          candidates.push({
            uid: `mcp:${p.source}:${name}`,
            kind: "mcp",
            name,
            source: p.source,
            path: p.file,
            blocked_secrets,
            config: sanitized,
          });
        }
      } catch {}
    } else if (p.type === "skills" && p.dir) {
      try {
        const entries = await fs.readdir(p.dir, { withFileTypes: true });
        for (const e of entries) {
          if (!e.isDirectory()) continue;
          const skillMd = path.join(p.dir, e.name, "SKILL.md");
          try {
            const content = await fs.readFile(skillMd, "utf8");
            candidates.push({
              uid: `skill:${p.source}:${e.name}`,
              kind: "skill",
              name: e.name,
              source: p.source,
              path: skillMd,
              blocked_secrets: 0,
              bytes: Buffer.byteLength(content, "utf8"),
            });
          } catch {}
        }
      } catch {}
    }
  }
  return { scanned_at: new Date().toISOString(), count: candidates.length, candidates };
}

export async function importSelectedExtensions({ extRoot, selectedUids = [], scanResult }) {
  const want = new Set(selectedUids.map(String));
  const items = (scanResult?.candidates || []).filter((c) => want.has(c.uid));
  const imported = [];
  const cfgPath = path.join(extRoot, "mcp-servers.json");
  let existing = { mcpServers: {} };
  try { existing = JSON.parse(await fs.readFile(cfgPath, "utf8")); } catch {}
  existing.mcpServers ||= {};

  for (const item of items) {
    if (item.kind === "mcp") {
      const { sanitized, blocked_secrets } = sanitizeImportedSecrets(item.config || {});
      existing.mcpServers[item.name] = sanitized;
      imported.push({ uid: item.uid, kind: "mcp", name: item.name, blocked_secrets });
    } else if (item.kind === "skill" && item.path) {
      const safeName = String(item.name || "").trim();
      if (!safeName || safeName === "." || safeName === ".." || /[\/\\\0]/.test(safeName)) {
        throw new Error(`Invalid skill name '${item.name}'`);
      }
      const skillsBase = path.resolve(extRoot, "skills");
      const destDir = path.resolve(skillsBase, safeName);
      if (path.relative(skillsBase, destDir).startsWith("..") || path.isAbsolute(path.relative(skillsBase, destDir))) {
        throw new Error(`Skill destination escapes extRoot/skills: '${item.name}'`);
      }
      await fs.mkdir(destDir, { recursive: true });
      const raw = await fs.readFile(item.path, "utf8");
      const { sanitized, blocked_secrets } = sanitizeImportedSecrets(raw);
      await atomicWriteFile(path.join(destDir, "SKILL.md"), sanitized);
      imported.push({ uid: item.uid, kind: "skill", name: item.name, blocked_secrets });
    }
  }
  if (imported.some((x) => x.kind === "mcp")) {
    await fs.mkdir(extRoot, { recursive: true });
    await atomicWriteFile(cfgPath, `${JSON.stringify(existing, null, 2)}\n`);
  }
  return { ok: true, imported_count: imported.length, imported };
}
