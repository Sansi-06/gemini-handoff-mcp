import fs from "node:fs";
import path from "node:path";
import { atomicWriteFileSync } from "../store.mjs";

export function parseYamlFrontmatter(text) {
  const m = String(text || "").match(/^---\r?\n([\s\S]*?)\r?\n---/);
  if (!m) return {};
  const out = {};
  for (const line of m[1].split(/\r?\n/)) {
    const idx = line.indexOf(":");
    if (idx <= 0) continue;
    const k = line.slice(0, idx).trim();
    let v = line.slice(idx + 1).trim();
    if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) v = v.slice(1, -1);
    if (k) out[k] = v;
  }
  return out;
}

function readJsonSafe(p) {
  try { return JSON.parse(fs.readFileSync(p, "utf8")); } catch { return null; }
}

export function loadPluginsState(extRoot) {
  const statePath = path.join(extRoot, "plugins.state.json");
  const raw = readJsonSafe(statePath);
  return raw && typeof raw === "object" ? raw : {};
}

export function setPluginEnabled(extRoot, pluginId, enabled) {
  const statePath = path.join(extRoot, "plugins.state.json");
  const state = loadPluginsState(extRoot);
  state[String(pluginId)] = { enabled: Boolean(enabled), updated_at: new Date().toISOString() };
  atomicWriteFileSync(statePath, `${JSON.stringify(state, null, 2)}\n`);
  return state;
}

function loadSkillDir(dir, sourcePlugin = null) {
  const md = path.join(dir, "SKILL.md");
  if (!fs.existsSync(md)) return null;
  const fm = parseYamlFrontmatter(fs.readFileSync(md, "utf8"));
  const name = fm.name || path.basename(dir);
  return { name, description: fm.description || "", dir, path: md, plugin: sourcePlugin };
}

export function loadAllExtensions(extRoot) {
  const result = { skills: [], plugins: [], disabledPlugins: [], mcpServers: {} };
  if (!extRoot || !fs.existsSync(extRoot)) return result;

  // Standalone skills in ext/skills/*
  const skillsRoot = path.join(extRoot, "skills");
  if (fs.existsSync(skillsRoot)) {
    for (const d of fs.readdirSync(skillsRoot, { withFileTypes: true })) {
      if (!d.isDirectory()) continue;
      const sk = loadSkillDir(path.join(skillsRoot, d.name));
      if (sk) result.skills.push(sk);
    }
  }

  // Standalone mcp-servers.json
  const standaloneMcp = readJsonSafe(path.join(extRoot, "mcp-servers.json"));
  if (standaloneMcp?.mcpServers && typeof standaloneMcp.mcpServers === "object") {
    Object.assign(result.mcpServers, standaloneMcp.mcpServers);
  }

  // Plugins in ext/plugins/*
  const state = loadPluginsState(extRoot);
  const pluginsRoot = path.join(extRoot, "plugins");
  if (fs.existsSync(pluginsRoot)) {
    for (const d of fs.readdirSync(pluginsRoot, { withFileTypes: true })) {
      if (!d.isDirectory()) continue;
      const pDir = path.join(pluginsRoot, d.name);
      const manifest = readJsonSafe(path.join(pDir, "plugin.json")) || { id: d.name, name: d.name, description: "" };
      const id = String(manifest.id || d.name);
      const enabled = state[id]?.enabled !== undefined ? Boolean(state[id].enabled) : true;
      const pInfo = { id, name: manifest.name || id, description: manifest.description || "", enabled, dir: pDir, skills: [], mcpServers: [] };
      result.plugins.push(pInfo);
      if (!enabled) { result.disabledPlugins.push(id); continue; }

      const pSkills = path.join(pDir, "skills");
      if (fs.existsSync(pSkills)) {
        for (const sd of fs.readdirSync(pSkills, { withFileTypes: true })) {
          if (!sd.isDirectory()) continue;
          const sk = loadSkillDir(path.join(pSkills, sd.name), id);
          if (sk) { pInfo.skills.push(sk.name); result.skills.push(sk); }
        }
      }

      for (const cfgName of [".mcp.json", "mcp_config.json"]) {
        const mcpCfg = readJsonSafe(path.join(pDir, cfgName));
        if (mcpCfg?.mcpServers && typeof mcpCfg.mcpServers === "object") {
          for (const [sName, sDef] of Object.entries(mcpCfg.mcpServers)) {
            const fullKey = `${id}:${sName}`;
            result.mcpServers[fullKey] = { ...sDef, _plugin: id };
            pInfo.mcpServers.push(fullKey);
          }
        }
      }
    }
  }
  return result;
}
