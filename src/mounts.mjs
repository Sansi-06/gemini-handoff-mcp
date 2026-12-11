import fs from "node:fs/promises";
import path from "node:path";
import { normalizeSlashes } from "./http-utils.mjs";
import { compileGlobMatcher, isIgnoredDir, isSensitivePath, isValidMountAlias, resolveSandboxedPath } from "./security.mjs";

export function parseUnifiedMounts(raw, baseDir = process.cwd()) {
  if (!raw) return [];
  const items = [];
  const push = (nameRaw, targetRaw, modeRaw = "ro") => {
    const name = String(nameRaw ?? "").trim();
    const target = String(targetRaw ?? "").trim();
    const mode = String(modeRaw ?? "ro").trim().toLowerCase() === "rw" ? "rw" : "ro";
    if (!isValidMountAlias(name)) throw new Error(`Invalid mount name '${name}'.`);
    if (!target) throw new Error(`Mount '${name}' is missing a directory path`);
    items.push({ name, path: path.resolve(baseDir, target), mode });
  };
  if (Array.isArray(raw)) {
    for (const e of raw) if (e && typeof e === "object") push(e.name, e.path, e.mode);
  } else if (typeof raw === "object") {
    for (const [k, v] of Object.entries(raw)) push(k, v?.path ?? v, v?.mode ?? "ro");
  } else {
    const text = String(raw).trim();
    if (!text) return [];
    if (text.startsWith("[") || text.startsWith("{")) {
      try { return parseUnifiedMounts(JSON.parse(text), baseDir); }
      catch { throw new Error(`Invalid JSON MOUNTS specification: ${text}`); }
    }
    for (const seg of text.split(/[;\r\n]+/)) {
      const t = seg.trim();
      if (!t) continue;
      const eq = t.indexOf("=");
      if (eq <= 0) throw new Error(`Invalid mount entry '${t}'.`);
      const lhs = t.slice(0, eq).trim();
      const target = t.slice(eq + 1).trim();
      const colon = lhs.lastIndexOf(":");
      if (colon > 0 && ["ro", "rw"].includes(lhs.slice(colon + 1).trim().toLowerCase())) {
        push(lhs.slice(0, colon).trim(), target, lhs.slice(colon + 1).trim());
      } else push(lhs, target, "ro");
    }
  }
  return items;
}

export function buildEffectiveMounts(config, { filesRoot } = {}) {
  const map = new Map();
  const roGlobal = Boolean(config?.readOnlyMode);
  const reg = (name, dirPath, mode, legacy = false) => {
    if (!name || !dirPath || map.has(name)) return;
    map.set(name, { name, path: path.resolve(dirPath), mode: roGlobal ? "ro" : mode === "rw" ? "rw" : "ro", legacy });
  };
  const activeFiles = filesRoot || config?.filesRoot;
  const tenantScoped = Boolean(filesRoot && config?.tenantIsolation !== false && path.resolve(filesRoot) !== path.resolve(config?.filesRoot || ""));
  if (tenantScoped && activeFiles) reg("files", activeFiles, "rw", true);
  for (const m of config?.mounts || []) reg(m.name, m.path, m.mode, false);
  if (activeFiles) reg("files", activeFiles, "rw", true);
  if (config?.notesRoot) reg("notes", config.notesRoot, "ro", true);
  if (config?.reposRoot) reg("repos", config.reposRoot, "ro", true);
  for (const [k, d] of Object.entries(config?.noteMounts || {})) reg(k, d, "ro", true);
  for (const [k, d] of Object.entries(config?.repoMounts || {})) reg(k, d, "ro", true);
  return map;
}

export async function resolveMountPath(mountsMap, virtualPath, { allowRoot = false, mustExist = false, requireWritable = false } = {}) {
  if (typeof virtualPath !== "string" || virtualPath.includes("\0")) throw new Error("Invalid path");
  const cleaned = normalizeSlashes(virtualPath).replace(/^\/+/, "").trim();
  if (!cleaned || cleaned === ".") {
    if (!allowRoot) throw new Error("Path must start with a mount name, e.g. 'files/report.md'");
    return { isAllMountsRoot: true, mount: null, fullPath: null, relPath: ".", virtualPath: ".", exists: true };
  }
  if (/^[a-zA-Z]:/.test(cleaned)) throw new Error("Absolute paths are not allowed");
  const slash = cleaned.indexOf("/");
  const mountName = slash === -1 ? cleaned : cleaned.slice(0, slash);
  const subPath = slash === -1 ? "." : cleaned.slice(slash + 1) || ".";
  const mount = mountsMap.get(mountName);
  if (!mount) throw new Error(`Unknown mount '${mountName}'. Available: ${[...mountsMap.keys()].join(", ")}`);
  if (requireWritable && mount.mode !== "rw") throw new Error(`Mount '${mountName}' is read-only`);
  const resolved = await resolveSandboxedPath(mount.path, subPath, { mustExist });
  const vPath = resolved.relPath === "." ? mountName : `${mountName}/${resolved.relPath}`;
  return { isAllMountsRoot: false, mount, fullPath: resolved.fullPath, relPath: resolved.relPath, virtualPath: vPath, exists: resolved.exists };
}

export async function walkMounts(mountsMap, { subpath = ".", maxDepth = 6, maxEntries = 500, fileGlob = "", includeDirs = false } = {}) {
  const matcher = compileGlobMatcher(fileGlob);
  const target = await resolveMountPath(mountsMap, subpath, { allowRoot: true, mustExist: false });
  const roots = target.isAllMountsRoot
    ? [...mountsMap.values()].map((m) => ({ mount: m, dir: m.path, prefix: m.name }))
    : [{ mount: target.mount, dir: target.fullPath, prefix: target.virtualPath }];
  const entries = [];
  let truncated = false;

  async function walkDir(dir, prefix, depth) {
    if (entries.length >= maxEntries) { truncated = true; return; }
    let list;
    try { list = await fs.readdir(dir, { withFileTypes: true }); } catch { return; }
    list.sort((a, b) => a.name.localeCompare(b.name));
    for (const d of list) {
      if (entries.length >= maxEntries) { truncated = true; return; }
      if (isSensitivePath(d.name)) continue;
      if (d.isDirectory() && isIgnoredDir(d.name)) continue;
      const vPath = `${prefix}/${d.name}`;
      const fullPath = path.join(dir, d.name);
      if (d.isDirectory()) {
        if (includeDirs) entries.push({ type: "dir", virtualPath: vPath, fullPath, depth });
        if (depth < maxDepth) await walkDir(fullPath, vPath, depth + 1);
      } else if (d.isFile()) {
        if (matcher(vPath)) entries.push({ type: "file", virtualPath: vPath, fullPath, depth });
      }
    }
  }

  for (const r of roots) {
    if (includeDirs && target.isAllMountsRoot) entries.push({ type: "dir", virtualPath: r.prefix, fullPath: r.dir, depth: 0 });
    await walkDir(r.dir, r.prefix, 1);
  }
  return { entries, truncated };
}
