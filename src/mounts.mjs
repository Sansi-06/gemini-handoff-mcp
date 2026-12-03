import fs from "node:fs/promises";
import path from "node:path";
import { normalizeSlashes } from "./http-utils.mjs";
import {
  compileGlobMatcher,
  isIgnoredDir,
  isSensitivePath,
  isValidMountAlias,
  resolveSandboxedPath,
} from "./security.mjs";

export function parseUnifiedMounts(raw, baseDir) {
  if (!raw) return [];
  const items = [];
  const pushEntry = (nameRaw, targetRaw, modeRaw = "ro") => {
    const name = String(nameRaw ?? "").trim();
    const target = String(targetRaw ?? "").trim();
    const mode = String(modeRaw ?? "ro").trim().toLowerCase() === "rw" ? "rw" : "ro";
    if (!isValidMountAlias(name)) {
      throw new Error(`Invalid mount name '${name}'. Use 1-64 characters [a-zA-Z0-9._-] (non-sensitive).`);
    }
    if (!target) throw new Error(`Mount '${name}' is missing a directory path`);
    items.push({ name, path: path.resolve(baseDir, target), mode });
  };

  if (Array.isArray(raw)) {
    for (const entry of raw) {
      if (entry && typeof entry === "object") pushEntry(entry.name, entry.path, entry.mode);
    }
  } else if (typeof raw === "object") {
    for (const [k, v] of Object.entries(raw)) {
      if (v && typeof v === "object") pushEntry(k, v.path, v.mode);
      else pushEntry(k, v, "ro");
    }
  } else {
    const text = String(raw).trim();
    if (!text) return [];
    if (text.startsWith("[") || text.startsWith("{")) {
      let parsed;
      try {
        parsed = JSON.parse(text);
      } catch {
        throw new Error(`Invalid JSON MOUNTS specification: ${text}`);
      }
      return parseUnifiedMounts(parsed, baseDir);
    }
    for (const segment of text.split(/[;\r\n]+/)) {
      const trimmed = segment.trim();
      if (!trimmed) continue;
      const eq = trimmed.indexOf("=");
      if (eq <= 0) {
        throw new Error(`Invalid mount entry '${trimmed}'. Expected 'name[:ro|rw]=/path/to/dir' separated by ';'.`);
      }
      const lhs = trimmed.slice(0, eq).trim();
      const target = trimmed.slice(eq + 1).trim();
      const colon = lhs.lastIndexOf(":");
      if (colon > 0) {
        const maybeMode = lhs.slice(colon + 1).trim().toLowerCase();
        if (maybeMode === "ro" || maybeMode === "rw") {
          pushEntry(lhs.slice(0, colon).trim(), target, maybeMode);
          continue;
        }
      }
      pushEntry(lhs, target, "ro");
    }
  }
  return items;
}

export function buildEffectiveMounts(config, { filesRoot } = {}) {
  const map = new Map();
  const readOnlyGlobal = Boolean(config?.readOnlyMode);
  const register = (name, dirPath, mode, legacy = false) => {
    if (!name || !dirPath || map.has(name)) return;
    map.set(name, {
      name,
      path: path.resolve(dirPath),
      mode: readOnlyGlobal ? "ro" : mode === "rw" ? "rw" : "ro",
      legacy,
    });
  };
  for (const m of config?.mounts || []) register(m.name, m.path, m.mode, false);
  const activeFilesRoot = filesRoot || config?.filesRoot;
  if (activeFilesRoot) register("files", activeFilesRoot, "rw", true);
  if (config?.notesRoot) register("notes", config.notesRoot, "ro", true);
  if (config?.reposRoot) register("repos", config.reposRoot, "ro", true);
  for (const [alias, dir] of Object.entries(config?.noteMounts || {})) register(alias, dir, "ro", true);
  for (const [alias, dir] of Object.entries(config?.repoMounts || {})) register(alias, dir, "ro", true);
  return map;
}

export async function resolveMountPath(
  mountsMap,
  virtualPath,
  { allowRoot = false, mustExist = false, requireWritable = false } = {}
) {
  if (typeof virtualPath !== "string") throw new Error("Path must be a string");
  if (virtualPath.includes("\0")) throw new Error("Invalid null byte in path");
  const cleaned = normalizeSlashes(virtualPath).replace(/^\/+/, "").trim();
  if (!cleaned || cleaned === ".") {
    if (!allowRoot) throw new Error("Path must start with a mount name, e.g. 'files/report.md'");
    return { isAllMountsRoot: true, mount: null, fullPath: null, relPath: ".", virtualPath: ".", exists: true };
  }
  if (/^[a-zA-Z]:/.test(cleaned)) {
    throw new Error("Absolute paths are not allowed; use '<mount>/<relative_path>'");
  }
  const slashIdx = cleaned.indexOf("/");
  const head = slashIdx === -1 ? cleaned : cleaned.slice(0, slashIdx);
  const tail = slashIdx === -1 ? "" : cleaned.slice(slashIdx + 1);
  const mount = mountsMap.get(head);
  if (!mount) {
    throw new Error(`Unknown mount '${head}'. Available mounts: ${[...mountsMap.keys()].join(", ") || "(none)"}`);
  }
  if (requireWritable && mount.mode !== "rw") {
    throw new Error(`Mount '${mount.name}' is read-only; write operations are not permitted`);
  }
  if (!tail && !allowRoot) throw new Error(`Path '${head}' is a mount directory, not a file`);

  const resolved = await resolveSandboxedPath(mount.path, tail || ".", { allowRoot: true, mustExist });
  return {
    isAllMountsRoot: false,
    mount,
    fullPath: resolved.fullPath,
    relPath: resolved.relPath,
    virtualPath: resolved.relPath === "." ? mount.name : `${mount.name}/${resolved.relPath}`,
    exists: resolved.exists,
  };
}

export async function walkMounts(
  mountsMap,
  { subpath = ".", maxDepth = 3, maxEntries = 300, fileGlob = "" } = {}
) {
  const globMatcher = compileGlobMatcher(fileGlob);
  const entries = [];
  let truncated = false;
  let skippedSensitive = 0;

  async function walkDir(mount, dirFull, dirRel, depth) {
    if (entries.length >= maxEntries) {
      truncated = true;
      return;
    }
    let dirents;
    try {
      dirents = await fs.readdir(dirFull, { withFileTypes: true });
    } catch {
      return;
    }
    dirents.sort((a, b) => a.name.localeCompare(b.name));
    for (const dirent of dirents) {
      if (entries.length >= maxEntries) {
        truncated = true;
        return;
      }
      if (dirent.isSymbolicLink()) continue;
      const childRel = dirRel === "." ? dirent.name : `${dirRel}/${dirent.name}`;
      if (isSensitivePath(childRel)) {
        skippedSensitive += 1;
        continue;
      }
      const virtualPath = `${mount.name}/${childRel}`;
      const childFull = path.join(dirFull, dirent.name);
      if (dirent.isDirectory()) {
        if (isIgnoredDir(dirent.name)) continue;
        if (!globMatcher) entries.push({ path: `${virtualPath}/`, type: "dir", mode: mount.mode, depth });
        if (depth < maxDepth) await walkDir(mount, childFull, childRel, depth + 1);
      } else if (dirent.isFile()) {
        if (globMatcher && !globMatcher(virtualPath) && !globMatcher(childRel)) continue;
        let st;
        try {
          st = await fs.stat(childFull);
        } catch {
          continue;
        }
        entries.push({
          path: virtualPath,
          fullPath: childFull,
          type: "file",
          mode: mount.mode,
          size: st.size,
          mtimeMs: st.mtimeMs,
          depth,
        });
      }
    }
  }

  const target = await resolveMountPath(mountsMap, subpath, { allowRoot: true, mustExist: true });
  if (target.isAllMountsRoot) {
    for (const mount of mountsMap.values()) {
      if (entries.length >= maxEntries) {
        truncated = true;
        break;
      }
      try {
        if (!(await fs.stat(mount.path)).isDirectory()) continue;
      } catch {
        continue;
      }
      if (!globMatcher) entries.push({ path: `${mount.name}/`, type: "dir", mode: mount.mode, depth: 1 });
      if (maxDepth > 1) await walkDir(mount, mount.path, ".", 2);
    }
  } else {
    const st = await fs.stat(target.fullPath);
    if (st.isFile()) {
      if (!globMatcher || globMatcher(target.virtualPath)) {
        entries.push({
          path: target.virtualPath,
          fullPath: target.fullPath,
          type: "file",
          mode: target.mount.mode,
          size: st.size,
          mtimeMs: st.mtimeMs,
          depth: 1,
        });
      }
    } else {
      await walkDir(target.mount, target.fullPath, target.relPath, 1);
    }
  }
  return { entries, truncated, skippedSensitive };
}
