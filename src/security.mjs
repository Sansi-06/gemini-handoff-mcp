import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";

const SENSITIVE_BASENAMES = new Set([
  ".env", ".npmrc", ".pypirc", ".netrc", ".git-credentials", "oauth-state.json",
  "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "credentials.json", "service-account.json",
]);
const SENSITIVE_EXTS = new Set([".pem", ".key", ".p12", ".pfx", ".jks", ".p8", ".keystore"]);
const IGNORED_DIRS = new Set([
  ".git", "node_modules", ".next", ".nuxt", "dist", "build", "coverage",
  ".venv", "venv", "__pycache__", ".pytest_cache", ".mypy_cache", "target", ".idea", ".cache",
]);
const ALIAS_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;

export const sha256Hex = (input) => crypto.createHash("sha256").update(input).digest("hex");

export function isValidMountAlias(name) {
  if (typeof name !== "string" || !ALIAS_RE.test(name)) return false;
  return name !== "." && name !== ".." && !isSensitiveSegment(name);
}

export function timingSafeEqualStr(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const ab = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  return ab.length === bb.length && crypto.timingSafeEqual(ab, bb);
}

export function isSensitiveSegment(seg) {
  const s = String(seg || "").trim().toLowerCase();
  if (!s) return false;
  if (SENSITIVE_BASENAMES.has(s) || s.startsWith(".env.") || s === ".ssh" || s === ".aws" || s === ".gnupg") return true;
  if (s.startsWith("id_rsa") || s.startsWith("id_ed25519")) return true;
  const ext = path.extname(s);
  return Boolean(ext && SENSITIVE_EXTS.has(ext));
}

export function isSensitivePath(p) {
  return String(p || "").replace(/\\/g, "/").split("/").filter(Boolean).some(isSensitiveSegment);
}

export const isIgnoredDir = (name) => IGNORED_DIRS.has(String(name || ""));

export function isWithinRoot(rootPath, candidatePath) {
  const rel = path.relative(path.resolve(rootPath), path.resolve(candidatePath));
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

export async function assertNoSymlinkEscape(rootPath, targetPath) {
  const rootReal = await fs.realpath(rootPath).catch(() => path.resolve(rootPath));
  const targetAbs = path.resolve(targetPath);
  if (!isWithinRoot(path.resolve(rootPath), targetAbs)) throw new Error("Path escapes mount root");
  const rel = path.relative(path.resolve(rootPath), targetAbs);
  if (!rel) return { rootReal, resolvedPath: rootReal, exists: true };
  let cur = path.resolve(rootPath);
  let exists = true;
  for (const part of rel.split(path.sep).filter(Boolean)) {
    cur = path.join(cur, part);
    try {
      const st = await fs.lstat(cur);
      if (st.isSymbolicLink()) {
        const real = await fs.realpath(cur);
        if (!isWithinRoot(rootReal, real)) throw new Error("Symlink target escapes mount root");
      }
    } catch (err) {
      if (err?.code === "ENOENT") { exists = false; break; }
      throw err;
    }
  }
  if (exists) {
    const finalReal = await fs.realpath(targetAbs);
    if (!isWithinRoot(rootReal, finalReal)) throw new Error("Resolved path escapes mount root");
    return { rootReal, resolvedPath: finalReal, exists: true };
  }
  return { rootReal, resolvedPath: targetAbs, exists: false };
}

export async function resolveSandboxedPath(rootPath, relPath = ".", { mustExist = false } = {}) {
  if (typeof relPath !== "string" || relPath.includes("\0")) throw new Error("Invalid path");
  const cleaned = relPath.replace(/\\/g, "/").replace(/^\/+/, "").trim() || ".";
  if (/^[a-zA-Z]:/.test(cleaned)) throw new Error("Absolute paths are not allowed");
  if (isSensitivePath(cleaned)) throw new Error(`Access to sensitive path '${cleaned}' is blocked`);
  const rootAbs = path.resolve(rootPath);
  const fullPath = path.resolve(rootAbs, cleaned);
  if (!isWithinRoot(rootAbs, fullPath)) throw new Error("Path traversal outside mount root is blocked");
  const { exists } = await assertNoSymlinkEscape(rootAbs, fullPath);
  if (mustExist && !exists) throw new Error(`Path does not exist: ${cleaned}`);
  return { fullPath, relPath: path.relative(rootAbs, fullPath).replace(/\\/g, "/") || ".", exists };
}

export function isLikelyBinary(buf) {
  if (!buf || !buf.length) return false;
  const len = Math.min(buf.length, 4096);
  let bad = 0;
  for (let i = 0; i < len; i += 1) {
    const b = buf[i];
    if (b === 0) return true;
    if (b < 7 || (b > 14 && b < 32)) bad += 1;
  }
  return bad / len > 0.15;
}

export function escapeHtml(str) {
  return String(str ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

export function detectUnsafeRegex(pattern) {
  if (typeof pattern !== "string" || !pattern) return "Regex pattern must be non-empty";
  if (pattern.length > 256) return "Regex pattern exceeds 256-character safety limit";
  if (/\\[1-9]/.test(pattern)) return "Backreferences are not allowed";
  if (/\(\?[<=!]/.test(pattern)) return "Lookarounds are not allowed";
  if (/\([^)]*[+*][^)]*\)[+*{]/.test(pattern)) return "Nested quantifiers (ReDoS risk) are not allowed";
  return null;
}

export function compileSafeRegex(pattern, flags = "i") {
  const err = detectUnsafeRegex(pattern);
  if (err) throw new Error(`Unsafe regex rejected: ${err}`);
  try {
    return new RegExp(pattern, flags);
  } catch (e) {
    throw new Error(`Invalid regex: ${e.message}`);
  }
}

export function compileSingleGlob(glob) {
  const norm = String(glob || "").trim().replace(/\\/g, "/");
  let re = "^";
  for (let i = 0; i < norm.length; i += 1) {
    const ch = norm[i];
    if (ch === "*") {
      if (norm[i + 1] === "*") {
        re += norm[i + 2] === "/" ? "(?:.*/)?" : ".*";
        i += norm[i + 2] === "/" ? 2 : 1;
      } else re += "[^/]*";
    } else if (ch === "?") re += "[^/]";
    else if (/[.+^${}()|[\]\\]/.test(ch)) re += `\\${ch}`;
    else re += ch;
  }
  return new RegExp(`${re}$`, "i");
}

export function compileGlobMatcher(rawGlob) {
  const parts = String(rawGlob || "").split(",").map((s) => s.trim()).filter(Boolean);
  if (!parts.length) return () => true;
  const regexes = parts.map((p) => ({ re: compileSingleGlob(p), hasSlash: p.includes("/") }));
  return (relPath) => {
    const norm = String(relPath || "").replace(/\\/g, "/");
    const base = path.posix.basename(norm);
    return regexes.some(({ re, hasSlash }) => re.test(hasSlash ? norm : base) || re.test(norm));
  };
}
