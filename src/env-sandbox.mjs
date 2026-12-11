import { execFile } from "node:child_process";
import fs from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

const ALLOWED_ENV_KEYS = new Set([
  "PATH", "Path", "PATHEXT", "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH",
  "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL", "LC_CTYPE", "TERM",
  "SystemRoot", "WINDIR", "ProgramFiles", "ProgramFiles(x86)",
  "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME",
  "NODE_ENV", "NO_COLOR", "FORCE_COLOR",
]);

export const MAIN_SERVER_SECRET_KEYS = new Set([
  "OWNER_PASSPHRASE", "OWNER_PASSPHRASES", "ADMIN_TOKEN", "STATIC_OAUTH_CLIENT_SECRET",
  "STATIC_OAUTH_CLIENT_ID", "MCP_API_KEY", "MCP_ACCOUNT_KEYS", "LOCAL_CHANNEL_TOKEN",
  "TUNNEL_TOKEN", "DAEMON_CONTROL_TOKEN", "OAUTH_SIGNING_SECRET", "COOKIE_SECRET",
  "NODE_OPTIONS", "NODE_PATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "SSL_KEYLOG_FILE",
]);

export const DRIVER_ENV_WHITELIST = Object.freeze({
  "acp:agy": Object.freeze(["AGY_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY"]),
  "acp:gemini": Object.freeze(["GEMINI_API_KEY", "GOOGLE_API_KEY", "GOOGLE_CLOUD_PROJECT", "GOOGLE_CLOUD_LOCATION", "GEMINI_MODEL"]),
  "acp:opencode": Object.freeze(["OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY", "OPENROUTER_API_KEY", "OPENCODE_API_KEY"]),
  "acp:cursor": Object.freeze(["CURSOR_API_KEY"]),
  "acp:claude": Object.freeze(["ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL", "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX"]),
  "acp:codex": Object.freeze(["OPENAI_API_KEY", "OPENAI_BASE_URL", "CODEX_API_KEY"]),
});

const isMainServerSecretKey = (k) => {
  const u = String(k || "").trim().toUpperCase();
  return Boolean(u && (u.startsWith("OAUTH_") || MAIN_SERVER_SECRET_KEYS.has(u)));
};

export function makePhysicalLockKey(fullPath) {
  const r = path.resolve(String(fullPath || ""));
  return process.platform === "win32" || process.platform === "darwin" ? r.toLowerCase() : r;
}

export function buildSafeChildEnv(extra = {}, options = {}) {
  const src = options?.sourceEnv || process.env;
  const raw = src.GEMINI_HANDOFF_DEPTH;
  let depth = 0;
  if (raw !== undefined && raw !== "") {
    const t = String(raw).trim();
    if (!/^\d+$/.test(t) || Number(t) >= 1) throw new Error("Recursive dispatch blocked: GEMINI_HANDOFF_DEPTH >= 1");
    depth = Number(t);
  }
  const env = {};
  const copyKeys = [
    ...ALLOWED_ENV_KEYS,
    ...(DRIVER_ENV_WHITELIST[String(options?.driver || "").trim().toLowerCase()] || []),
    ...(Array.isArray(options?.allowEnvKeys) ? options.allowEnvKeys : []),
  ];
  for (const k of copyKeys) {
    const key = String(k || "").trim();
    if (key && !isMainServerSecretKey(key) && src[key] !== undefined) env[key] = src[key];
  }
  if (extra && typeof extra === "object") {
    for (const [k, v] of Object.entries(extra)) {
      if (v !== undefined && !isMainServerSecretKey(k)) env[k] = String(v);
    }
  }
  return { ...env, CI: "1", GEMINI_HANDOFF_DEPTH: String(depth + 1) };
}

export async function killProcessTree(pid, signal = "SIGTERM") {
  if (!Number.isInteger(pid) || pid <= 0) return;
  if (process.platform === "win32") {
    await execFileAsync("taskkill", ["/PID", String(pid), "/T", "/F"], { timeout: 5000 }).catch(() => {});
    return;
  }
  try { process.kill(-pid, signal); } catch {
    try { process.kill(pid, signal); } catch {}
  }
}

export async function unwrapWindowsCmdShim(cmdPath) {
  if (process.platform !== "win32" || !/\.(cmd|bat)$/i.test(cmdPath)) return null;
  try {
    const text = await fs.readFile(cmdPath, "utf8");
    const m = text.match(/"?%dp0%\\?([^"\r\n]+\.(?:m?js|cjs))"?/i) || text.match(/"?%~dp0\\?([^"\r\n]+\.(?:m?js|cjs))"?/i);
    if (!m) return null;
    const scriptPath = path.resolve(path.dirname(cmdPath), m[1]);
    await fs.access(scriptPath);
    return { bin: process.execPath, prefixArgs: [scriptPath] };
  } catch {
    return null;
  }
}

export async function resolveExecutable(command, { pathEnv = process.env.PATH || process.env.Path || "" } = {}) {
  const cmd = String(command || "").trim();
  if (!cmd) throw new Error("Empty executable command");
  if (path.isAbsolute(cmd) || cmd.includes("/") || cmd.includes("\\")) {
    await fs.access(cmd);
    const unwrapped = await unwrapWindowsCmdShim(cmd);
    return unwrapped || { bin: cmd, prefixArgs: [] };
  }
  const exts = process.platform === "win32" ? [".exe", ".cmd", ".bat", ".com", ""] : [""];
  for (const dir of String(pathEnv).split(path.delimiter).filter(Boolean)) {
    for (const ext of exts) {
      const candidate = path.join(dir, ext && !cmd.toLowerCase().endsWith(ext) ? `${cmd}${ext}` : cmd);
      try {
        await fs.access(candidate);
        const unwrapped = await unwrapWindowsCmdShim(candidate);
        return unwrapped || { bin: candidate, prefixArgs: [] };
      } catch {}
    }
  }
  return { bin: cmd, prefixArgs: [] };
}
