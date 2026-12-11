import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { clampInt } from "./http-utils.mjs";
import { parseUnifiedMounts } from "./mounts.mjs";
import { timingSafeEqualStr } from "./security.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const PROJECT_ROOT = path.resolve(__dirname, "..");

let pkgVersion = "1.6.0";
try {
  pkgVersion = JSON.parse(fs.readFileSync(path.join(PROJECT_ROOT, "package.json"), "utf8")).version || pkgVersion;
} catch {}
export const APP_VERSION = pkgVersion;

export function parseBoolean(val, fallback = false) {
  if (typeof val === "boolean") return val;
  if (val === undefined || val === null || val === "") return fallback;
  const s = String(val).trim().toLowerCase();
  if (["1", "true", "yes", "on"].includes(s)) return true;
  if (["0", "false", "no", "off"].includes(s)) return false;
  return fallback;
}

export const parseBoundedInt = clampInt;

export function normalizeWritePrefixes(raw) {
  if (!raw) return [];
  const items = Array.isArray(raw) ? raw : String(raw).split(/[,;\r\n]+/);
  return items.map((s) => String(s).trim().replace(/\\/g, "/").replace(/^\/+|\/+$/g, "")).filter(Boolean);
}

export function parseMountSpec(raw, baseDir = PROJECT_ROOT) {
  const out = {};
  for (const m of parseUnifiedMounts(raw, baseDir)) out[m.name] = m.path;
  return out;
}

export function loadEnvFile(envPath = path.join(PROJECT_ROOT, ".env"), { override = false, assignToProcessEnv = false } = {}) {
  const parsed = {};
  if (!fs.existsSync(envPath)) return parsed;
  const lines = fs.readFileSync(envPath, "utf8").split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    let val = line.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) val = val.slice(1, -1);
    parsed[key] = val;
    if (assignToProcessEnv && (override || process.env[key] === undefined)) process.env[key] = val;
  }
  return parsed;
}

export function ensureStorageDirs(config) {
  const dirs = [config.dataDir, config.tasksDir, config.filesRoot, config.notesRoot, config.reposRoot, config.snapshotsDir, config.tracesDir];
  if (config.localAgentEnabled) dirs.push(config.runsDir, config.localAgentWorktreeDir);
  if (config.extHarnessEnabled && config.extRoot) dirs.push(config.extRoot);
  for (const d of dirs) if (d) fs.mkdirSync(d, { recursive: true });
}

export function parseAllowedOrigins(raw) {
  if (!raw) return [];
  const list = Array.isArray(raw) ? raw : String(raw).split(/[,;\s]+/);
  const out = [];
  for (const item of list) {
    const s = String(item || "").trim();
    if (!s) continue;
    try { out.push(new URL(s).origin); } catch {}
  }
  return [...new Set(out)];
}

export function resolveTenantFilesRoot(config, account = "default") {
  const base = config?.filesRoot;
  if (!base) return "";
  const norm = String(account || "default").trim().toLowerCase();
  if (!norm || norm === "default" || norm === "admin" || config?.tenantIsolation === false) return base;
  const safe = norm.replace(/[^a-z0-9._-]/g, "_");
  return path.join(base, "tenants", safe);
}

export function parseAccounts(raw, fallbackPassphrase = "") {
  const map = new Map();
  const add = (name, pass) => {
    const n = String(name || "").trim();
    const p = String(pass || "").trim();
    if (n && p && !map.has(n)) map.set(n, { name: n, passphrase: p });
  };
  if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    for (const [k, v] of Object.entries(raw)) add(k, v);
  } else if (typeof raw === "string" && raw.trim()) {
    for (const seg of raw.split(/[;\r\n,]+/)) {
      const idx = seg.indexOf(":");
      if (idx > 0) add(seg.slice(0, idx), seg.slice(idx + 1));
    }
  }
  if (fallbackPassphrase && !map.has("default")) add("default", fallbackPassphrase);
  return map;
}

export function parseAccountKeys(raw) {
  const map = new Map();
  const add = (name, key) => {
    const n = String(name || "").trim();
    const k = String(key || "").trim();
    if (n && k.length >= 16) map.set(n, { name: n, key: k });
  };
  if (raw instanceof Map) return raw;
  if (raw && typeof raw === "object" && !Array.isArray(raw)) {
    for (const [k, v] of Object.entries(raw)) add(k, v);
  } else if (typeof raw === "string" && raw.trim()) {
    for (const seg of raw.split(/[;\r\n,]+/)) {
      const idx = seg.indexOf(":");
      if (idx > 0) add(seg.slice(0, idx), seg.slice(idx + 1));
    }
  }
  return map;
}

export function resolveAccountByPathKey(rawKey, config) {
  const key = String(rawKey || "").trim();
  if (!key || !config?.accountKeys?.size) return null;
  for (const acc of config.accountKeys.values()) {
    if (timingSafeEqualStr(key, acc.key)) return acc;
  }
  return null;
}

export function resolveAccountByPassphrase(rawPass, config) {
  const pass = String(rawPass || "").trim();
  if (!pass || !config?.accounts?.size) return null;
  for (const acc of config.accounts.values()) {
    if (timingSafeEqualStr(pass, acc.passphrase)) return acc;
  }
  return null;
}

export function parseToolAllowlist(raw) {
  if (!raw) return null;
  const list = (Array.isArray(raw) ? raw : String(raw).split(",")).map((s) => s.trim()).filter(Boolean);
  return list.length ? new Set(list) : null;
}

export function parseServerCliArgs(argv = process.argv.slice(2)) {
  const out = {};
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--port" && argv[i + 1]) out.port = Number(argv[++i]);
    else if (a === "--host" && argv[i + 1]) out.host = argv[++i];
    else if (a === "--env" && argv[i + 1]) out.envPath = argv[++i];
    else if (a === "--read-only") out.readOnlyMode = true;
  }
  return out;
}

export function loadConfig(overrides = {}) {
  const { envPath = path.join(PROJECT_ROOT, ".env"), skipDotEnv = false, ...rest } = overrides;
  const fileEnv = skipDotEnv ? {} : loadEnvFile(envPath);
  const pick = (ek, ok, fb = "") => (rest[ok] !== undefined && rest[ok] !== null ? rest[ok] : process.env[ek] !== undefined ? process.env[ek] : fileEnv[ek] !== undefined ? fileEnv[ek] : fb);
  const baseDir = rest.baseDir ? path.resolve(rest.baseDir) : PROJECT_ROOT;
  const dataDir = path.resolve(baseDir, String(pick("DATA_DIR", "dataDir", "./data")).trim() || "./data");
  const dir = (ek, ok, sub) => { const r = String(pick(ek, ok, "")).trim(); return r ? path.resolve(baseDir, r) : path.join(dataDir, sub); };

  const port = clampInt(pick("PORT", "port", 8787), 8787, 0, 65535);
  const host = String(pick("HOST", "host", "127.0.0.1")).trim() || "127.0.0.1";
  const rawAdminPort = pick("ADMIN_PORT", "adminPort", "");
  const adminPort = rawAdminPort === "" ? null : clampInt(rawAdminPort, null, 0, 65535);
  const adminHost = String(pick("ADMIN_HOST", "adminHost", "127.0.0.1")).trim() || "127.0.0.1";
  const publicBaseUrl = String(pick("PUBLIC_BASE_URL", "publicBaseUrl", "")).trim().replace(/\/+$/, "");

  const ownerPassphrase = String(pick("OWNER_PASSPHRASE", "ownerPassphrase", "")).trim();
  const accounts = parseAccounts(pick("OWNER_PASSPHRASES", "ownerPassphrases", ""), ownerPassphrase);
  const accountKeys = parseAccountKeys(pick("MCP_ACCOUNT_KEYS", "mcpAccountKeys", ""));
  const primaryPass = ownerPassphrase || accounts.values().next().value?.passphrase || "";
  const adminToken = String(pick("ADMIN_TOKEN", "adminToken", "")).trim();
  if ((!primaryPass && accountKeys.size === 0) || !adminToken) {
    throw new Error("Missing OWNER_PASSPHRASE (or MCP_ACCOUNT_KEYS) or ADMIN_TOKEN.");
  }

  const extHarnessEnabled = parseBoolean(pick("EXT_HARNESS_ENABLED", "extHarnessEnabled", false), false);
  const extRoot = dir("EXT_ROOT", "extRoot", "ext");
  const rawTraces = String(pick("TRACES_DIR", "tracesDir", "")).trim();
  const tracesDir = rawTraces ? path.resolve(baseDir, rawTraces) : (extHarnessEnabled ? path.join(extRoot, "traces") : path.join(dataDir, "traces"));

  const rawRedir = pick("ALLOWED_REDIRECT_URIS", "allowedRedirectUris", "");
  const allowedRedirectUris = (Array.isArray(rawRedir) ? rawRedir : String(rawRedir).split(",")).map((u) => String(u).trim()).filter(Boolean);
  const rawProfile = String(pick("MCP_PROFILE", "mcpProfile", "compact")).trim().toLowerCase();
  const rawAgentMode = String(pick("LOCAL_AGENT_MODE", "localAgentMode", "default")).trim().toLowerCase();

  const config = {
    port, host, adminPort, adminHost, publicBaseUrl,
    cloudBaseUrl: String(pick("CLOUD_BASE_URL", "cloudBaseUrl", "") || publicBaseUrl).trim().replace(/\/+$/, ""),
    hostedMode: parseBoolean(pick("HOSTED_MODE", "hostedMode", false), false),
    dataDir,
    tasksDir: path.join(dataDir, "tasks"),
    filesRoot: dir("FILES_ROOT", "filesRoot", "files"),
    notesRoot: dir("NOTES_ROOT", "notesRoot", "notes"),
    reposRoot: dir("REPOS_ROOT", "reposRoot", "repos"),
    snapshotsDir: path.join(dataDir, "snapshots"),
    runsDir: path.join(dataDir, "runs"),
    tracesDir,
    threadsFile: path.join(dataDir, "threads.json"),
    auditLogFile: path.join(dataDir, "audit.jsonl"),
    oauthStateFile: path.join(dataDir, "oauth-state.json"),
    ownerPassphrase, accounts, accountKeys, adminToken,
    staticOAuthClientId: String(pick("STATIC_OAUTH_CLIENT_ID", "staticOAuthClientId", "")).trim(),
    staticOAuthClientSecret: String(pick("STATIC_OAUTH_CLIENT_SECRET", "staticOAuthClientSecret", "")).trim(),
    allowedRedirectUris,
    allowedOrigins: parseAllowedOrigins(pick("ALLOWED_ORIGINS", "allowedOrigins", "")),
    mcpProfile: ["compact", "minimal", "legacy"].includes(rawProfile) ? rawProfile : "compact",
    mcpTools: parseToolAllowlist(pick("MCP_TOOLS", "mcpTools", "")),
    schemaCompat: String(pick("MCP_SCHEMA_COMPAT", "schemaCompat", "standard")).trim().toLowerCase() === "minimal" ? "minimal" : "standard",
    redactionEnabled: parseBoolean(pick("REDACTION_ENABLED", "redactionEnabled", true), true),
    inlineBudgetBytes: clampInt(pick("MCP_INLINE_BUDGET_BYTES", "inlineBudgetBytes", 8800), 8800, 1024, 100_000),
    briefBudgetBytes: clampInt(pick("MCP_BRIEF_BUDGET_BYTES", "briefBudgetBytes", 1536), 1536, 512, 8192),
    readOnlyMode: parseBoolean(pick("READ_ONLY_MODE", "readOnlyMode", false), false),
    writeAllowedPrefixes: normalizeWritePrefixes(pick("WRITE_ALLOWED_PREFIXES", "writeAllowedPrefixes", "")),
    snapshotRetention: clampInt(pick("SNAPSHOT_RETENTION", "snapshotRetention", 20), 20, 1, 200),
    tenantIsolation: parseBoolean(pick("TENANT_ISOLATION", "tenantIsolation", true), true),
    mounts: parseUnifiedMounts(pick("MOUNTS", "mounts", ""), baseDir),
    noteMounts: parseMountSpec(pick("NOTE_MOUNTS", "noteMounts", ""), baseDir),
    repoMounts: parseMountSpec(pick("REPO_MOUNTS", "repoMounts", ""), baseDir),
    localAgentEnabled: parseBoolean(pick("LOCAL_AGENT_ENABLED", "localAgentEnabled", false), false),
    localAgentDriver: String(pick("LOCAL_AGENT_DRIVER", "localAgentDriver", "acp:agy")).trim().toLowerCase() || "acp:agy",
    localAgentBin: String(pick("LOCAL_AGENT_BIN", "localAgentBin", "")).trim(),
    localAgentMode: ["plan", "default", "accept-edits"].includes(rawAgentMode) ? rawAgentMode : "default",
    localAgentRepoDir: pick("LOCAL_AGENT_REPO_DIR", "localAgentRepoDir", "") ? path.resolve(baseDir, String(pick("LOCAL_AGENT_REPO_DIR", "localAgentRepoDir", ""))) : "",
    localAgentWorktreeDir: pick("LOCAL_AGENT_WORKTREE_DIR", "localAgentWorktreeDir", "") ? path.resolve(baseDir, String(pick("LOCAL_AGENT_WORKTREE_DIR", "localAgentWorktreeDir", ""))) : path.join(dataDir, "worktrees"),
    tunnelToken: String(pick("TUNNEL_TOKEN", "tunnelToken", "")).trim(),
    localChannelHeartbeatMs: clampInt(pick("LOCAL_CHANNEL_HEARTBEAT_MS", "localChannelHeartbeatMs", 45_000), 45_000, 1_000, 120_000),
    localChannelTimeoutMs: clampInt(pick("LOCAL_CHANNEL_TIMEOUT_MS", "localChannelTimeoutMs", 45_000), 45_000, 1_000, 300_000),
    localChannelConflictRetryAfterSec: clampInt(pick("LOCAL_CHANNEL_CONFLICT_RETRY_AFTER_SEC", "localChannelConflictRetryAfterSec", 15), 15, 1, 300),
    localChannelConflictWindowMs: clampInt(pick("LOCAL_CHANNEL_CONFLICT_WINDOW_MS", "localChannelConflictWindowMs", 5_000), 5_000, 0, 60_000),
    localChannelMaxNodes: clampInt(pick("LOCAL_CHANNEL_MAX_NODES", "localChannelMaxNodes", 16), 16, 1, 128),
    localNodeId: String(pick("LOCAL_NODE_ID", "localNodeId", "")).trim(),
    daemonAlwaysOn: parseBoolean(pick("DAEMON_ALWAYS_ON", "daemonAlwaysOn", false), false),
    daemonControlPort: clampInt(pick("DAEMON_CONTROL_PORT", "daemonControlPort", 18789), 18789, 0, 65535),
    daemonGraceMs: clampInt(pick("DAEMON_GRACE_MS", "daemonGraceMs", 120_000), 120_000, 1_000, 3_600_000),
    toolRateLimit: clampInt(pick("TOOL_RATE_LIMIT", "toolRateLimit", 120), 120, 0, 100_000),
    extHarnessEnabled, extRoot,
    extMaxConcurrent: clampInt(pick("EXT_MAX_CONCURRENT", "extMaxConcurrent", 4), 4, 1, 5),
    extIdleMs: clampInt(pick("EXT_IDLE_MS", "extIdleMs", 120_000), 120_000, 5_000, 3_600_000),
    extCliSyncTimeoutMs: clampInt(pick("EXT_CLI_SYNC_TIMEOUT_MS", "extCliSyncTimeoutMs", 8_000), 8_000, 500, 30_000),
    extCliInlineMaxBytes: clampInt(pick("EXT_CLI_INLINE_MAX_BYTES", "extCliInlineMaxBytes", 6_144), 6_144, 1_024, 32_768),
  };
  ensureStorageDirs(config);
  return config;
}
