import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { normalizeSlashes } from "./http-utils.mjs";
import { parseUnifiedMounts } from "./mounts.mjs";
import { isValidMountAlias, timingSafeEqualStr } from "./security.mjs";

const MODULE_DIR = path.dirname(fileURLToPath(import.meta.url));
export const PROJECT_ROOT = path.resolve(MODULE_DIR, "..");

let pkgVersion = "1.2.0";
try {
  const pkg = JSON.parse(fs.readFileSync(path.join(PROJECT_ROOT, "package.json"), "utf8"));
  if (typeof pkg?.version === "string" && pkg.version.trim()) pkgVersion = pkg.version.trim();
} catch {}
export const APP_VERSION = pkgVersion;

export function parseBoolean(value, fallback = false) {
  if (typeof value === "boolean") return value;
  if (value === undefined || value === null || value === "") return fallback;
  const lower = String(value).trim().toLowerCase();
  if (["1", "true", "yes", "on"].includes(lower)) return true;
  if (["0", "false", "no", "off"].includes(lower)) return false;
  return fallback;
}

function parseBoundedInt(value, fallback, min, max) {
  if (value === undefined || value === null || value === "") return fallback;
  const num = Number(value);
  if (!Number.isFinite(num)) return fallback;
  return Math.max(min, Math.min(max, Math.trunc(num)));
}

export function normalizeWritePrefixes(raw) {
  const list = Array.isArray(raw) ? raw : String(raw ?? "").split(",").map((s) => s.trim());
  const cleaned = [];
  for (const item of list) {
    const norm = normalizeSlashes(String(item ?? "").trim()).replace(/^\/+/, "").replace(/\/+$/, "");
    if (!norm || norm === "." || norm.includes("..")) continue;
    cleaned.push(norm);
  }
  return [...new Set(cleaned)];
}

export function parseMountSpec(raw, baseDir) {
  if (!raw) return {};
  let pairs = [];
  if (typeof raw === "object" && !Array.isArray(raw)) {
    pairs = Object.entries(raw);
  } else {
    const text = String(raw).trim();
    if (!text) return {};
    if (text.startsWith("{")) {
      const parsed = JSON.parse(text);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) pairs = Object.entries(parsed);
    } else {
      for (const entry of text.split(/[;\r\n]+/)) {
        const trimmed = entry.trim();
        if (!trimmed) continue;
        const eq = trimmed.indexOf("=");
        if (eq <= 0) throw new Error(`Invalid mount entry '${trimmed}'`);
        pairs.push([trimmed.slice(0, eq).trim(), trimmed.slice(eq + 1).trim()]);
      }
    }
  }
  const mounts = {};
  for (const [aliasRaw, targetRaw] of pairs) {
    const alias = String(aliasRaw).trim();
    const target = String(targetRaw ?? "").trim();
    if (!isValidMountAlias(alias)) throw new Error(`Invalid mount alias '${alias}'`);
    if (!target) throw new Error(`Mount '${alias}' is missing a directory path`);
    mounts[alias] = path.resolve(baseDir, target);
  }
  return mounts;
}

export function loadEnvFile(envPath, { override = false, assignToProcessEnv = true } = {}) {
  if (!envPath || !fs.existsSync(envPath)) return {};
  const content = fs.readFileSync(envPath, "utf8");
  const parsed = {};
  for (const rawLine of content.split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const line = trimmed.startsWith("export ") ? trimmed.slice(7).trim() : trimmed;
    const eqIndex = line.indexOf("=");
    if (eqIndex <= 0) continue;
    const key = line.slice(0, eqIndex).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
    let value = line.slice(eqIndex + 1).trim();
    if ((value.startsWith('"') && value.endsWith('"') && value.length >= 2) || (value.startsWith("'") && value.endsWith("'") && value.length >= 2)) {
      const quote = value[0];
      value = value.slice(1, -1);
      if (quote === '"') {
        value = value.replace(/\\n/g, "\n").replace(/\\r/g, "\r").replace(/\\t/g, "\t").replace(/\\"/g, '"').replace(/\\\\/g, "\\");
      }
    } else {
      const commentIndex = value.indexOf(" #");
      if (commentIndex !== -1) value = value.slice(0, commentIndex).trim();
    }
    parsed[key] = value;
    if (assignToProcessEnv && (override || process.env[key] === undefined)) process.env[key] = value;
  }
  return parsed;
}

export function ensureStorageDirs(config) {
  for (const dir of [config.dataDir, config.tasksDir, config.filesRoot, config.notesRoot, config.reposRoot, config.snapshotsDir].filter(Boolean)) {
    fs.mkdirSync(dir, { recursive: true });
  }
}

export function parseAllowedOrigins(raw) {
  const list = Array.isArray(raw) ? raw : String(raw ?? "").split(",").map((s) => s.trim());
  const origins = [];
  for (const item of list) {
    if (!item) continue;
    try {
      const u = new URL(item);
      if (u.protocol === "http:" || u.protocol === "https:") origins.push(u.origin);
    } catch {}
  }
  return [...new Set(origins)];
}

export function resolveTenantFilesRoot(config, account = "default") {
  const clean = String(account || "default").trim().toLowerCase() || "default";
  if (config?.tenantIsolation === false || clean === "default" || clean === "admin") return config.filesRoot;
  if (!/^[a-z0-9_.@-]{1,64}$/.test(clean) || clean === "." || clean === "..") throw new Error(`Invalid account namespace: ${clean}`);
  const baseDataDir = config.dataDir || path.dirname(config.filesRoot);
  const tenantDir = path.join(baseDataDir, "accounts", clean, "files");
  fs.mkdirSync(tenantDir, { recursive: true });
  return tenantDir;
}

export function parseAccounts(rawPassphrases, defaultPassphrase = "") {
  const accounts = new Map();
  const addAccount = (name, passphrase) => {
    const cleanName = String(name ?? "").trim().toLowerCase();
    const cleanPass = String(passphrase ?? "").trim();
    if (cleanName && cleanPass && /^[a-z0-9_-]{1,32}$/.test(cleanName)) accounts.set(cleanName, { name: cleanName, passphrase: cleanPass });
  };
  if (rawPassphrases) {
    if (typeof rawPassphrases === "object" && !Array.isArray(rawPassphrases)) {
      for (const [k, v] of Object.entries(rawPassphrases)) addAccount(k, v);
    } else {
      const str = String(rawPassphrases).trim();
      if (str.startsWith("{")) {
        try { for (const [k, v] of Object.entries(JSON.parse(str))) addAccount(k, v); } catch {}
      }
      if (accounts.size === 0) {
        for (const token of str.split(/[;,]/)) {
          const trimmed = token.trim();
          const idx = trimmed.indexOf(":");
          if (idx !== -1) addAccount(trimmed.slice(0, idx), trimmed.slice(idx + 1));
        }
      }
    }
  }
  if (defaultPassphrase) {
    const cleanPass = String(defaultPassphrase).trim();
    if (cleanPass && !accounts.has("default")) accounts.set("default", { name: "default", passphrase: cleanPass });
  }
  return accounts;
}

export function parseAccountKeys(raw) {
  const accountKeys = new Map();
  const addEntry = (name, key) => {
    const cleanName = String(name ?? "").trim().toLowerCase();
    const cleanKey = String(key ?? "").trim();
    if (cleanName && /^[a-z0-9_.@-]{1,64}$/.test(cleanName) && cleanKey.length >= 8 && /^[A-Za-z0-9._~-]+$/.test(cleanKey)) {
      accountKeys.set(cleanName, { name: cleanName, key: cleanKey });
    }
  };
  if (raw) {
    if (typeof raw === "object" && !Array.isArray(raw)) {
      for (const [k, v] of Object.entries(raw)) addEntry(k, v);
    } else {
      const str = String(raw).trim();
      if (str.startsWith("{")) {
        try {
          const parsed = JSON.parse(str);
          if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
            for (const [k, v] of Object.entries(parsed)) addEntry(k, v);
          }
        } catch {}
      }
      if (accountKeys.size === 0) {
        for (const token of str.split(/[;,]/)) {
          const trimmed = token.trim();
          const idx = trimmed.indexOf(":");
          if (idx !== -1) addEntry(trimmed.slice(0, idx), trimmed.slice(idx + 1));
        }
      }
    }
  }
  return accountKeys;
}

export function resolveAccountByPathKey(providedKey, config) {
  if (typeof providedKey !== "string" || !providedKey) return null;
  let matched = null;
  for (const entry of (config.accountKeys || new Map()).values()) {
    if (timingSafeEqualStr(providedKey, entry.key)) matched = { name: entry.name };
  }
  return matched;
}

export function resolveAccountByPassphrase(passphrase, config) {
  if (typeof passphrase !== "string" || !passphrase) return null;
  for (const account of (config.accounts || new Map()).values()) {
    if (timingSafeEqualStr(passphrase, account.passphrase)) return account;
  }
  if (config.ownerPassphrase && timingSafeEqualStr(passphrase, config.ownerPassphrase)) {
    return { name: "default", passphrase: config.ownerPassphrase };
  }
  return null;
}

function parseToolAllowlist(raw) {
  if (!raw) return [];
  const list = Array.isArray(raw) ? raw : String(raw).split(",");
  return [...new Set(list.map((s) => String(s ?? "").trim()).filter(Boolean))];
}

export function parseServerCliArgs(argv = []) {
  const overrides = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--no-redaction") overrides.redactionEnabled = false;
    else if (arg.startsWith("--redaction=")) overrides.redactionEnabled = parseBoolean(arg.slice(12), true);
    else if (arg.startsWith("--profile=")) overrides.mcpProfile = arg.slice(10).trim();
    else if (arg === "--profile" && argv[i + 1]) overrides.mcpProfile = argv[++i].trim();
    else if (arg.startsWith("--tools=")) overrides.mcpTools = arg.slice(8).trim();
    else if (arg === "--tools" && argv[i + 1]) overrides.mcpTools = argv[++i].trim();
    else if (arg.startsWith("--schema-compat=")) overrides.schemaCompat = arg.slice(16).trim();
    else if (arg.startsWith("--env=") || (arg === "--env" && argv[i + 1])) {
      overrides.envPath = path.resolve(arg.startsWith("--env=") ? arg.slice(6) : argv[++i]);
    }
  }
  return overrides;
}

export function loadConfig(overrides = {}) {
  const { envPath = path.join(PROJECT_ROOT, ".env"), skipDotEnv = false, ...restOverrides } = overrides;
  const fileEnv = skipDotEnv ? {} : loadEnvFile(envPath, { override: false, assignToProcessEnv: false });
  const pick = (envKey, overrideKey, fallback = "") => {
    if (restOverrides[overrideKey] !== undefined && restOverrides[overrideKey] !== null) return restOverrides[overrideKey];
    if (process.env[envKey] !== undefined) return process.env[envKey];
    if (fileEnv[envKey] !== undefined) return fileEnv[envKey];
    return fallback;
  };
  const baseDir = restOverrides.baseDir ? path.resolve(restOverrides.baseDir) : PROJECT_ROOT;
  const rawDataDir = String(pick("DATA_DIR", "dataDir", "./data")).trim() || "./data";
  const dataDir = path.resolve(baseDir, rawDataDir);
  const resolveBucketDir = (envKey, overrideKey, defaultSubdir) => {
    const raw = String(pick(envKey, overrideKey, "")).trim();
    return raw ? path.resolve(baseDir, raw) : path.join(dataDir, defaultSubdir);
  };
  const rawPort = Number(pick("PORT", "port", 8787));
  const port = Number.isInteger(rawPort) && rawPort >= 0 && rawPort <= 65535 ? rawPort : 8787;
  const host = String(pick("HOST", "host", "127.0.0.1")).trim() || "127.0.0.1";
  const rawAdminPort = pick("ADMIN_PORT", "adminPort", "");
  const parsedAdminPort = rawAdminPort === "" ? null : Number(rawAdminPort);
  const adminPort = parsedAdminPort !== null && Number.isInteger(parsedAdminPort) && parsedAdminPort >= 0 && parsedAdminPort <= 65535 ? parsedAdminPort : null;
  const adminHost = String(pick("ADMIN_HOST", "adminHost", "127.0.0.1")).trim() || "127.0.0.1";
  const publicBaseUrl = String(pick("PUBLIC_BASE_URL", "publicBaseUrl", "")).trim().replace(/\/+$/, "");

  const ownerPassphrase = String(pick("OWNER_PASSPHRASE", "ownerPassphrase", "")).trim();
  const accounts = parseAccounts(pick("OWNER_PASSPHRASES", "ownerPassphrases", ""), ownerPassphrase);
  const accountKeys = parseAccountKeys(pick("MCP_ACCOUNT_KEYS", "mcpAccountKeys", ""));
  const primaryPassphrase = ownerPassphrase || accounts.values().next().value?.passphrase || "";
  const adminToken = String(pick("ADMIN_TOKEN", "adminToken", "")).trim();
  if ((!primaryPassphrase && accountKeys.size === 0) || !adminToken) {
    throw new Error("Missing OWNER_PASSPHRASE (or MCP_ACCOUNT_KEYS) or ADMIN_TOKEN.");
  }

  const rawAllowedUris = pick("ALLOWED_REDIRECT_URIS", "allowedRedirectUris", "");
  const allowedRedirectUris = Array.isArray(rawAllowedUris)
    ? rawAllowedUris.map((u) => String(u).trim()).filter(Boolean)
    : String(rawAllowedUris).split(",").map((u) => u.trim()).filter(Boolean);

  const rawProfile = String(pick("MCP_PROFILE", "mcpProfile", "compact")).trim().toLowerCase();
  const mcpProfile = ["compact", "minimal", "legacy"].includes(rawProfile) ? rawProfile : "compact";
  const mcpTools = parseToolAllowlist(pick("MCP_TOOLS", "mcpTools", ""));
  const schemaCompat = String(pick("MCP_SCHEMA_COMPAT", "schemaCompat", "standard")).trim().toLowerCase() === "minimal" ? "minimal" : "standard";
  const redactionEnabled = parseBoolean(pick("REDACTION_ENABLED", "redactionEnabled", true), true);
  const inlineBudgetBytes = parseBoundedInt(pick("MCP_INLINE_BUDGET_BYTES", "inlineBudgetBytes", 8800), 8800, 1024, 100_000);
  const briefBudgetBytes = parseBoundedInt(pick("MCP_BRIEF_BUDGET_BYTES", "briefBudgetBytes", 1536), 1536, 512, 8192);

  const config = {
    port, host, adminPort, adminHost, publicBaseUrl, dataDir,
    tasksDir: path.join(dataDir, "tasks"),
    filesRoot: resolveBucketDir("FILES_ROOT", "filesRoot", "files"),
    notesRoot: resolveBucketDir("NOTES_ROOT", "notesRoot", "notes"),
    reposRoot: resolveBucketDir("REPOS_ROOT", "reposRoot", "repos"),
    snapshotsDir: path.join(dataDir, "snapshots"),
    auditLogFile: path.join(dataDir, "audit.jsonl"),
    oauthStateFile: path.join(dataDir, "oauth-state.json"),
    ownerPassphrase, accounts, accountKeys, adminToken,
    staticOAuthClientId: String(pick("STATIC_OAUTH_CLIENT_ID", "staticOAuthClientId", "")).trim(),
    staticOAuthClientSecret: String(pick("STATIC_OAUTH_CLIENT_SECRET", "staticOAuthClientSecret", "")).trim(),
    allowedRedirectUris, mcpProfile, mcpTools, schemaCompat, redactionEnabled, inlineBudgetBytes, briefBudgetBytes,
    readOnlyMode: parseBoolean(pick("READ_ONLY_MODE", "readOnlyMode", false), false),
    writeAllowedPrefixes: normalizeWritePrefixes(pick("WRITE_ALLOWED_PREFIXES", "writeAllowedPrefixes", "")),
    tenantIsolation: parseBoolean(pick("TENANT_ISOLATION", "tenantIsolation", true), true),
    allowedOrigins: parseAllowedOrigins(pick("ALLOWED_ORIGINS", "allowedOrigins", "")),
    sessionTtlMs: parseBoundedInt(pick("MCP_SESSION_TTL_MS", "sessionTtlMs", 20 * 60 * 1000), 20 * 60 * 1000, 60 * 1000, 24 * 60 * 60 * 1000),
    zeroCallSessionTtlMs: parseBoundedInt(pick("MCP_ZERO_CALL_SESSION_TTL_MS", "zeroCallSessionTtlMs", 5 * 60 * 1000), 5 * 60 * 1000, 30 * 1000, 60 * 60 * 1000),
    maxSessions: parseBoundedInt(pick("MCP_MAX_SESSIONS", "maxSessions", 256), 256, 16, 2000),
    maxWriteBytes: parseBoundedInt(pick("MAX_WRITE_BYTES", "maxWriteBytes", 2 * 1024 * 1024), 2 * 1024 * 1024, 1024, 10 * 1024 * 1024),
    snapshotRetention: parseBoundedInt(pick("SNAPSHOT_RETENTION", "snapshotRetention", 20), 20, 0, 200),
    maxToolCallsPerMinute: parseBoundedInt(pick("MAX_TOOL_CALLS_PER_MINUTE", "maxToolCallsPerMinute", 120), 120, 0, 10_000),
    oauthMaxFailedAuth: parseBoundedInt(pick("OAUTH_MAX_FAILED_AUTH", "oauthMaxFailedAuth", 15), 15, 1, 1000),
    mounts: parseUnifiedMounts(pick("MOUNTS", "mounts", ""), baseDir),
    repoMounts: parseMountSpec(pick("REPO_MOUNTS", "repoMounts", ""), baseDir),
    noteMounts: parseMountSpec(pick("NOTE_MOUNTS", "noteMounts", ""), baseDir),
    bridgeUrl: String(pick("BRIDGE_URL", "bridgeUrl", "") || pick("HANDOFF_URL", "handoffUrl", "http://127.0.0.1:8787")).trim().replace(/\/+$/, ""),
  };
  ensureStorageDirs(config);
  return config;
}
