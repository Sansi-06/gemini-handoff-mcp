import fs from "node:fs";
import path from "node:path";
import { PROJECT_ROOT } from "../config.mjs";
import { clampInt } from "../http-utils.mjs";

export const DECISIONS = Object.freeze(["allow", "ask", "force_ask", "deny"]);
const SEV = Object.freeze({ allow: 0, ask: 1, force_ask: 2, deny: 3 });

export const CORE_HARD_REDLINES = Object.freeze({
  paths: Object.freeze(["**/oauth-state.json", "**/.ssh/**", "**/.aws/**", "**/.gnupg/**", "**/*.pem", "**/*.key", "**/id_rsa*", "**/id_ed25519*"]),
  cli: Object.freeze(["*rm -rf /*", "*rm -rf ~*", "*format c:*", "*mkfs*", "*dd if=*of=/dev/*", "*cat *oauth-state.json*", "*type *oauth-state.json*", "*cat */.ssh/*", "*curl *| *sh*", "*wget *| *sh*"]),
});

const STRICT_ENV_CLI_RE = /(?:^|[\s"'`=;(&|])(?:\.\/|\.\.\/|\/|\\|[A-Za-z]:\\|[^.\w/-]*\/)?\.env(?:\.[A-Za-z0-9._-]+)?(?=$|[\s"'`;)&|])/i;
const ENV_PATH_RE = /(?:^|\/)\.env(?:\.[^/]+)?$/i;
const SECRET_KEY_RE = /(?:api[_-]?key|secret|token|password|passphrase|private[_-]?key)/i;
const SECRET_VAL_RE = /^(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{30,}|AKIA[0-9A-Z]{16}|eyJ[A-Za-z0-9_-]{10,}\.)/;

export const DEFAULT_HARNESS_CONFIG = Object.freeze({
  version: "1.6.0",
  thresholds: Object.freeze({
    approval_ttl_ms: 1_200_000,
    force_ask_ttl_ms: 300_000,
    min_confirm_delay_ms: 1_000,
    loop_circuit_breaker: 3,
    cli_sync_timeout_ms: 8_000,
    cli_inline_max_bytes: 6_144,
  }),
  permissions: Object.freeze({
    tools: Object.freeze({ workspace_brief: "allow", batch_search: "allow", read_slices: "allow", apply_edits: "allow", handoff_task: "allow", ext_invoke: "ask", cli_run: "allow" }),
    paths: Object.freeze({ "**/.env": "deny", "**/.env.*": "deny", "**/ext/harness.config.json": "force_ask" }),
    cli: Object.freeze({ "**/.env": "deny", "git push --force*": "force_ask", "git reset --hard*": "force_ask", "npm publish*": "force_ask" }),
    external_mcp: Object.freeze({}),
  }),
});

export const isValidDecision = (d) => DECISIONS.includes(d);
export const compareDecisions = (a, b) => (SEV[a] ?? 1) - (SEV[b] ?? 1);
export const mergeDecision = (base, next) => (compareDecisions(next, base) >= 0 ? next : base);

export function getDefaultHarnessConfig() {
  return structuredClone(DEFAULT_HARNESS_CONFIG);
}

export function globToRegExp(pattern) {
  const norm = String(pattern || "").trim().replace(/\\/g, "/");
  let out = "^";
  for (let i = 0; i < norm.length; i += 1) {
    const ch = norm[i];
    if (ch === "*") {
      if (norm[i + 1] === "*") { out += norm[i + 2] === "/" ? "(?:.*/)?" : ".*"; i += norm[i + 2] === "/" ? 2 : 1; }
      else out += "[^/]*";
    } else if (ch === "?") out += "[^/]";
    else if (/[.+^${}()|[\]\\]/.test(ch)) out += `\\${ch}`;
    else out += ch;
  }
  return new RegExp(`${out}$`, "i");
}

export function detectConfigSecrets(obj, prefix = "", out = []) {
  if (!obj || typeof obj !== "object") return out;
  for (const [k, v] of Object.entries(obj)) {
    const p = prefix ? `${prefix}.${k}` : k;
    if (typeof v === "string" && (SECRET_VAL_RE.test(v.trim()) || (SECRET_KEY_RE.test(k) && v.trim().length >= 16 && !v.includes("${")))) {
      out.push(p);
    } else if (v && typeof v === "object") detectConfigSecrets(v, p, out);
  }
  return out;
}

export function isEnvFileTarget(category, target) {
  const t = String(target || "").trim().replace(/\\/g, "/");
  if (!t) return false;
  if (category === "paths") return ENV_PATH_RE.test(t);
  if (category === "cli") return STRICT_ENV_CLI_RE.test(t);
  return false;
}

export function isMcpOwnEnvTarget(target) {
  const t = String(target || "").trim();
  if (!t) return false;
  const ownEnv = path.resolve(PROJECT_ROOT, ".env");
  try {
    if (path.resolve(t) === ownEnv) return true;
  } catch {}
  return t.replace(/\\/g, "/").toLowerCase().includes(ownEnv.replace(/\\/g, "/").toLowerCase());
}

export function matchesCoreHardRedline(category, target) {
  const t = String(target || "").trim().replace(/\\/g, "/");
  if (!t) return false;
  if (isMcpOwnEnvTarget(target)) return true;
  if (t.toLowerCase().includes("oauth-state.json")) return true;
  const list = CORE_HARD_REDLINES[category] || [];
  return list.some((pat) => globToRegExp(pat).test(t));
}

export function mergeHarnessConfigs(base, overlay) {
  const out = structuredClone(base || DEFAULT_HARNESS_CONFIG);
  if (!overlay || typeof overlay !== "object") return out;
  const bounds = {
    approval_ttl_ms: [60_000, 3_600_000], force_ask_ttl_ms: [60_000, 300_000],
    min_confirm_delay_ms: [0, 30_000], loop_circuit_breaker: [2, 10],
    cli_sync_timeout_ms: [500, 30_000], cli_inline_max_bytes: [1_024, 32_768],
  };
  if (overlay.thresholds && typeof overlay.thresholds === "object") {
    for (const [k, [min, max]] of Object.entries(bounds)) {
      if (overlay.thresholds[k] !== undefined) out.thresholds[k] = clampInt(overlay.thresholds[k], out.thresholds[k], min, max);
    }
  }
  if (overlay.permissions && typeof overlay.permissions === "object") {
    for (const cat of ["tools", "paths", "cli", "external_mcp"]) {
      if (!overlay.permissions[cat] || typeof overlay.permissions[cat] !== "object") continue;
      for (const [pat, dec] of Object.entries(overlay.permissions[cat])) {
        if (pat.startsWith("_") || !isValidDecision(dec)) continue;
        if (matchesCoreHardRedline(cat, pat) && dec !== "deny") continue;
        out.permissions[cat][pat] = dec;
      }
    }
  }
  return out;
}

export function loadHarnessConfig({ extRoot = "", configPath = "" } = {}) {
  const filePath = configPath || (extRoot ? path.join(extRoot, "harness.config.json") : "");
  let userCfg = null;
  const warnings = [];
  if (filePath && fs.existsSync(filePath)) {
    try {
      userCfg = JSON.parse(fs.readFileSync(filePath, "utf8"));
      const secrets = detectConfigSecrets(userCfg);
      if (secrets.length) warnings.push(`Potential secrets detected in config: ${secrets.join(", ")}`);
    } catch (err) { warnings.push(`Failed to parse ${filePath}: ${err.message}`); }
  }
  return { config: mergeHarnessConfigs(DEFAULT_HARNESS_CONFIG, userCfg), configPath: filePath, warnings };
}

const configCache = new Map();
export function loadHarnessConfigCached({ extRoot = "", configPath = "" } = {}) {
  const filePath = configPath || (extRoot ? path.join(extRoot, "harness.config.json") : "");
  if (!filePath) return loadHarnessConfig({ extRoot, configPath });
  let sig = "missing";
  try {
    const st = fs.statSync(filePath);
    sig = `${st.mtimeMs}:${st.size}`;
  } catch {}
  const hit = configCache.get(filePath);
  if (hit && hit.sig === sig) return hit.value;
  const value = loadHarnessConfig({ extRoot, configPath: filePath });
  configCache.set(filePath, { sig, value });
  return value;
}

export function evaluateRuleDecision(config, { category, target, tool = "" } = {}) {
  const normTarget = String(target || "").trim().replace(/\\/g, "/");
  if (matchesCoreHardRedline(category, normTarget)) {
    return { decision: "deny", matchedRule: "core_hard_redline", isCoreRedline: true };
  }
  const rules = config?.permissions?.[category] || {};
  // Check exact / glob matches (for cli .env, only match if STRICT_ENV_CLI_RE triggers)
  let matched = null;
  let matchedRule = null;
  for (const [pat, dec] of Object.entries(rules)) {
    if (!isValidDecision(dec)) continue;
    if (category === "cli" && (pat === "**/.env" || pat === "**/.env.*")) {
      if (STRICT_ENV_CLI_RE.test(normTarget)) { matched = dec; matchedRule = pat; }
      continue;
    }
    if (globToRegExp(pat).test(normTarget) || pat === normTarget) {
      matched = dec;
      matchedRule = pat;
    }
  }
  if (matched) return { decision: matched, matchedRule, isCoreRedline: false };
  if (category === "tools") return { decision: rules[normTarget] || "allow", matchedRule: normTarget, isCoreRedline: false };
  if (category === "external_mcp") return { decision: rules[normTarget] || config?.permissions?.tools?.ext_invoke || "ask", matchedRule: "default_ext", isCoreRedline: false };
  return { decision: "allow", matchedRule: "default", isCoreRedline: false };
}
