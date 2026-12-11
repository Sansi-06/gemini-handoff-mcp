import crypto from "node:crypto";
import { evaluateRuleDecision, isEnvFileTarget, loadHarnessConfigCached, matchesCoreHardRedline } from "./config-loader.mjs";

export const HOOK_NODES = Object.freeze(["PreToolUse", "PostToolUse", "OnLoopError", "OnContextChange", "PreInstall"]);

const APPROVAL_META_KEYS = new Set(["approval_id", "grant_scope", "payload_text"]);
const READ_ONLY_TOOLS = new Set(["read_slices", "batch_search", "workspace_brief"]);

function canonicalizePayload(val) {
  if (val === null || typeof val !== "object") return JSON.stringify(val);
  if (Array.isArray(val)) return `[${val.map(canonicalizePayload).join(",")}]`;
  const keys = Object.keys(val).filter((k) => !APPROVAL_META_KEYS.has(k)).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizePayload(val[k])}`).join(",")}}`;
}

const hashPayload = (tool, args) => crypto.createHash("sha256").update(`${tool}:${canonicalizePayload(args || {})}`, "utf8").digest("hex");

function extractTargetPaths(args, targetPath) {
  const out = [];
  if (targetPath) out.push(String(targetPath));
  if (args?.path) out.push(String(args.path));
  for (const arr of [args?.edits, args?.slices, args?.requests]) {
    if (Array.isArray(arr)) for (const item of arr) if (item?.path) out.push(String(item.path));
  }
  return [...new Set(out)];
}

function buildChoices(isForceAsk, scopeKey) {
  if (isForceAsk) {
    return [
      { scope: "once", label: "Allow once" },
      { scope: "deny_once", label: "Deny" },
    ];
  }
  return [
    { scope: "once", label: "Allow once" },
    { scope: "session", label: `Allow for session (${scopeKey})` },
    { scope: "persist", label: `Always allow (${scopeKey})` },
    { scope: "deny_once", label: "Deny" },
  ];
}

export function createPolicyHooks({ config, configPath = "", extRoot = "", nowFn = () => Date.now() } = {}) {
  let activeConfig = config;
  const approvals = new Map();
  const sessionGrants = new Set();
  const loopCounters = new Map();

  function reloadIfChanged() {
    if (!configPath && !extRoot) return activeConfig;
    activeConfig = loadHarnessConfigCached({ extRoot, configPath }).config;
    return activeConfig;
  }

  function pruneApprovals() {
    const now = nowFn();
    for (const [id, rec] of approvals) if (rec.expiresAt <= now) approvals.delete(id);
  }

  function issueApproval({ tool, args, decision, scopeKey, targetSummary, isEnv = false }) {
    pruneApprovals();
    const now = nowFn();
    const isForce = decision === "force_ask";
    const ttl = isForce
      ? Math.min(300_000, activeConfig?.thresholds?.force_ask_ttl_ms ?? 300_000)
      : (activeConfig?.thresholds?.approval_ttl_ms ?? 1_200_000);
    const id = `apr_${crypto.randomBytes(6).toString("hex")}`;
    const allowedScopes = isForce ? ["once", "deny_once"] : (isEnv ? ["once", "session", "deny_once"] : ["once", "session", "persist", "deny_once"]);
    const rec = {
      id, tool, decision, scopeKey, isEnv,
      payloadHash: hashPayload(tool, args),
      issuedAt: now, expiresAt: now + ttl,
      used: false, allowedScopes,
      summary: targetSummary || `${tool} (${scopeKey})`,
    };
    approvals.set(id, rec);
    return {
      allowed: false,
      needs_approval: true,
      decision,
      approval_id: id,
      expires_at: rec.expiresAt,
      recommended_scope_key: scopeKey,
      allowed_scopes: allowedScopes,
      suggested_choices: buildChoices(isForce, scopeKey),
      user_summary: `Approval required for ${rec.summary}`,
      reissue_hint: `Retry with approval_id="${id}" and grant_scope`,
    };
  }

  function verifyApproval({ approvalId, grantScope = "once", tool, args, sessionId = "" }) {
    pruneApprovals();
    const rec = approvals.get(approvalId);
    if (!rec) return { ok: false, error_code: "APPROVAL_NOT_FOUND", message: "Approval ID not found or expired" };
    if (rec.used) return { ok: false, error_code: "APPROVAL_ALREADY_USED", message: "Approval ID already consumed" };
    const now = nowFn();
    const minDelay = activeConfig?.thresholds?.min_confirm_delay_ms ?? 1_000;
    if (now - rec.issuedAt < minDelay) {
      return { ok: false, error_code: "APPROVAL_TOO_FAST", message: `Wait ${Math.ceil((minDelay - (now - rec.issuedAt)) / 1000)}s before confirming` };
    }
    if (grantScope === "deny_once") {
      rec.used = true;
      return { ok: false, error_code: "APPROVAL_DENIED", message: "Action denied by user" };
    }
    if (rec.isEnv && grantScope === "persist") {
      return { ok: false, error_code: "APPROVAL_SCOPE_DENIED", message: "grant_scope='persist' is forbidden for .env targets" };
    }
    if (!rec.allowedScopes.includes(grantScope)) {
      return { ok: false, error_code: "APPROVAL_SCOPE_DENIED", message: `grant_scope='${grantScope}' is not allowed for ${rec.decision}` };
    }
    const actualHash = hashPayload(tool, args);
    if (actualHash !== rec.payloadHash) {
      return { ok: false, error_code: "APPROVAL_PAYLOAD_MISMATCH", message: "Request arguments do not match approved payload" };
    }
    rec.used = true;
    if (grantScope === "session") sessionGrants.add(`${sessionId}:${rec.scopeKey}`);
    return { ok: true, grantScope, scopeKey: rec.scopeKey, shouldPersist: grantScope === "persist" };
  }

  function preToolUse({ tool, command = "", targetPath = "", server = "", args = {}, approval_id = "", grant_scope = "once", sessionId = "" } = {}) {
    reloadIfChanged();
    const paths = extractTargetPaths(args, targetPath);
    const isConfigRead = READ_ONLY_TOOLS.has(tool) && paths.length > 0 && paths.every((p) => p.replace(/\\/g, "/").endsWith("ext/harness.config.json"));

    let decision = "allow";
    let matchedRule = "default";
    let scopeKey = `tools.${tool}`;
    let isEnv = false;

    if (tool === "cli_run" && command) {
      const ev = evaluateRuleDecision(activeConfig, { category: "cli", target: command });
      decision = ev.decision; matchedRule = ev.matchedRule;
      isEnv = isEnvFileTarget("cli", command);
      scopeKey = `cli:${String(command).trim().split(/\s+/).slice(0, 2).join(" ")}`;
    } else if (tool === "ext_invoke") {
      const srv = server || (Array.isArray(args?.batch) && new Set(args.batch.map((s) => s.server || args.server)).size === 1 ? (args.batch[0].server || args.server) : "");
      scopeKey = srv ? `ext:${srv}` : "tools.ext_invoke";
      const ev = evaluateRuleDecision(activeConfig, { category: "external_mcp", target: srv || "ext_invoke" });
      decision = ev.decision; matchedRule = ev.matchedRule;
    } else {
      for (const p of paths) {
        if (isConfigRead && p.replace(/\\/g, "/").endsWith("ext/harness.config.json")) continue;
        const ev = evaluateRuleDecision(activeConfig, { category: "paths", target: p });
        if (ev.isCoreRedline || ev.decision === "deny") return { allowed: false, decision: "deny", error_code: "POLICY_DENIED", matchedRule: ev.matchedRule, message: `Blocked by policy (${ev.matchedRule})` };
        if (ev.decision === "force_ask" || (ev.decision === "ask" && decision === "allow")) {
          decision = ev.decision; matchedRule = ev.matchedRule;
          isEnv = isEnv || isEnvFileTarget("paths", p);
          scopeKey = `path:${p}`;
        }
      }
      if (decision === "allow" && !isConfigRead) {
        const ev = evaluateRuleDecision(activeConfig, { category: "tools", target: tool });
        decision = ev.decision; matchedRule = ev.matchedRule;
      }
    }

    if (decision === "deny") return { allowed: false, decision: "deny", error_code: "POLICY_DENIED", matchedRule, message: `Blocked by policy (${matchedRule})` };
    if (decision === "allow") return { allowed: true, decision: "allow", matchedRule };
    if (decision === "ask" && sessionGrants.has(`${sessionId}:${scopeKey}`)) return { allowed: true, decision: "allow", matchedRule: "session_grant" };

    if (approval_id) {
      const v = verifyApproval({ approvalId: approval_id, grantScope: grant_scope, tool, args, sessionId });
      if (!v.ok) return { allowed: false, decision, error_code: v.error_code, message: v.message };
      return { allowed: true, decision: "allow", granted_scope: v.grantScope, scope_key: v.scopeKey, should_persist: v.shouldPersist };
    }
    return issueApproval({ tool, args, decision, scopeKey, targetSummary: command || paths[0] || scopeKey, isEnv });
  }

  function onLoopError({ tool, errorCode = "", errorMessage = "" } = {}) {
    const key = `${tool}:${errorCode || errorMessage || "error"}`;
    const count = (loopCounters.get(key) || 0) + 1;
    loopCounters.set(key, count);
    const limit = activeConfig?.thresholds?.loop_circuit_breaker ?? 3;
    const broken = count >= limit;
    return { count, limit, circuit_broken: broken, error_code: errorCode || (broken ? "LOOP_CIRCUIT_BROKEN" : "TOOL_ERROR") };
  }

  return {
    updateConfig(next) { activeConfig = next; },
    reloadIfChanged,
    getThresholds: () => ({ ...(activeConfig?.thresholds || {}) }),
    preToolUse,
    postToolUse: () => ({ ok: true }),
    onLoopError,
    onContextChange: () => ({ ok: true }),
    preInstall: (opts) => preToolUse({ ...opts, tool: "cli_run" }),
    grantSessionPermission: (sessionId, scopeKey) => sessionGrants.add(`${sessionId}:${scopeKey}`),
    revokeSessionPermission: (sessionId, scopeKey) => sessionGrants.delete(`${sessionId}:${scopeKey}`),
    resetLoopCounter: () => loopCounters.clear(),
    getPendingApprovals: () => {
      pruneApprovals();
      return [...approvals.values()].filter((a) => !a.used).map((a) => ({ approval_id: a.id, tool: a.tool, decision: a.decision, scope_key: a.scopeKey, summary: a.summary, expires_at: a.expiresAt }));
    },
    getStats: () => ({ pending_approvals: approvals.size, session_grants: sessionGrants.size, active_loop_counters: loopCounters.size }),
  };
}
