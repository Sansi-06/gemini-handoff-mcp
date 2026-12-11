import fs from "node:fs";
import path from "node:path";
import { atomicWriteFileSync } from "../store.mjs";
import { createCliRunner } from "./cli-run.mjs";
import { isValidDecision, loadHarnessConfigCached, matchesCoreHardRedline } from "./config-loader.mjs";
import { createExtInvoker } from "./ext-invoke.mjs";
import { buildExtIndex, ensureExtIndexFresh, safeSchemaFilename } from "./index-builder.mjs";
import { loadAllExtensions, setPluginEnabled } from "./plugin-loader.mjs";
import { createPolicyHooks } from "./policy-hooks.mjs";

const EXCLUSIONS = {
  workspace_brief: "When NOT to use: skip when mounts/OS/queue are already known; use batch_search to search and read_slices to read files/outlines.",
  batch_search: "When NOT to use: do not read files/outlines (use read_slices) or execute/edit (use cli_run/apply_edits).",
  read_slices: "When NOT to use: do not search unknown files (use batch_search), do not edit (use apply_edits), and never read blocked secrets.",
  apply_edits: "When NOT to use: always read_slices first; never write to ro mounts or secrets; use cli_run/ext_invoke for commands/external MCP.",
  handoff_task: "When NOT to use: skip for ordinary local reads/edits/CLI; reserve for cross-device task handoff or report submission.",
};

export function enrichToolWithExclusions(tool) {
  const ex = EXCLUSIONS[tool.name];
  if (!ex || String(tool.description || "").includes("When NOT to use:")) return tool;
  return { ...tool, description: `${tool.description} ${ex}` };
}

export const EXT_STATIC_TOOLS = [
  {
    name: "ext_invoke",
    description: "Invoke a single tool or 1-10 step batch (parallel/sequence) on registered local stdio external MCP servers with env sandbox, policy hooks, and <UNTRUSTED_EXT_DATA> isolation. Read ext/index.md & ext/schemas/<server>.json first. When NOT to use: do not use for built-in workspace files or shell commands.",
    annotations: { title: "Invoke External Local MCP Tool or Batch", readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    inputSchema: { type: "object", properties: { server: { type: "string" }, tool: { type: "string" }, args: {}, batch: { type: "array", minItems: 1, maxItems: 10 }, mode: { type: "string", enum: ["sequence", "parallel"] }, stop_on_error: { type: "boolean" }, return_mode: { type: "string", enum: ["all", "final"] }, timeout_ms: { type: "integer", minimum: 1000, maximum: 120000 }, approval_id: { type: "string" }, grant_scope: { type: "string", enum: ["once", "session", "persist", "deny_once"] }, payload_text: { type: "string" } }, additionalProperties: false },
  },
  {
    name: "cli_run",
    description: "Run a local CLI command via explicit 'pwsh' or 'bash' inside whitelisted workspace mounts (no cmd.exe or -EncodedCommand; --ignore-scripts enforced). Auto-backgrounds after 8s; >6KB writes to ext/logs/<job_id>.log. Pass kill_job_id alone to stop a job. When NOT to use: do not use for file reads/edits or external MCP calls.",
    annotations: { title: "Run Whitelisted Local CLI Command", readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    inputSchema: { type: "object", properties: { shell: { type: "string", enum: ["pwsh", "bash"] }, command: { type: "string" }, cwd: { type: "string" }, timeout_ms: { type: "integer", minimum: 100, maximum: 30000 }, kill_job_id: { type: "string" }, approval_id: { type: "string" }, grant_scope: { type: "string", enum: ["once", "session", "persist", "deny_once"] }, payload_text: { type: "string" } }, additionalProperties: false },
  },
];

export function handlePolicyGateResult(pre, { toolName, traceId = "", persistRuleFn = null } = {}) {
  if (!pre || pre.allowed) {
    if (pre?.should_persist && pre?.scope_key && typeof persistRuleFn === "function") persistRuleFn(pre.scope_key, "allow");
    return null;
  }
  const status = pre.needs_approval ? "approval_required" : "policy_blocked";
  const payload = {
    ok: false, status, tool: toolName, trace_id: traceId,
    error_code: pre.error_code || (pre.needs_approval ? "APPROVAL_REQUIRED" : "POLICY_DENIED"),
    message: pre.message || pre.user_summary || "Blocked by policy",
    ...(pre.approval_id ? { approval_id: pre.approval_id, expires_at: pre.expires_at, recommended_scope_key: pre.recommended_scope_key, allowed_scopes: pre.allowed_scopes, suggested_choices: pre.suggested_choices, user_summary: pre.user_summary, reissue_hint: pre.reissue_hint } : {}),
  };
  return { isError: !pre.needs_approval, status, hookRule: pre.matchedRule || null, approvalId: pre.approval_id || null, payload, text: JSON.stringify(payload) };
}

export function createExtBridge({ config, audit = null } = {}) {
  const extRoot = config.extRoot;
  fs.mkdirSync(extRoot, { recursive: true });
  const cfgPath = path.join(extRoot, "harness.config.json");
  const { config: harnessCfg } = loadHarnessConfigCached({ extRoot, configPath: cfgPath });
  const hooks = createPolicyHooks({ config: harnessCfg, configPath: cfgPath, extRoot });
  const invoker = createExtInvoker({ extRoot, maxConcurrent: config.extMaxConcurrent || 4, idleMs: config.extIdleMs || 120_000, inlineBudgetBytes: config.inlineBudgetBytes || 8800 });
  const cliRunner = createCliRunner({ extRoot, allowedRoots: [config.filesRoot, config.notesRoot, config.reposRoot, extRoot].filter(Boolean), syncTimeoutMs: config.extCliSyncTimeoutMs || 8_000, inlineMaxBytes: config.extCliInlineMaxBytes || 6_144 });

  ensureExtIndexFresh(extRoot, { force: true });

  function persistHarnessRule(scopeKey, decision) {
    let cur = {};
    try { cur = JSON.parse(fs.readFileSync(cfgPath, "utf8")); } catch {}
    cur.permissions ||= {};
    if (scopeKey.startsWith("ext:")) { cur.permissions.external_mcp ||= {}; cur.permissions.external_mcp[scopeKey.slice(4)] = decision; }
    else if (scopeKey.startsWith("cli:")) { cur.permissions.cli ||= {}; cur.permissions.cli[`${scopeKey.slice(4)}*`] = decision; }
    else if (scopeKey.startsWith("path:")) { cur.permissions.paths ||= {}; cur.permissions.paths[scopeKey.slice(5)] = decision; }
    else if (scopeKey.startsWith("tools.")) { cur.permissions.tools ||= {}; cur.permissions.tools[scopeKey.slice(6)] = decision; }
    atomicWriteFileSync(cfgPath, `${JSON.stringify(cur, null, 2)}\n`);
    hooks.reloadIfChanged();
  }

  return {
    listTools: () => EXT_STATIC_TOOLS,
    getExtMountSpec: () => ({ name: "ext", path: extRoot, mode: "ro", legacy: false }),
    refreshIndex: (opts) => ensureExtIndexFresh(extRoot, opts),
    persistHarnessRule,
    runPreToolHook: (tool, args, ctx) => hooks.preToolUse({ tool, args, approval_id: args?.approval_id, grant_scope: args?.grant_scope || "once", sessionId: ctx?.sessionId || "" }),
    async callTool(name, args = {}, ctx = {}) {
      const pre = hooks.preToolUse({ tool: name, command: args?.command, server: args?.server, args, approval_id: args?.approval_id, grant_scope: args?.grant_scope || "once", sessionId: ctx?.sessionId || "" });
      const gated = handlePolicyGateResult(pre, { toolName: name, traceId: ctx?.traceId, persistRuleFn: persistHarnessRule });
      if (gated) return { isError: gated.isError, text: gated.text };
      if (name === "ext_invoke") {
        const res = await invoker.invoke(args);
        ensureExtIndexFresh(extRoot, { force: false });
        return res;
      }
      if (name === "cli_run") {
        const res = await cliRunner.run(args);
        return { isError: !res.ok, text: JSON.stringify(res) };
      }
      return { isError: true, text: `Unknown ext tool: ${name}` };
    },
    getCatalog() {
      const ext = loadAllExtensions(extRoot);
      const schemasDir = path.join(extRoot, "schemas");
      const mcp_servers = Object.keys(ext.mcpServers).map((name) => {
        const sp = path.join(schemasDir, safeSchemaFilename(name));
        let tool_count = 0;
        if (fs.existsSync(sp)) try { tool_count = Number(JSON.parse(fs.readFileSync(sp, "utf8")).tool_count || 0); } catch {}
        return { name, ready: tool_count > 0, tool_count };
      });
      return { enabled: true, skills: ext.skills.map(({ name, description, plugin }) => ({ name, description, plugin })), plugins: ext.plugins.map(({ id, name, description, enabled, skills, mcpServers }) => ({ id, name, description, enabled, skills, mcpServers })), mcp_servers };
    },
    togglePlugin(pluginId, enabled) {
      if (!pluginId) return { ok: false, message: "plugin_id is required" };
      setPluginEnabled(extRoot, pluginId, enabled);
      buildExtIndex(extRoot);
      return { ok: true, plugin_id: pluginId, enabled: Boolean(enabled) };
    },
    updatePolicyRule({ category, pattern, decision }) {
      if (!["tools", "paths", "cli", "external_mcp"].includes(category) || !pattern || !isValidDecision(decision)) {
        return { ok: false, message: "Invalid category, pattern, or decision" };
      }
      if (matchesCoreHardRedline(category, pattern) && decision !== "deny") {
        return { ok: false, error_code: "CORE_REDLINE_LOCKED", message: `Cannot relax core hard redline: ${pattern}` };
      }
      let cur = {};
      try { cur = JSON.parse(fs.readFileSync(cfgPath, "utf8")); } catch {}
      cur.permissions ||= {};
      cur.permissions[category] ||= {};
      cur.permissions[category][pattern] = decision;
      atomicWriteFileSync(cfgPath, `${JSON.stringify(cur, null, 2)}\n`);
      hooks.reloadIfChanged();
      return { ok: true, category, pattern, decision };
    },
    listJobs: () => cliRunner.listJobs(),
    getJob: (id) => cliRunner.getJob(id),
    getPoolStatus: () => invoker.getPoolStatus(),
    getPendingApprovals: () => hooks.getPendingApprovals(),
    getPolicyStats: () => hooks.getStats(),
    close: async () => { await Promise.all([invoker.closeAll(), cliRunner.shutdownAll()]); },
  };
}
