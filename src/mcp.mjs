import crypto from "node:crypto";
import { APP_VERSION, resolveAccountByPathKey } from "./config.mjs";
import { SlidingWindowRateLimiter } from "./harness.mjs";
import { readRawBody, sendJson, sendText } from "./http-utils.mjs";
import { getBaseUrl, verifyBearerToken } from "./oauth.mjs";
import { createCompactToolRegistry } from "./tools-compact.mjs";

const MCP_MAX_BODY_BYTES = 3 * 1024 * 1024;
const SUPPORTED_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const DEFAULT_VERSION = "2025-11-25";
const DEFAULT_SESSION_TTL_MS = 20 * 60 * 1000;
const DEFAULT_ZERO_CALL_SESSION_TTL_MS = 5 * 60 * 1000;
const DEFAULT_MAX_SESSIONS = 256;

const COMPACT_INSTRUCTIONS = [
  `Gemini Handoff MCP v${APP_VERSION} (batched workspace & handoff base).`,
  "1. Start with `workspace_brief` for a <=1.5 KB snapshot of mounts (ro/rw), tree, git status, and queue.",
  "2. Batch queries in `batch_search` (up to 20), map large files with `quick_outline`, then fetch exact ranges with `read_slices` (<=8.8 KB cap).",
  "3. Edit writable (rw) mounts via `apply_edits` (atomic multi-file hunks + automatic pre-write snapshots).",
  "4. Use `handoff_task` (`action='pull'` / `'push'`) for 1-call task pickup and submission.",
].join(" ");

const MCP_RESOURCES = [
  { uri: "bridge://harness/status", name: "Harness & Workspace Status", description: "Live snapshot of mounts, queue counts, redaction toggle, and telemetry.", mimeType: "application/json" },
  { uri: "bridge://tasks/queue", name: "Active Task Queue", description: "Current pending, in_progress, needs_input, and proposed tasks.", mimeType: "application/json" },
];

const MCP_PROMPTS = [
  { name: "execute_task", description: "Compact protocol to pull, inspect, edit, and submit a Gemini Handoff task.", arguments: [{ name: "task_id", description: "Optional task ID.", required: false }] },
  { name: "workspace_briefing", description: "Inspect current mounts, git status, and task queue in one call.", arguments: [] },
];

function rpcError(id, code, message, data) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message, ...(data !== undefined ? { data } : {}) } };
}
function rpcResult(id, result) {
  return { jsonrpc: "2.0", id, result };
}
function negotiateVersion(requested) {
  return typeof requested === "string" && SUPPORTED_VERSIONS.includes(requested) ? requested : DEFAULT_VERSION;
}

export function createMcpHandler({ store, oauth, config, audit, snapshots }) {
  const sessions = new Map();
  const sessionTtlMs = config.sessionTtlMs ?? DEFAULT_SESSION_TTL_MS;
  const zeroCallSessionTtlMs = config.zeroCallSessionTtlMs ?? DEFAULT_ZERO_CALL_SESSION_TTL_MS;
  const maxSessions = config.maxSessions ?? DEFAULT_MAX_SESSIONS;
  const toolRateLimiter = new SlidingWindowRateLimiter({ maxRequests: config.maxToolCallsPerMinute ?? 120, windowMs: 60 * 1000 });
  const pathAuthFailureLimiter = new SlidingWindowRateLimiter({ maxRequests: config.oauthMaxFailedAuth ?? 15, windowMs: 15 * 60 * 1000 });

  function pruneSessions() {
    const now = Date.now();
    for (const [id, rec] of sessions) {
      if (rec.lastSeenAt < (rec.toolCalls === 0 ? now - zeroCallSessionTtlMs : now - sessionTtlMs)) sessions.delete(id);
    }
    while (sessions.size > maxSessions) {
      const oldestKey = sessions.keys().next().value;
      if (!oldestKey) break;
      sessions.delete(oldestKey);
    }
  }

  const sweepTimer = setInterval(pruneSessions, 60 * 1000);
  sweepTimer.unref?.();

  function getSessionSummary({ includeDetails = false, actorFilter = "" } = {}) {
    pruneSessions();
    if (!includeDetails) {
      let count = 0;
      for (const rec of sessions.values()) if (!actorFilter || rec.actor === actorFilter) count += 1;
      return { active_count: count };
    }
    const list = [];
    for (const [id, rec] of sessions) {
      if (actorFilter && rec.actor !== actorFilter) continue;
      list.push({ session_id: id, actor: rec.actor, client_name: rec.clientName, protocol_version: rec.protocolVersion, tool_calls: rec.toolCalls, created_at: new Date(rec.createdAt).toISOString(), last_seen_at: new Date(rec.lastSeenAt).toISOString() });
    }
    return { active_count: list.length, sessions: list.slice(-20) };
  }

  const registry = createCompactToolRegistry({ store, config, audit, snapshots, getSessionSummary });

  async function handleMessage(msg, req, reqContext) {
    if (!msg || typeof msg !== "object" || Array.isArray(msg) || msg.jsonrpc !== "2.0") {
      return { response: rpcError(null, -32600, "Invalid JSON-RPC 2.0 request") };
    }
    const hasId = Object.prototype.hasOwnProperty.call(msg, "id");
    const method = msg.method;
    if (typeof method !== "string" || !method) return { response: hasId ? rpcError(msg.id, -32600, "Missing JSON-RPC method") : null };
    if (!hasId) return { response: null };

    const params = msg.params ?? {};
    switch (method) {
      case "initialize": {
        pruneSessions();
        const version = negotiateVersion(params.protocolVersion);
        const sessionId = crypto.randomUUID();
        const now = Date.now();
        sessions.set(sessionId, { protocolVersion: version, actor: reqContext.actor, clientName: String(params?.clientInfo?.name || "unknown-mcp-client").slice(0, 100), createdAt: now, lastSeenAt: now, toolCalls: 0 });
        return {
          sessionId, protocolVersion: version,
          response: rpcResult(msg.id, {
            protocolVersion: version,
            capabilities: { tools: { listChanged: false }, resources: { listChanged: false }, prompts: { listChanged: false } },
            serverInfo: { name: "gemini-handoff-mcp", version: APP_VERSION },
            instructions: COMPACT_INSTRUCTIONS,
          }),
        };
      }
      case "ping": return { response: rpcResult(msg.id, {}) };
      case "tools/list": return { response: rpcResult(msg.id, { tools: registry.listTools() }) };
      case "tools/call": {
        if (typeof params.name !== "string" || !params.name) return { response: rpcError(msg.id, -32602, "Invalid params: 'name'") };
        if (params.arguments !== undefined && (typeof params.arguments !== "object" || params.arguments === null || Array.isArray(params.arguments))) {
          return { response: rpcError(msg.id, -32602, "Invalid params: 'arguments'") };
        }
        const quota = toolRateLimiter.consume(reqContext.actor);
        if (!quota.allowed) {
          return { response: rpcResult(msg.id, { content: [{ type: "text", text: `Policy blocked (${params.name}): Rate limit exceeded.` }], isError: true }) };
        }
        if (reqContext.sessionRecord) reqContext.sessionRecord.toolCalls += 1;
        const toolResult = await registry.callTool(params.name, params.arguments ?? {}, reqContext);
        return { response: rpcResult(msg.id, { content: [{ type: "text", text: toolResult.text }], ...(toolResult.isError ? { isError: true } : {}) }) };
      }
      case "resources/list": return { response: rpcResult(msg.id, { resources: MCP_RESOURCES }) };
      case "resources/read": {
        const uri = params?.uri;
        if (typeof uri !== "string" || !uri) return { response: rpcError(msg.id, -32602, "Invalid params: 'uri'") };
        const isAdmin = reqContext.authMode === "admin";
        const scopedAccount = isAdmin || config?.tenantIsolation === false ? "" : reqContext.account;
        if (uri === "bridge://harness/status") {
          const status = await registry.buildWorkspaceStatus({ includeHostPaths: false, includeAdminMeta: isAdmin, account: scopedAccount, actor: reqContext.actor });
          return { response: rpcResult(msg.id, { contents: [{ uri, mimeType: "application/json", text: JSON.stringify(status, null, 2) }] }) };
        }
        if (uri === "bridge://tasks/queue") {
          const queue = await store.getQueueStats({ account: scopedAccount });
          return { response: rpcResult(msg.id, { contents: [{ uri, mimeType: "application/json", text: JSON.stringify(queue, null, 2) }] }) };
        }
        return { response: rpcError(msg.id, -32602, `Unknown resource URI: ${uri}`) };
      }
      case "prompts/list": return { response: rpcResult(msg.id, { prompts: MCP_PROMPTS }) };
      case "prompts/get": {
        const promptName = params?.name;
        const promptArgs = params?.arguments ?? {};
        if (promptName === "execute_task") {
          const taskId = String(promptArgs.task_id || "").trim();
          const step1 = taskId ? `1. Call handoff_task(action="pull", task_id="${taskId}", claim=true).` : `1. Call handoff_task(action="pull", status="pending", claim=true).`;
          return { response: rpcResult(msg.id, { description: "Compact task execution workflow", messages: [{ role: "user", content: { type: "text", text: [step1, "2. Use batch_search / quick_outline / read_slices.", "3. Use apply_edits for atomic edits.", "4. Finish with handoff_task(action='push', mode='submit', ...)."].join("\n") } }] }) };
        }
        if (promptName === "workspace_briefing") {
          return { response: rpcResult(msg.id, { description: "Workspace briefing", messages: [{ role: "user", content: { type: "text", text: "Call workspace_brief() and summarize mounts and queue." } }] }) };
        }
        return { response: rpcError(msg.id, -32602, `Unknown prompt: ${promptName}`) };
      }
      default: return { response: rpcError(msg.id, -32601, `Method not found: ${method}`) };
    }
  }

  async function handleMcpRequest(req, res, options = {}) {
    let auth;
    if (options.pathKey !== undefined) {
      const peerKey = String(req.socket?.remoteAddress || "unknown").slice(0, 64);
      const failStatus = pathAuthFailureLimiter.peek(peerKey);
      if (failStatus.limit > 0 && failStatus.remaining <= 0) { sendJson(res, 429, { error: "too_many_requests" }, { "Retry-After": "900" }); return; }
      const matched = resolveAccountByPathKey(options.pathKey, config);
      if (!matched) { pathAuthFailureLimiter.consume(peerKey); sendJson(res, 403, { error: "forbidden", message: "Invalid MCP account key" }); return; }
      auth = { ok: true, mode: "path_key", scope: "mcp:tools", accountId: matched.name };
    } else {
      auth = verifyBearerToken(req, config, oauth);
      if (!auth.ok) {
        const base = getBaseUrl(req, config);
        sendJson(res, 401, { error: "unauthorized", message: "Valid Bearer token required" }, { "WWW-Authenticate": `Bearer resource_metadata="${base}/.well-known/oauth-protected-resource/mcp", scope="mcp:tools"` });
        return;
      }
    }
    const account = auth.accountId || (auth.mode === "admin" ? "admin" : "default");
    const actor = auth.mode === "admin" ? "admin" : `gemini_app:${account}`;

    if (req.method === "GET") { sendJson(res, 405, { error: "method_not_allowed" }, { Allow: "POST, DELETE, OPTIONS" }); return; }
    if (req.method === "DELETE") {
      const sessionId = req.headers["mcp-session-id"];
      if (typeof sessionId === "string" && sessionId && sessions.get(sessionId)?.actor === actor) sessions.delete(sessionId);
      sendText(res, 204, "");
      return;
    }
    if (req.method !== "POST") { sendJson(res, 405, { error: "method_not_allowed" }, { Allow: "POST, DELETE, OPTIONS" }); return; }

    const rawBody = await readRawBody(req, MCP_MAX_BODY_BYTES);
    let parsed;
    try { parsed = JSON.parse(rawBody); } catch { sendJson(res, 400, rpcError(null, -32700, "Parse error")); return; }

    pruneSessions();
    const headerSessionId = typeof req.headers["mcp-session-id"] === "string" ? req.headers["mcp-session-id"] : "";
    const candidateSession = headerSessionId ? sessions.get(headerSessionId) : null;
    const sessionRecord = candidateSession && candidateSession.actor === actor ? candidateSession : null;
    if (sessionRecord) { sessionRecord.lastSeenAt = Date.now(); sessions.delete(headerSessionId); sessions.set(headerSessionId, sessionRecord); }

    const headerProtocol = req.headers["mcp-protocol-version"];
    const activeProtocolVersion = negotiateVersion(typeof headerProtocol === "string" ? headerProtocol : sessionRecord?.protocolVersion);
    const reqContext = { actor, account, authMode: auth.mode, sessionId: sessionRecord ? headerSessionId : null, sessionRecord, traceId: crypto.randomBytes(6).toString("hex") };

    if (Array.isArray(parsed)) {
      if (parsed.length === 0) { sendJson(res, 400, rpcError(null, -32600, "Empty batch")); return; }
      const responses = [];
      let newSessionId = null;
      let negotiatedProto = activeProtocolVersion;
      for (const item of parsed) {
        const outcome = await handleMessage(item, req, reqContext);
        if (outcome.sessionId) newSessionId = outcome.sessionId;
        if (outcome.protocolVersion) negotiatedProto = outcome.protocolVersion;
        if (outcome.response) responses.push(outcome.response);
      }
      const headers = { "MCP-Protocol-Version": negotiatedProto, ...(newSessionId ? { "Mcp-Session-Id": newSessionId } : sessionRecord && headerSessionId ? { "Mcp-Session-Id": headerSessionId } : {}) };
      if (responses.length === 0) { res.writeHead(202, headers); res.end(); return; }
      sendJson(res, 200, responses, headers);
      return;
    }

    const outcome = await handleMessage(parsed, req, reqContext);
    const headers = { "MCP-Protocol-Version": outcome.protocolVersion || activeProtocolVersion, ...(outcome.sessionId ? { "Mcp-Session-Id": outcome.sessionId } : sessionRecord && headerSessionId ? { "Mcp-Session-Id": headerSessionId } : {}) };
    if (!outcome.response) { res.writeHead(202, headers); res.end(); return; }
    if (outcome.response.error && (outcome.response.id === null || outcome.response.id === undefined)) { sendJson(res, 400, outcome.response, headers); return; }
    sendJson(res, 200, outcome.response, headers);
  }

  handleMcpRequest.registry = registry;
  handleMcpRequest.getSessionSummary = getSessionSummary;
  handleMcpRequest.pruneSessions = pruneSessions;
  handleMcpRequest.stop = () => clearInterval(sweepTimer);
  return handleMcpRequest;
}
