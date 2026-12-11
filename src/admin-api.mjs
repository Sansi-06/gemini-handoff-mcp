import fs from "node:fs/promises";
import path from "node:path";
import { APP_VERSION, resolveTenantFilesRoot } from "./config.mjs";
import { HttpError, extractBearerToken, readJsonBody, readRawBody, sendJson, sendText } from "./http-utils.mjs";
import { isLikelyBinary, resolveSandboxedPath, timingSafeEqualStr } from "./security.mjs";
import { atomicWriteBuffer } from "./store.mjs";

const JSON_MAX = 3 * 1024 * 1024;
const SYNC_MAX = 2 * 1024 * 1024;

function safeDecode(seg) {
  try { return decodeURIComponent(seg); }
  catch { throw new HttpError(400, "Invalid URL encoding"); }
}

function resolveBucketRoot(bucket, config, account = "default") {
  if (bucket === "files") return resolveTenantFilesRoot(config, account);
  if (bucket === "notes") return config.notesRoot;
  if (bucket === "repos") return config.reposRoot;
  return null;
}

const lastScanCache = new WeakMap();

export async function handleAdminApiRequest(
  req,
  res,
  url,
  config,
  store,
  {
    audit,
    snapshots = null,
    localAgent = null,
    localChannel = null,
    extBridge = null,
    pairing = null,
    selfEvolve = null,
    scanLocalExtensions = null,
    importSelectedExtensions = null,
  } = {},
) {
  const p = url.pathname;
  if (!p.startsWith("/api/")) return false;

  if (p === "/api/health" && req.method === "GET") {
    const ch = localChannel?.getStatus?.() || { enabled: false, online: false, online_count: 0 };
    sendJson(res, 200, {
      ok: true, service: "gemini-handoff-mcp", version: APP_VERSION,
      mcp_profile: config.mcpProfile || "compact", redaction_enabled: Boolean(config.redactionEnabled),
      local_agent_enabled: Boolean(config.localAgentEnabled), inline_budget_bytes: config.inlineBudgetBytes || 8800,
      local_online: Boolean(ch.online), local_channel: { enabled: Boolean(ch.enabled), online: Boolean(ch.online), online_count: Number(ch.online_count || 0) },
    }, {}, req);
    return true;
  }

  const token = extractBearerToken(req);
  if (!token || !timingSafeEqualStr(token, config.adminToken)) {
    sendJson(res, 401, { error: "unauthorized", message: "Valid ADMIN_TOKEN Bearer token is required" }, {}, req);
    return true;
  }

  if (p === "/api/pair") {
    if (!pairing) { sendJson(res, 503, { error: "pairing_unavailable" }, {}, req); return true; }
    if (req.method === "GET") {
      sendJson(res, 200, { ok: true, active_count: pairing.activeCount(), ttl_ms: pairing.ttlMs }, {}, req);
      return true;
    }
    if (req.method === "POST") {
      const b = await readJsonBody(req, 32 * 1024);
      const rec = pairing.issue({
        publicUrl: b?.public_url || config.publicBaseUrl || "",
        mcpPath: b?.mcp_path || "/mcp",
        account: b?.account || "default",
        mode: b?.mode || (config.publicBaseUrl ? "persistent" : "trial"),
      });
      sendJson(res, 201, { ok: true, ...rec }, {}, req);
      return true;
    }
  }
  if (p === "/api/pair/redeem" && req.method === "POST") {
    if (!pairing) { sendJson(res, 503, { error: "pairing_unavailable" }, {}, req); return true; }
    const b = await readJsonBody(req, 16 * 1024);
    const out = pairing.redeem(b?.code || "");
    sendJson(res, out.ok ? 200 : 400, out, {}, req);
    return true;
  }

  if (p === "/api/ext/scan" && (req.method === "GET" || req.method === "POST")) {
    if (typeof scanLocalExtensions !== "function") { sendJson(res, 404, { error: "scanner_unavailable" }, {}, req); return true; }
    const b = req.method === "POST" ? await readJsonBody(req, 64 * 1024) : {};
    const home = b?.home || url.searchParams.get("home") || undefined;
    const scanResult = await scanLocalExtensions({ home });
    lastScanCache.set(config, scanResult);
    sendJson(res, 200, { ok: true, ...scanResult }, {}, req);
    return true;
  }
  if (p === "/api/ext/import" && req.method === "POST") {
    if (typeof importSelectedExtensions !== "function") { sendJson(res, 404, { error: "importer_unavailable" }, {}, req); return true; }
    const b = await readJsonBody(req, JSON_MAX);
    const selectedUids = Array.isArray(b?.selected_uids) ? b.selected_uids : Array.isArray(b?.uids) ? b.uids : [];
    if (!selectedUids.length) throw new HttpError(400, "Body must contain non-empty 'selected_uids' array");
    const scanResult = b?.scan_result || lastScanCache.get(config) || (typeof scanLocalExtensions === "function" ? await scanLocalExtensions({ home: b?.home }) : { candidates: [] });
    const out = await importSelectedExtensions({ extRoot: config.extRoot, selectedUids, scanResult });
    extBridge?.refreshIndex?.({ force: true });
    sendJson(res, 200, out, {}, req);
    return true;
  }

  if (p === "/api/proposals" && req.method === "GET") {
    if (!selfEvolve) { sendJson(res, 503, { error: "self_evolve_unavailable" }, {}, req); return true; }
    const proposals = await selfEvolve.listProposals(Number(url.searchParams.get("limit") || 30));
    sendJson(res, 200, { ok: true, count: proposals.length, proposals }, {}, req);
    return true;
  }
  const propApply = p.match(/^\/api\/proposals\/([^/]+)\/apply$/);
  if (propApply && req.method === "POST") {
    if (!selfEvolve) { sendJson(res, 503, { error: "self_evolve_unavailable" }, {}, req); return true; }
    const out = await selfEvolve.applyProposal(safeDecode(propApply[1]));
    sendJson(res, out.ok ? 200 : 400, out, {}, req);
    return true;
  }

  if (p === "/api/ext/catalog" && req.method === "GET") {
    if (!extBridge?.getCatalog) { sendJson(res, 404, { error: "ext_unavailable" }, {}, req); return true; }
    sendJson(res, 200, extBridge.getCatalog(), {}, req, { etag: true });
    return true;
  }
  if (p === "/api/ext/plugins/toggle" && req.method === "POST") {
    if (!extBridge?.togglePlugin) { sendJson(res, 404, { error: "ext_unavailable" }, {}, req); return true; }
    const b = await readJsonBody(req, JSON_MAX);
    const out = extBridge.togglePlugin(b?.plugin_id, b?.enabled);
    sendJson(res, out.ok ? 200 : 400, out, {}, req);
    return true;
  }
  if (p === "/api/ext/policy/rule" && req.method === "POST") {
    if (!extBridge?.updatePolicyRule) { sendJson(res, 404, { error: "ext_unavailable" }, {}, req); return true; }
    const b = await readJsonBody(req, JSON_MAX);
    const out = extBridge.updatePolicyRule(b || {});
    sendJson(res, out.ok ? 200 : out.error_code === "CORE_REDLINE_LOCKED" ? 403 : 400, out, {}, req);
    return true;
  }
  if (p === "/api/redaction") {
    if (req.method === "GET") { sendJson(res, 200, { redaction_enabled: Boolean(config.redactionEnabled) }, {}, req); return true; }
    if (req.method === "PUT" || req.method === "POST") {
      const b = await readJsonBody(req, 16 * 1024);
      if (typeof b?.enabled !== "boolean") throw new HttpError(400, "Body must contain boolean 'enabled'");
      config.redactionEnabled = b.enabled;
      audit?.setRedactionEnabled?.(b.enabled);
      sendJson(res, 200, { ok: true, redaction_enabled: config.redactionEnabled }, {}, req);
      return true;
    }
  }
  if (p === "/api/metrics" && req.method === "GET") {
    sendJson(res, 200, audit ? audit.getMetrics() : {}, {}, req);
    return true;
  }
  if (p === "/api/snapshots" && req.method === "GET") {
    const list = snapshots ? await snapshots.list({ limit: Number(url.searchParams.get("limit") || 30) }) : [];
    sendJson(res, 200, { count: list.length, snapshots: list }, {}, req);
    return true;
  }
  const snapRestore = p.match(/^\/api\/snapshots\/([^/]+)\/restore$/);
  if (snapRestore && req.method === "POST") {
    if (!snapshots) throw new HttpError(503, "Snapshots unavailable");
    const out = await snapshots.restore(safeDecode(snapRestore[1]));
    sendJson(res, 200, { ok: true, ...out }, {}, req);
    return true;
  }
  if (p === "/api/agent/status" && req.method === "GET") {
    sendJson(res, 200, localAgent ? localAgent.getStatus() : { enabled: false, configured_enabled: Boolean(config.localAgentEnabled), active_runs: [], pending_approvals: [] }, {}, req);
    return true;
  }
  if (p === "/api/agent/runs" && req.method === "GET") {
    const runs = localAgent ? await localAgent.listRuns({ limit: Number(url.searchParams.get("limit") || 30) }) : [];
    sendJson(res, 200, { count: runs.length, runs }, {}, req);
    return true;
  }
  if (p === "/api/tasks" && req.method === "GET") {
    const tasks = await store.listTasks({ status: url.searchParams.get("status") || "all", limit: Number(url.searchParams.get("limit") || 50), account: url.searchParams.get("account") || "" });
    sendJson(res, 200, { count: tasks.length, tasks }, {}, req);
    return true;
  }
  if (p === "/api/tasks" && req.method === "POST") {
    const b = await readJsonBody(req, JSON_MAX);
    const task = await store.createTask(b || {});
    sendJson(res, 201, { ok: true, task }, {}, req);
    return true;
  }
  const taskMatch = p.match(/^\/api\/tasks\/([^/]+)$/);
  if (taskMatch && req.method === "GET") {
    try { sendJson(res, 200, await store.getTask(safeDecode(taskMatch[1])), {}, req); }
    catch (err) { throw new HttpError(404, err.message); }
    return true;
  }
  const syncMatch = p.match(/^\/api\/sync\/(files|notes|repos)\/(.+)$/);
  if (syncMatch && req.method === "PUT") {
    const root = resolveBucketRoot(syncMatch[1], config, url.searchParams.get("account") || "default");
    const rel = syncMatch[2].split("/").map(safeDecode).join("/");
    const r = await resolveSandboxedPath(root, rel);
    const raw = await readRawBody(req, SYNC_MAX);
    const buf = Buffer.from(raw, "utf8");
    if (isLikelyBinary(buf)) throw new HttpError(400, "Binary sync not supported");
    await atomicWriteBuffer(r.fullPath, buf);
    sendJson(res, 200, { ok: true, path: `${syncMatch[1]}/${r.relPath}`, bytes: buf.length }, {}, req);
    return true;
  }
  if (syncMatch && req.method === "GET") {
    const root = resolveBucketRoot(syncMatch[1], config, url.searchParams.get("account") || "default");
    const rel = syncMatch[2].split("/").map(safeDecode).join("/");
    const r = await resolveSandboxedPath(root, rel, { mustExist: true });
    sendText(res, 200, await fs.readFile(r.fullPath, "utf8"), {}, req, { etag: true });
    return true;
  }
  return false;
}
