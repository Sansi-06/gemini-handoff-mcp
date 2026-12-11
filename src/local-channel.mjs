import crypto from "node:crypto";
import { extractBearerToken, readJsonBody, sendJson } from "./http-utils.mjs";
import { timingSafeEqualStr } from "./security.mjs";

const MAX_HELLO_BYTES = 64 * 1024;
const MAX_REPLY_BYTES = 4 * 1024 * 1024;

export function sanitizeNodeId(raw, fallback = "default") {
  const input = String(raw ?? "").trim();
  if (!input) return fallback;
  const ascii = input.toLowerCase().replace(/[^a-z0-9._-]+/g, "-").replace(/-+/g, "-").replace(/^[-._]+|[-._]+$/g, "").slice(0, 48);
  return ascii || `pc-${crypto.createHash("sha256").update(input, "utf8").digest("hex").slice(0, 6)}`;
}

export function createLocalChannelHub({
  tunnelToken = "",
  audit = null,
  heartbeatMs = 45_000,
  heartbeatTimeoutMs = null,
  defaultTimeoutMs = 45_000,
  conflictWindowMs = 5_000,
  conflictRetryAfterSec = 15,
  maxNodes = 16,
  maxKnownNodes = 256,
  authFailWindowMs = 60_000,
  authFailMaxAttempts = 10,
} = {}) {
  const token = String(tunnelToken || "").trim();
  const enabled = token.length >= 16;
  const safeHbMs = Math.max(20, Number(heartbeatMs) || 45_000);
  const safeHbTimeout = heartbeatTimeoutMs != null ? Math.max(safeHbMs, Number(heartbeatTimeoutMs) || safeHbMs * 3) : safeHbMs * 3;
  const safeConflictMs = Math.max(0, Number(conflictWindowMs) || 0);
  const safeRetrySec = Math.max(1, Math.trunc(Number(conflictRetryAfterSec) || 15));
  const safeMaxNodes = Math.max(1, Math.trunc(Number(maxNodes) || 16));

  const channels = new Map();
  const knownNodes = new Set();
  const pendingCalls = new Map();
  const authFailures = new Map();

  const isWritable = (ch) => Boolean(ch && ch.res && !ch.res.writableEnded && !ch.res.destroyed);
  const isOnline = (nodeId = "") => nodeId ? isWritable(channels.get(sanitizeNodeId(nodeId))) : [...channels.values()].some(isWritable);

  function rememberNode(id) {
    knownNodes.delete(id);
    knownNodes.add(id);
    while (knownNodes.size > maxKnownNodes) knownNodes.delete(knownNodes.values().next().value);
  }

  function recordAuthFail(ip, now) {
    const cutoff = now - authFailWindowMs;
    const list = (authFailures.get(ip) || []).filter((t) => t > cutoff);
    list.push(now);
    authFailures.set(ip, list);
    while (authFailures.size > 1024) authFailures.delete(authFailures.keys().next().value);
    return list;
  }

  function closeNodeChannel(nodeId, reason = "closed", targetId = null) {
    const clean = sanitizeNodeId(nodeId);
    const cur = channels.get(clean);
    if (!cur || (targetId && cur.id !== targetId)) return;
    channels.delete(clean);
    clearInterval(cur.heartbeatTimer);
    try { cur.res.end(); } catch {}
    audit?.log?.({ category: "local_channel", action: "detach", status: "ok", actor: `local_daemon:${clean}`, detail: { node_id: clean, reason } });
    for (const [rpcId, p] of pendingCalls.entries()) {
      if (p.nodeId !== clean) continue;
      pendingCalls.delete(rpcId);
      clearTimeout(p.timer);
      p.reject(Object.assign(new Error(`Local device '${clean}' disconnected (${reason}).`), { code: "LOCAL_DISCONNECTED", nodeId: clean }));
    }
  }

  const closeAll = (reason = "closed") => { for (const id of [...channels.keys()]) closeNodeChannel(id, reason); };

  function sanitizeMeta(body = {}) {
    const mounts = [];
    const seen = new Set();
    for (const m of Array.isArray(body?.mounts) ? body.mounts : []) {
      const name = String(m?.name || "").trim().slice(0, 64);
      if (name && !seen.has(name) && mounts.length < 32) { seen.add(name); mounts.push({ name, mode: m?.mode === "rw" ? "rw" : "ro" }); }
    }
    return {
      hostname: body?.hostname ? String(body.hostname).slice(0, 120) : null,
      platform: body?.platform ? String(body.platform).slice(0, 40) : null,
      mode: body?.mode ? String(body.mode).slice(0, 32) : null,
      active_leases: Number.isFinite(Number(body?.active_leases)) ? Math.max(0, Math.trunc(Number(body.active_leases))) : 0,
      connected_agents: [...new Set((Array.isArray(body?.connected_agents) ? body.connected_agents : []).map((a) => String(a || "").trim().slice(0, 64)).filter(Boolean))].slice(0, 16),
      mounts,
    };
  }

  function formatNode(ch) {
    return {
      node_id: ch.nodeId, online: isWritable(ch), connected_at: ch.connectedAt,
      last_pong_at: new Date(ch.lastPongAt).toISOString(), rtt_ms: ch.lastRttMs ?? null,
      ...ch.meta,
    };
  }

  const listNodes = () => [...channels.values()].filter(isWritable).map(formatNode);

  function resolveTarget(requestedNodeId = "") {
    if (requestedNodeId) {
      const clean = sanitizeNodeId(requestedNodeId);
      const ch = channels.get(clean);
      if (isWritable(ch)) return { ok: true, nodeId: clean, channel: ch };
      return { ok: false, code: "LOCAL_OFFLINE", message: `Local device '${clean}' is offline.` };
    }
    const online = [...channels.values()].filter(isWritable);
    if (!online.length) return { ok: false, code: "LOCAL_OFFLINE", message: "No local device is currently online." };
    if (online.length > 1) return { ok: false, code: "AMBIGUOUS_NODE", message: `Multiple devices online (${online.map((c) => c.nodeId).join(", ")}); specify node_id.` };
    return { ok: true, nodeId: online[0].nodeId, channel: online[0] };
  }

  function invoke(tool, args, { nodeId = "", timeoutMs = defaultTimeoutMs } = {}) {
    const resolved = resolveTarget(nodeId);
    if (!resolved.ok) return Promise.reject(Object.assign(new Error(resolved.message), { code: resolved.code }));
    const { channel } = resolved;
    const rpcId = `rpc_${crypto.randomBytes(6).toString("hex")}`;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pendingCalls.delete(rpcId);
        reject(Object.assign(new Error(`Local RPC '${tool}' timed out after ${timeoutMs}ms`), { code: "LOCAL_TIMEOUT", nodeId: channel.nodeId }));
      }, Math.max(500, Number(timeoutMs) || defaultTimeoutMs));
      timer.unref?.();
      pendingCalls.set(rpcId, { nodeId: channel.nodeId, resolve, reject, timer });
      channel.lastTxAt = Date.now();
      channel.res.write(`event: rpc\ndata: ${JSON.stringify({ id: rpcId, tool, args })}\n\n`);
    });
  }

  async function handleRequest(req, res, url) {
    if (!url.pathname.startsWith("/_tunnel/")) return false;
    if (!enabled) { sendJson(res, 404, { error: "tunnel_disabled" }, {}, req); return true; }
    const ip = String(req?.socket?.remoteAddress || "unknown");
    const now = Date.now();
    const recentFails = (authFailures.get(ip) || []).filter((t) => t > now - authFailWindowMs);
    if (recentFails.length >= authFailMaxAttempts) {
      sendJson(res, 429, { error: "too_many_requests" }, { "Retry-After": "60" }, req);
      return true;
    }
    const tok = extractBearerToken(req);
    if (!tok || !timingSafeEqualStr(tok, token)) {
      recordAuthFail(ip, now);
      sendJson(res, 401, { error: "unauthorized" }, {}, req);
      return true;
    }

    if (url.pathname === "/_tunnel/stream" && req.method === "GET") {
      const nodeId = sanitizeNodeId(url.searchParams.get("node_id") || "default");
      const instanceId = String(url.searchParams.get("instance_id") || "").slice(0, 64);
      const existing = channels.get(nodeId);
      if (existing && isWritable(existing)) {
        if (instanceId && existing.instanceId && instanceId !== existing.instanceId && now - existing.connectedAtMs < safeConflictMs) {
          sendJson(res, 409, { error: "node_conflict", node_id: nodeId }, { "Retry-After": String(safeRetrySec) }, req);
          return true;
        }
        closeNodeChannel(nodeId, "replaced", existing.id);
      }
      if (!channels.has(nodeId) && channels.size >= safeMaxNodes) {
        sendJson(res, 503, { error: "max_nodes_reached" }, {}, req);
        return true;
      }
      req.socket?.setNoDelay?.(true);
      req.setTimeout?.(0); res.setTimeout?.(0); req.socket?.setTimeout?.(0);
      const chId = `ch_${crypto.randomBytes(6).toString("hex")}`;
      res.writeHead(200, { "Content-Type": "text/event-stream", "Cache-Control": "no-cache, no-transform", Connection: "keep-alive", "X-Accel-Buffering": "no" });
      res.write(`event: connected\ndata: ${JSON.stringify({ channel_id: chId, node_id: nodeId, heartbeat_ms: safeHbMs })}\n\n`);
      const ch = { id: chId, nodeId, instanceId, res, connectedAt: new Date(now).toISOString(), connectedAtMs: now, lastPongAt: now, lastTxAt: now, lastRttMs: null, meta: sanitizeMeta({}) };
      // Idle-aware heartbeat: only ping if no traffic was sent recently
      ch.heartbeatTimer = setInterval(() => {
        if (!isWritable(ch)) return closeNodeChannel(nodeId, "stream_ended", chId);
        const t = Date.now();
        if (t - ch.lastPongAt > safeHbTimeout) return closeNodeChannel(nodeId, "heartbeat_timeout", chId);
        if (t - ch.lastTxAt >= safeHbMs * 0.8) {
          ch.lastTxAt = t;
          ch.res.write(`event: ping\ndata: ${JSON.stringify({ ts: t })}\n\n`);
        }
      }, safeHbMs);
      ch.heartbeatTimer.unref?.();
      channels.set(nodeId, ch);
      rememberNode(nodeId);
      req.on("close", () => closeNodeChannel(nodeId, "client_closed", chId));
      return true;
    }

    if (url.pathname === "/_tunnel/hello" && req.method === "POST") {
      const body = await readJsonBody(req, MAX_HELLO_BYTES);
      const nodeId = sanitizeNodeId(body?.node_id || "default");
      const ch = channels.get(nodeId);
      if (!ch || !isWritable(ch)) { sendJson(res, 404, { error: "node_not_connected" }, {}, req); return true; }
      ch.meta = sanitizeMeta(body);
      ch.lastPongAt = Date.now();
      sendJson(res, 200, { ok: true, node_id: nodeId }, {}, req);
      return true;
    }

    if (url.pathname === "/_tunnel/pong" && req.method === "POST") {
      const body = await readJsonBody(req, 8 * 1024);
      const nodeId = sanitizeNodeId(body?.node_id || "default");
      const ch = channels.get(nodeId);
      if (!ch) { sendJson(res, 404, { error: "node_not_connected" }, {}, req); return true; }
      const t = Date.now();
      ch.lastPongAt = t;
      if (Number.isFinite(Number(body?.ts))) ch.lastRttMs = Math.max(0, t - Number(body.ts));
      sendJson(res, 200, { ok: true }, {}, req);
      return true;
    }

    if (url.pathname === "/_tunnel/reply" && req.method === "POST") {
      // readJsonBody transparently supports gzip/br/deflate compressed uplink replies!
      const body = await readJsonBody(req, MAX_REPLY_BYTES);
      const pending = pendingCalls.get(body?.id);
      if (!pending) { sendJson(res, 404, { error: "unknown_rpc_id" }, {}, req); return true; }
      pendingCalls.delete(body.id);
      clearTimeout(pending.timer);
      const ch = channels.get(pending.nodeId);
      if (ch) ch.lastPongAt = Date.now();
      if (body.error) pending.reject(new Error(String(body.error)));
      else pending.resolve(body.result);
      sendJson(res, 200, { ok: true }, {}, req);
      return true;
    }

    sendJson(res, 404, { error: "not_found" }, {}, req);
    return true;
  }

  return {
    enabled,
    isOnline,
    listNodes,
    resolveTarget,
    invoke,
    closeNodeChannel,
    closeAll,
    handleRequest,
    getStatus: () => ({
      enabled,
      online: isOnline(),
      online_count: listNodes().length,
      heartbeat_ms: safeHbMs,
      nodes: listNodes(),
      known_nodes: [...knownNodes],
    }),
  };
}
