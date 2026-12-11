#!/usr/bin/env node
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";
import { PROJECT_ROOT, loadEnvFile, parseBoolean } from "../src/config.mjs";
import { sanitizeNodeId } from "../src/local-channel.mjs";
import { createHandoffServer } from "../src/server.mjs";

const GZIP_MIN_BYTES = 512;

export async function postTunnelJson(url, token, payload) {
  const raw = Buffer.from(JSON.stringify(payload), "utf8");
  const useGzip = raw.length >= GZIP_MIN_BYTES;
  const body = useGzip ? zlib.gzipSync(raw, { level: 6 }) : raw;
  const headers = {
    Authorization: `Bearer ${token}`,
    "Content-Type": "application/json",
    "Accept-Encoding": "br, gzip, deflate",
    ...(useGzip ? { "Content-Encoding": "gzip" } : {}),
  };
  const res = await fetch(url, { method: "POST", headers, body });
  return { ok: res.ok, status: res.status, rawBytes: raw.length, wireBytes: body.length, compressed: useGzip };
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ARGS = new Set(process.argv.slice(2));
const HTTP_PREFIX = "http" + "://";

const isMainModule = Boolean(process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url));
// Load .env into process.env only when running as daemon entrypoint (avoid polluting test env on import)
if (isMainModule) {
  loadEnvFile(path.join(PROJECT_ROOT, ".env"), { override: false, assignToProcessEnv: true });
}

const ALWAYS_ON =
  ARGS.has("--always-on") || parseBoolean(process.env.DAEMON_ALWAYS_ON, false);
const CONTROL_HOST = "127.0.0.1";
const CONTROL_PORT = Number(process.env.DAEMON_CONTROL_PORT || 18789);
const GRACE_MS = Number(process.env.DAEMON_GRACE_MS || 120_000);

const PUBLIC_BASE_URL = String(process.env.PUBLIC_BASE_URL || "")
  .trim()
  .replace(/\/+$/, "");
const TUNNEL_TOKEN = String(process.env.TUNNEL_TOKEN || "").trim();
const NODE_ID = sanitizeNodeId(process.env.LOCAL_NODE_ID || os.hostname() || "local-pc");

const LOG_FILE = path.join(PROJECT_ROOT, "data", "daemon.log");
const MAX_LOG_BYTES = 2 * 1024 * 1024;
const STARTED_AT = Date.now();
const HEARTBEAT_TIMEOUT_MS = 135_000;

function appendLog(level, message) {
  const line = `${new Date().toISOString()} [${level}] ${message}\n`;
  try {
    fs.mkdirSync(path.dirname(LOG_FILE), { recursive: true });
    if (fs.existsSync(LOG_FILE) && fs.statSync(LOG_FILE).size > MAX_LOG_BYTES) {
      fs.renameSync(LOG_FILE, `${LOG_FILE}.old`);
    }
    fs.appendFileSync(LOG_FILE, line, "utf8");
  } catch {
    // Ignore disk logging failures
  }
  process.stderr.write(line);
}

console.log = (...args) => appendLog("INFO", args.map(String).join(" "));
console.error = (...args) => appendLog("ERROR", args.map(String).join(" "));

class HttpsTunnelSupervisor {
  constructor({ bridge, nodeId, getLeaseSummary, publicBaseUrl, tunnelToken }) {
    this.bridge = bridge;
    this.nodeId = nodeId;
    this.getLeaseSummary = getLeaseSummary;
    this.publicBaseUrl = publicBaseUrl;
    this.tunnelToken = tunnelToken;
    this.desired = false;
    this.state = "stopped"; // stopped | connecting | connected | backoff
    this.abortController = null;
    this.retryTimer = null;
    this.helloTimer = null;
    this.watchdogTimer = null;
    this.backoffMs = 2000;
    this.lastConnectedAt = 0;
    this.lastActivityAt = 0;
    this.lastError = null;
    this.tunnelId = null;
  }

  refreshHello() {
    if (!this.desired || this.state !== "connected" || !this.tunnelId) return;
    if (this.helloTimer) clearTimeout(this.helloTimer);
    this.helloTimer = setTimeout(() => {
      this.helloTimer = null;
      if (this.state === "connected" && this.tunnelId) {
        void this.#sendHello();
      }
    }, 200);
  }

  #getExposedLocalMounts() {
    const cfg = this.bridge?.config || {};
    const readOnlyGlobal = Boolean(cfg.readOnlyMode);
    const list = [];
    const seen = new Set();
    const pushMount = (name, mode) => {
      if (!name || seen.has(name)) return;
      seen.add(name);
      list.push({ name, mode: readOnlyGlobal ? "ro" : mode === "rw" ? "rw" : "ro" });
    };
    for (const m of cfg.mounts || []) pushMount(m.name, m.mode);
    for (const name of Object.keys(cfg.noteMounts || {})) pushMount(name, "ro");
    for (const name of Object.keys(cfg.repoMounts || {})) pushMount(name, "ro");
    return list;
  }

  async #sendHello() {
    if (!this.tunnelId || !this.publicBaseUrl || !this.tunnelToken) return;
    const leaseSummary = this.getLeaseSummary ? this.getLeaseSummary() : {};
    try {
      const res = await fetch(`${this.publicBaseUrl}/_tunnel/hello`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${this.tunnelToken}`,
        },
        body: JSON.stringify({
          node_id: this.nodeId,
          channel_id: this.tunnelId,
          hostname: os.hostname(),
          platform: process.platform,
          mode: leaseSummary.mode || "lease_gated",
          active_leases: leaseSummary.active_leases ?? 0,
          connected_agents: leaseSummary.connected_agents || [],
          mounts: this.#getExposedLocalMounts(),
          local_agent: this.bridge?.localAgent?.getStatus?.() || null,
        }),
      });
      if (!res.ok) {
        appendLog("WARN", `channel hello HTTP ${res.status}`);
      }
    } catch (err) {
      appendLog("WARN", `failed to send channel hello: ${err.message}`);
    }
  }

  async #executeRpc(method, params = {}) {
    if (method === "tool_call") {
      return await this.bridge.registry.callTool(params.name, params.args || {}, {
        ...(params.ctx || {}),
        allowSpill: false,
      });
    }
    if (method === "notify_proposal") {
      return this.bridge.localAgent
        ? await this.bridge.localAgent.notifyOrDispatch(params.task, {
            runLocal: params.runLocal,
            localMode: params.localMode,
          })
        : { mode: "manual", enabled: false };
    }
    throw new Error(`Unsupported local channel method: ${method}`);
  }

  start(reason = "requested") {
    this.desired = true;
    if (this.state === "connecting" || this.state === "connected") {
      return;
    }
    if (!this.publicBaseUrl || !this.tunnelToken) {
      this.state = "error";
      this.lastError = "Missing PUBLIC_BASE_URL or TUNNEL_TOKEN in .env";
      appendLog("ERROR", this.lastError);
      return;
    }
    if (this.retryTimer) {
      clearTimeout(this.retryTimer);
      this.retryTimer = null;
    }
    appendLog("INFO", `tunnel start (${reason}) -> ${this.publicBaseUrl}`);
    this.#connectLoop();
  }

  stop(reason = "stopped") {
    this.desired = false;
    if (this.retryTimer) {
      clearTimeout(this.retryTimer);
      this.retryTimer = null;
    }
    if (this.helloTimer) {
      clearTimeout(this.helloTimer);
      this.helloTimer = null;
    }
    this.#clearWatchdog();
    if (this.abortController) {
      try {
        this.abortController.abort(new Error(reason));
      } catch {
        // Ignore
      }
      this.abortController = null;
    }
    const prevId = this.tunnelId;
    this.state = "stopped";
    this.tunnelId = null;
    this.backoffMs = 2000;

    if (this.publicBaseUrl && this.tunnelToken) {
      fetch(`${this.publicBaseUrl}/_tunnel/disconnect`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${this.tunnelToken}`,
        },
        body: JSON.stringify({ node_id: this.nodeId, channel_id: prevId }),
      }).catch(() => {});
    }
    appendLog("INFO", `tunnel stopped (${reason})`);
  }

  forceReconnect(reason = "manual") {
    if (!this.desired) {
      return;
    }
    appendLog("INFO", `tunnel force reconnect (${reason})`);
    if (this.retryTimer) {
      clearTimeout(this.retryTimer);
      this.retryTimer = null;
    }
    this.#clearWatchdog();
    if (this.abortController) {
      try {
        this.abortController.abort(new Error(reason));
      } catch {
        // Ignore
      }
      this.abortController = null;
    }
    this.state = "backoff";
    this.backoffMs = 1000;
    this.retryTimer = setTimeout(() => {
      this.retryTimer = null;
      if (this.desired) {
        this.#connectLoop();
      }
    }, 800);
  }

  #clearWatchdog() {
    if (this.watchdogTimer) {
      clearInterval(this.watchdogTimer);
      this.watchdogTimer = null;
    }
  }

  async #handleSseEvent(eventName, dataStr) {
    this.lastActivityAt = Date.now();
    if (eventName === "ready" || eventName === "connected") {
      try {
        const info = JSON.parse(dataStr);
        this.tunnelId = info.id || info.channel_id || null;
      } catch {
        this.tunnelId = null;
      }
      this.protocol = eventName === "connected" ? "v1.6" : "v1.2";
      this.state = "connected";
      this.lastConnectedAt = Date.now();
      this.lastError = null;
      appendLog("INFO", `local channel connected (${this.protocol}) id=${this.tunnelId || "?"}`);
      await this.#sendHello();
      return;
    }
    if (eventName === "ping") {
      if (this.protocol === "v1.6" && this.publicBaseUrl && this.tunnelToken) {
        let ts;
        try { ts = JSON.parse(dataStr)?.ts; } catch {}
        fetch(`${this.publicBaseUrl}/_tunnel/pong`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Authorization: `Bearer ${this.tunnelToken}` },
          body: JSON.stringify({ node_id: this.nodeId, ts }),
        }).catch(() => {});
      }
      return;
    }
    if (eventName === "rpc") {
      let envelope;
      try {
        envelope = JSON.parse(dataStr);
      } catch (err) {
        appendLog("WARN", `invalid channel rpc envelope: ${err.message}`);
        return;
      }
      let reply;
      try {
        const isV16 = !envelope.method && typeof envelope.tool === "string";
        const result = isV16
          ? await this.#executeRpc("tool_call", { name: envelope.tool, args: envelope.args || {} })
          : await this.#executeRpc(envelope.method, envelope.params || {});
        reply = isV16 ? { id: envelope.id, result: result?.text ?? result } : { id: envelope.id, ok: true, result };
      } catch (err) {
        reply = { id: envelope.id, ok: false, error: err?.message || String(err) };
      }
      try {
        const res = this.protocol === "v1.6"
          ? await postTunnelJson(`${this.publicBaseUrl}/_tunnel/reply`, this.tunnelToken, reply)
          : await fetch(`${this.publicBaseUrl}/_tunnel/reply`, {
              method: "POST",
              headers: {
                "Content-Type": "application/json",
                Authorization: `Bearer ${this.tunnelToken}`,
              },
              body: JSON.stringify(reply),
            });
        if (!res.ok) {
          appendLog("WARN", `channel reply HTTP ${res.status}`);
        }
      } catch (err) {
        appendLog("WARN", `failed to send channel reply: ${err.message}`);
      }
    }
  }

  async #connectLoop() {
    if (!this.desired) {
      this.state = "stopped";
      return;
    }

    this.state = "connecting";
    const ac = new AbortController();
    this.abortController = ac;
    this.lastActivityAt = Date.now();

    this.#clearWatchdog();
    this.watchdogTimer = setInterval(() => {
      if (Date.now() - this.lastActivityAt > HEARTBEAT_TIMEOUT_MS) {
        appendLog("WARN", "tunnel heartbeat timeout; cycling connection");
        try {
          ac.abort(new Error("heartbeat_timeout"));
        } catch {
          // Ignore
        }
      }
    }, 5000);

    try {
      const response = await fetch(`${this.publicBaseUrl}/_tunnel/stream?node_id=${encodeURIComponent(this.nodeId)}`, {
        method: "GET",
        headers: {
          Accept: "text/event-stream",
          Authorization: `Bearer ${this.tunnelToken}`,
          "X-Handoff-Node-Id": this.nodeId,
        },
        signal: ac.signal,
      });

      if (!response.ok || !response.body) {
        const err = new Error(`Gateway returned HTTP ${response.status}`);
        const retryAfterRaw = response.headers?.get?.("retry-after");
        const retryAfterSec = retryAfterRaw ? Number(retryAfterRaw) : 0;
        if (response.status === 409 || (Number.isFinite(retryAfterSec) && retryAfterSec > 0)) {
          err.retryAfterMs = Math.max(5000, (Number.isFinite(retryAfterSec) && retryAfterSec > 0 ? retryAfterSec : 60) * 1000);
        }
        throw err;
      }

      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buf = "";

      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          break;
        }
        this.lastActivityAt = Date.now();
        buf += decoder.decode(value, { stream: true });

        // Normalize CRLF -> LF for SSE block parsing
        buf = buf.replace(/\r\n/g, "\n");
        let sepIdx;
        while ((sepIdx = buf.indexOf("\n\n")) !== -1) {
          const block = buf.slice(0, sepIdx);
          buf = buf.slice(sepIdx + 2);
          if (!block.trim()) continue;

          let eventName = "message";
          const dataLines = [];
          for (const line of block.split("\n")) {
            if (line.startsWith(":")) continue;
            if (line.startsWith("event:")) {
              eventName = line.slice(6).trim();
            } else if (line.startsWith("data:")) {
              dataLines.push(line.slice(5).trimStart());
            }
          }
          if (dataLines.length > 0) {
            this.#handleSseEvent(eventName, dataLines.join("\n")).catch((err) =>
              appendLog("ERROR", `tunnel event error: ${err.message}`)
            );
          }
        }
      }
      throw new Error("Tunnel stream ended by server");
    } catch (err) {
      if (this.abortController === ac) {
        this.abortController = null;
      }
      this.#clearWatchdog();

      if (!this.desired) {
        this.state = "stopped";
        return;
      }

      const aliveMs = this.lastConnectedAt ? Date.now() - this.lastConnectedAt : 0;
      this.lastConnectedAt = 0;
      if (aliveMs >= 60_000) {
        this.backoffMs = 2000;
      }
      this.lastError = err?.message || String(err);
      appendLog("WARN", `tunnel disconnected (${this.lastError})`);

      const jitter = Math.floor(Math.random() * 2000);
      const delay = err?.retryAfterMs ? err.retryAfterMs + jitter : this.backoffMs;
      this.backoffMs = err?.retryAfterMs ? Math.min(60_000, this.backoffMs * 2) : Math.min(30_000, this.backoffMs * 2);
      this.state = "backoff";
      this.tunnelId = null;
      this.retryTimer = setTimeout(() => {
        this.retryTimer = null;
        if (this.desired) {
          this.#connectLoop();
        }
      }, delay);
    }
  }

  getInfo() {
    return {
      node_id: this.nodeId,
      desired: this.desired,
      state: this.state,
      tunnel_id: this.tunnelId,
      public_base_url: this.publicBaseUrl,
      last_error: this.lastError,
    };
  }
}

async function main() {
  const leases = new Map();
  let graceTimer = null;
  let graceDeadline = null;
  let tunnel = null;
  let bridge = null;

  const getLeaseSummary = () => ({
    mode: ALWAYS_ON ? "always_on" : "lease_gated",
    active_leases: leases.size,
    connected_agents: [...new Set([...leases.values()].map((l) => l.client).filter(Boolean))],
  });

  const getStatusPayload = () => ({
    type: "status",
    ok: true,
    node_id: NODE_ID,
    mode: ALWAYS_ON ? "always_on" : "lease_gated",
    daemon_pid: process.pid,
    uptime_sec: Math.floor((Date.now() - STARTED_AT) / 1000),
    active_leases: leases.size,
    connected_agents: getLeaseSummary().connected_agents,
    lease_clients: [...leases.values()],
    grace_remaining_ms: graceDeadline ? Math.max(0, graceDeadline - Date.now()) : 0,
    local_mcp: bridge ? `${HTTP_PREFIX}${bridge.config.host}:${bridge.config.port}` : null,
    local_admin:
      bridge && bridge.config.adminPort !== null
        ? `${HTTP_PREFIX}${bridge.config.adminHost}:${bridge.config.adminPort}`
        : null,
    public_base_url: bridge?.config.publicBaseUrl || null,
    tunnel: tunnel ? tunnel.getInfo() : null,
  });

  const cancelGrace = () => {
    if (graceTimer) {
      clearTimeout(graceTimer);
      graceTimer = null;
      graceDeadline = null;
    }
  };

  const evaluateTunnelPolicy = (reason) => {
    if (!tunnel) {
      return;
    }
    if (ALWAYS_ON || leases.size > 0) {
      cancelGrace();
      tunnel.start(reason);
      return;
    }
    if (!graceTimer && tunnel.desired) {
      graceDeadline = Date.now() + GRACE_MS;
      appendLog(
        "INFO",
        `all leases closed; disconnecting tunnel in ${Math.round(GRACE_MS / 1000)}s unless new Antigravity window opens`
      );
      graceTimer = setTimeout(() => {
        graceTimer = null;
        graceDeadline = null;
        if (!ALWAYS_ON && leases.size === 0) {
          tunnel.stop("lease_grace_expired");
        }
      }, GRACE_MS);
    }
  };

  const controlServer = net.createServer((socket) => {
    let buffer = "";
    socket.setEncoding("utf8");

    const sendLine = (obj) => {
      if (!socket.destroyed) {
        socket.write(`${JSON.stringify(obj)}\n`);
      }
    };

    socket.on("data", (chunk) => {
      buffer += chunk;
      let nl;
      while ((nl = buffer.indexOf("\n")) !== -1) {
        const raw = buffer.slice(0, nl).trim();
        buffer = buffer.slice(nl + 1);
        if (!raw) continue;

        let msg;
        try {
          msg = JSON.parse(raw);
        } catch {
          sendLine({ type: "error", message: "invalid_json" });
          continue;
        }

        if (msg.type === "lease") {
          leases.set(socket, {
            pid: msg.pid ?? null,
            client: String(msg.client || "unknown").slice(0, 80),
            workspace: msg.workspace ? String(msg.workspace).slice(0, 160) : null,
            connectedAt: new Date().toISOString(),
          });
          appendLog("INFO", `lease acquired (active=${leases.size}, client=${msg.client || "unknown"}, pid=${msg.pid ?? "?"})`);
          evaluateTunnelPolicy("lease_acquired");
          tunnel?.refreshHello?.();
          sendLine({ type: "lease_ack", ...getStatusPayload() });
        } else if (msg.type === "status") {
          sendLine(getStatusPayload());
        } else if (msg.type === "reconnect") {
          tunnel?.forceReconnect("rpc_request");
          sendLine({ type: "reconnect_ack", ...getStatusPayload() });
        } else if (msg.type === "shutdown") {
          sendLine({ type: "shutdown_ack", ok: true });
          shutdown("rpc_shutdown");
        }
      }
    });

    const releaseLease = () => {
      if (leases.delete(socket)) {
        appendLog("INFO", `lease released (active=${leases.size})`);
        evaluateTunnelPolicy("lease_released");
        tunnel?.refreshHello?.();
      }
    };

    socket.on("close", releaseLease);
    socket.on("error", releaseLease);
  });

  await new Promise((resolve, reject) => {
    controlServer.once("error", (err) => {
      if (err.code === "EADDRINUSE") {
        process.exit(0);
      }
      reject(err);
    });
    controlServer.listen(CONTROL_PORT, CONTROL_HOST, resolve);
  });

  appendLog(
    "INFO",
    `local-daemon started pid=${process.pid} mode=${ALWAYS_ON ? "always_on" : "lease_gated"} control=${CONTROL_HOST}:${CONTROL_PORT}`
  );

  bridge = createHandoffServer({ tunnelToken: "" });
  const { server, adminServer, config } = bridge;

  server.on("error", (err) => {
    appendLog("ERROR", `MCP server listen error on ${config.host}:${config.port}: ${err.message}`);
    shutdown("mcp_bind_error", 1);
  });
  await new Promise((resolve) => server.listen(config.port, config.host, resolve));
  appendLog("INFO", `MCP server listening on ${HTTP_PREFIX}${config.host}:${config.port}`);

  if (adminServer) {
    adminServer.on("error", (err) => {
      appendLog(
        "ERROR",
        `Admin server listen error on ${config.adminHost}:${config.adminPort}: ${err.message}`
      );
      shutdown("admin_bind_error", 1);
    });
    await new Promise((resolve) => adminServer.listen(config.adminPort, config.adminHost, resolve));
    appendLog("INFO", `Admin API listening on ${HTTP_PREFIX}${config.adminHost}:${config.adminPort}`);
  }

  tunnel = new HttpsTunnelSupervisor({
    bridge,
    nodeId: NODE_ID,
    getLeaseSummary,
    publicBaseUrl: PUBLIC_BASE_URL || config.publicBaseUrl,
    tunnelToken: TUNNEL_TOKEN,
  });
  if (ALWAYS_ON) {
    tunnel.start("always_on_boot");
  }

  let lastTick = Date.now();
  const wakeTimer = setInterval(() => {
    const now = Date.now();
    const drift = now - lastTick;
    lastTick = now;
    if (drift > 15_000 && tunnel.desired) {
      tunnel.forceReconnect(`system_wake_drift_${drift}ms`);
    }
  }, 5000);
  wakeTimer.unref?.();

  let shuttingDown = false;
  function shutdown(reason = "signal", exitCode = 0) {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;
    appendLog("INFO", `shutting down daemon (${reason})`);
    cancelGrace();
    clearInterval(wakeTimer);
    tunnel?.stop(reason);
    try {
      controlServer.close();
      adminServer?.close();
      server.close(() => process.exit(exitCode));
      setTimeout(() => process.exit(exitCode), 2000).unref();
    } catch {
      process.exit(exitCode);
    }
  }

  process.on("SIGINT", () => shutdown("SIGINT", 0));
  process.on("SIGTERM", () => shutdown("SIGTERM", 0));
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    appendLog("ERROR", `fatal error: ${err?.stack || err?.message || String(err)}`);
    process.exit(1);
  });
}
