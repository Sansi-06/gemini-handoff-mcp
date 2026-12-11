import { importSelectedExtensions, scanLocalExtensions } from "./ext/importer.mjs";
import { SelfEvolutionEngine } from "./ext/self-evolve.mjs";
import { PairingManager } from "./tunnel.mjs";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { handleAdminApiRequest } from "./admin-api.mjs";
import { APP_VERSION, PROJECT_ROOT, ensureStorageDirs, loadConfig, parseServerCliArgs } from "./config.mjs";
import { AuditLogger, SnapshotStore } from "./harness.mjs";
import { HttpError, extractBearerToken, sendHtml, sendJson } from "./http-utils.mjs";
import { createLocalChannelHub } from "./local-channel.mjs";
import { createMcpHandler } from "./mcp.mjs";
import { OAuthManager, getBaseUrl, handleOAuthRequest } from "./oauth.mjs";
import { redactText } from "./redaction.mjs";
import { timingSafeEqualStr } from "./security.mjs";
import { TaskStore } from "./store.mjs";

let cachedLogo = null;
try { cachedLogo = fs.readFileSync(path.join(PROJECT_ROOT, "assets", "logo.svg")); } catch {}

const CORS = {
  "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type, Accept, Accept-Encoding, Content-Encoding, Mcp-Session-Id, MCP-Protocol-Version, If-None-Match",
  "Access-Control-Expose-Headers": "Mcp-Session-Id, MCP-Protocol-Version, WWW-Authenticate, Retry-After, ETag, Content-Encoding",
};
const OAUTH_CONSENT_RE = /^\/(?:u\/[^/]+\/)?oauth\/authorize\/?$/;
const MCP_KEY_RE = /^\/mcp\/u\/([^/]+)\/?$/;

const redactPath = (p) => String(p || "").replace(/(\/(?:mcp\/)?u\/)([^/]+)/g, "$1[redacted]");

function parseUrl(req, fallbackHost) {
  try { return new URL(req.url || "/", `http://${req.headers.host || fallbackHost}`); }
  catch { throw new HttpError(400, "Invalid request URL or Host header"); }
}

function isOriginAllowed(origin, config, req, pathname) {
  if (!origin) return true;
  let u;
  try { u = new URL(origin); } catch { return false; }
  if (u.protocol !== "http:" && u.protocol !== "https:") return false;
  if (["localhost", "127.0.0.1", "[::1]"].includes(u.hostname)) {
    const port = u.port || (u.protocol === "https:" ? "443" : "80");
    if (String(config.port) === port || (config.adminPort && String(config.adminPort) === port) || config.port === 0) return true;
  }
  if (config.publicBaseUrl) try { if (new URL(config.publicBaseUrl).origin === u.origin) return true; } catch {}
  if (config.allowedOrigins?.includes(u.origin)) return true;
  if (req && OAUTH_CONSENT_RE.test(pathname)) try { if (new URL(getBaseUrl(req, config)).origin === u.origin) return true; } catch {}
  return false;
}

function enforceOrigin(req, res, config, pathname) {
  const origin = typeof req.headers.origin === "string" ? req.headers.origin.trim() : "";
  if (origin && !isOriginAllowed(origin, config, req, pathname)) {
    sendJson(res, 403, { error: "forbidden_origin", message: "Origin header is not allowed" }, {}, req);
    return true;
  }
  if (origin) { res.setHeader("Access-Control-Allow-Origin", origin); res.setHeader("Vary", "Origin"); }
  for (const [k, v] of Object.entries(CORS)) res.setHeader(k, v);
  return false;
}

export function isLongLivedRoute(req, url) {
  const m = String(req?.method || "GET").toUpperCase();
  const p = url?.pathname || "";
  const acc = String(req?.headers?.accept || "").toLowerCase();
  const hasAuth = Boolean(req?.headers?.authorization?.trim());
  return (m === "GET" && p === "/_tunnel/stream" && hasAuth) || (m === "GET" && acc.includes("text/event-stream") && (MCP_KEY_RE.test(p) || (p === "/mcp" && hasAuth)));
}

export function exemptLongConnectionTimeout(req, res) {
  req.setTimeout?.(0); res.setTimeout?.(0); req.socket?.setTimeout?.(0);
}

function applyHttpTuning(srv) {
  srv.requestTimeout = 30_000;
  srv.headersTimeout = 15_000;
  srv.keepAliveTimeout = 65_000;
  srv.maxRequestsPerSocket = 0;
  srv.on("connection", (sock) => sock.setNoDelay(true));
}

export function createBridgeServer(configOrOverrides = {}) {
  const isFull = configOrOverrides?.tasksDir && configOrOverrides?.filesRoot && configOrOverrides?.oauthStateFile && configOrOverrides?.adminToken;
  const config = isFull ? (ensureStorageDirs(configOrOverrides), configOrOverrides) : loadConfig(configOrOverrides);
  const store = new TaskStore(config.tasksDir);
  const oauth = new OAuthManager(config.oauthStateFile, config);
  const audit = new AuditLogger(config.auditLogFile || path.join(config.dataDir, "audit.jsonl"), { redactionEnabled: Boolean(config.redactionEnabled), tracesDir: config.tracesDir });
  const snapshots = new SnapshotStore(config.snapshotsDir || path.join(config.dataDir, "snapshots"), { retentionPerFile: config.snapshotRetention });

  // Lazy-loaded heavy local-agent subsystem (0 startup overhead when disabled)
  let localAgent = null, board = null, threads = null, runs = null;
  if (config.localAgentEnabled) {
    import("./local-agent.mjs").then(async ({ LocalAgentManager }) => {
      const [{ ThreadStore }, { RunStore }, { createMcpAppBoard }] = await Promise.all([
        import("./thread-store.mjs"), import("./run-store.mjs"), import("./mcp-app-board.mjs"),
      ]);
      threads = new ThreadStore(config.threadsFile);
      runs = new RunStore(config.runsDir);
      localAgent = new LocalAgentManager({ store, threads, runs, config, audit, redact: (s) => redactText(String(s ?? ""), Boolean(config.redactionEnabled)) });
      board = createMcpAppBoard({ localAgent, threads, config });
    }).catch(() => {});
  }

  const localChannel = createLocalChannelHub({
    tunnelToken: config.tunnelToken || "", audit,
    heartbeatMs: config.localChannelHeartbeatMs ?? 45_000,
    defaultTimeoutMs: config.localChannelTimeoutMs ?? 45_000,
    conflictWindowMs: config.localChannelConflictWindowMs ?? 5_000,
    conflictRetryAfterSec: config.localChannelConflictRetryAfterSec ?? 15,
    maxNodes: config.localChannelMaxNodes ?? 16,
  });

  const selfEvolve = new SelfEvolutionEngine({ dataDir: config.dataDir, stateDir: config.harnessStateDir || path.join(config.dataDir, "state"), extRoot: config.extRoot, snapshots, redactionEnabled: config.redactionEnabled });
  const pairing = new PairingManager();
  const handleMcp = createMcpHandler({ selfEvolve, store, oauth, config, audit, snapshots, getLocalAgent: () => localAgent, getBoard: () => board, localChannel });
  const splitAdmin = config.adminPort !== null && config.adminPort !== undefined;

  async function serveExtensionsUi(req, res) {
    const remote = String(req.socket?.remoteAddress || "");
    if (!["127.0.0.1", "::1", "::ffff:127.0.0.1"].includes(remote)) {
      sendJson(res, 403, { error: "loopback_only", message: "Extensions console is accessible from loopback only" }, {}, req);
      return;
    }
    const htmlPath = path.join(PROJECT_ROOT, "assets", "extensions.html");
    if (!fs.existsSync(htmlPath)) { sendJson(res, 404, { error: "not_found" }, {}, req); return; }
    sendHtml(res, 200, fs.readFileSync(htmlPath, "utf8"), {}, req, { etag: true });
  }

  const server = http.createServer(async (req, res) => {
    try {
      const url = parseUrl(req, `${config.host}:${config.port}`);
      if (enforceOrigin(req, res, config, url.pathname)) return;
      if (req.method === "OPTIONS") { res.writeHead(204); res.end(); return; }
      if (await localChannel.handleRequest(req, res, url)) return;
      if (await handleOAuthRequest(req, res, url, config, oauth)) return;
      if (url.pathname === "/mcp" || url.pathname === "/mcp/") { await handleMcp(req, res); return; }
      const keyMatch = url.pathname.match(MCP_KEY_RE);
      if (keyMatch) { await handleMcp(req, res, { pathKey: decodeURIComponent(keyMatch[1]) }); return; }
      if (url.pathname.startsWith("/api/")) {
        if (splitAdmin && url.pathname !== "/api/health") { sendJson(res, 403, { error: "admin_port_isolated" }, {}, req); return; }
        if (url.pathname === "/api/channel/status" && req.method === "GET") {
          const tok = extractBearerToken(req);
          if (!tok || !timingSafeEqualStr(tok, config.adminToken)) { sendJson(res, 401, { error: "unauthorized" }, {}, req); return; }
          sendJson(res, 200, localChannel.getStatus(), {}, req); return;
        }
        if (await handleAdminApiRequest(req, res, url, config, store, { audit, snapshots, localAgent, localChannel, extBridge: handleMcp.extBridge, pairing, selfEvolve, scanLocalExtensions, importSelectedExtensions })) return;
      }
      if ((req.method === "GET" || req.method === "HEAD") && cachedLogo && ["/assets/logo.svg", "/logo.svg", "/favicon.ico"].includes(url.pathname)) {
        res.writeHead(200, { "Content-Type": "image/svg+xml; charset=utf-8", "Content-Length": cachedLogo.length, "Cache-Control": "public, max-age=3600" });
        res.end(req.method === "HEAD" ? undefined : cachedLogo);
        return;
      }
      if (url.pathname === "/ui/extensions" && req.method === "GET") {
        if (splitAdmin) { sendJson(res, 403, { error: "admin_port_isolated" }, {}, req); return; }
        await serveExtensionsUi(req, res); return;
      }
      if (url.pathname === "/" && req.method === "GET") {
        sendJson(res, 200, { name: "gemini-handoff-mcp", version: APP_VERSION, profile: config.mcpProfile, redaction_enabled: Boolean(config.redactionEnabled), local_agent_enabled: Boolean(config.localAgentEnabled), local_channel_enabled: localChannel.enabled, local_online: localChannel.isOnline(), mcp_endpoint: "/mcp", health_endpoint: "/api/health" }, {}, req);
        return;
      }
      sendJson(res, 404, { error: "not_found", path: redactPath(url.pathname) }, {}, req);
    } catch (err) {
      if (res.headersSent) { res.end(); return; }
      if (err instanceof HttpError) { sendJson(res, err.status, { error: "http_error", message: err.message }, err.headers, req); return; }
      if (process.env.NODE_ENV !== "test") console.error("[http] unhandled error:", err);
      sendJson(res, 500, { error: "internal_error", message: "Internal server error" }, {}, req);
    }
  });
  applyHttpTuning(server);

  server.on("close", () => {
    localChannel.closeAll("server_closed");
    handleMcp.stop?.();
    audit.flush?.();
  });

  let adminServer = null;
  if (splitAdmin) {
    adminServer = http.createServer(async (req, res) => {
      try {
        const url = parseUrl(req, `${config.adminHost}:${config.adminPort}`);
        if (enforceOrigin(req, res, config, url.pathname)) return;
        if (req.method === "OPTIONS") { res.writeHead(204); res.end(); return; }
        if (url.pathname === "/ui/extensions" && req.method === "GET") { await serveExtensionsUi(req, res); return; }
        if (await handleAdminApiRequest(req, res, url, config, store, { audit, snapshots, localAgent, localChannel, extBridge: handleMcp.extBridge, pairing, selfEvolve, scanLocalExtensions, importSelectedExtensions })) return;
        sendJson(res, 404, { error: "not_found" }, {}, req);
      } catch (err) {
        if (!res.headersSent) {
          if (err instanceof HttpError) sendJson(res, err.status, { error: "http_error", message: err.message }, err.headers, req);
          else sendJson(res, 500, { error: "internal_error", message: "Internal server error" }, {}, req);
        }
      }
    });
    applyHttpTuning(adminServer);
  }

  return { server, adminServer, config, store, oauth, audit, snapshots, localChannel, handleMcp, registry: handleMcp.registry, get localAgent() { return localAgent; }, selfEvolve, pairing, scanLocalExtensions, importSelectedExtensions };
}

export const createHandoffServer = createBridgeServer;

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { server, adminServer, config } = createBridgeServer(parseServerCliArgs());
  server.listen(config.port, config.host, () => console.log(`[gemini-handoff-mcp v${APP_VERSION}] listening on http://${config.host}:${config.port}`));
  if (adminServer) adminServer.listen(config.adminPort, config.adminHost, () => console.log(`[admin] listening on http://${config.adminHost}:${config.adminPort}`));
}
