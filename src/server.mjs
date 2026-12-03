import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { handleAdminApiRequest } from "./admin-api.mjs";
import { APP_VERSION, PROJECT_ROOT, ensureStorageDirs, loadConfig, parseServerCliArgs } from "./config.mjs";
import { AuditLogger, SnapshotStore } from "./harness.mjs";
import { HttpError, sendJson } from "./http-utils.mjs";
import { createMcpHandler } from "./mcp.mjs";
import { OAuthManager, getBaseUrl, handleOAuthRequest } from "./oauth.mjs";
import { TaskStore } from "./store.mjs";

let cachedLogoSvg = null;
try { cachedLogoSvg = fs.readFileSync(path.join(PROJECT_ROOT, "assets", "logo.svg")); } catch {}

const BASE_CORS_HEADERS = {
  "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version",
  "Access-Control-Expose-Headers": "Mcp-Session-Id, MCP-Protocol-Version, WWW-Authenticate",
};

const OAUTH_CONSENT_PATH_RE = /^\/(?:u\/[^/]+\/)?oauth\/authorize\/?$/;

function redactKeySegments(pathname) {
  return String(pathname || "").replace(/(\/(?:mcp\/)?u\/)([^/]+)/g, "$1[redacted]");
}

function parseRequestUrl(req, fallbackHost) {
  try { return new URL(req.url || "/", `http://${req.headers.host || fallbackHost}`); }
  catch { throw new HttpError(400, "Invalid request URL or Host header"); }
}

function sendUnhandledError(res, err) {
  if (res.headersSent) { res.end(); return; }
  if (err instanceof HttpError) { sendJson(res, err.status, { error: "http_error", message: err.message }, err.headers); return; }
  sendJson(res, 500, { error: "internal_error", message: err?.message || "Unexpected server error" });
}

function isOriginAllowed(origin, config, req = null, pathname = "") {
  if (!origin) return true;
  let parsed;
  try { parsed = new URL(origin); } catch { return false; }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
  if (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1" || parsed.hostname === "[::1]") return true;
  if (config.publicBaseUrl) { try { if (new URL(config.publicBaseUrl).origin === parsed.origin) return true; } catch {} }
  if (Array.isArray(config.allowedOrigins) && config.allowedOrigins.includes(parsed.origin)) return true;
  if (req && OAUTH_CONSENT_PATH_RE.test(pathname)) {
    try { if (new URL(getBaseUrl(req, config)).origin === parsed.origin) return true; } catch {}
  }
  return false;
}

function enforceOrigin(req, res, config, pathname = "") {
  const origin = typeof req.headers.origin === "string" ? req.headers.origin.trim() : "";
  if (origin && !isOriginAllowed(origin, config, req, pathname)) {
    sendJson(res, 403, { error: "forbidden_origin", message: "Origin header is not allowed" });
    return true;
  }
  if (origin) { res.setHeader("Access-Control-Allow-Origin", origin); res.setHeader("Vary", "Origin"); }
  for (const [k, v] of Object.entries(BASE_CORS_HEADERS)) res.setHeader(k, v);
  return false;
}

export function createBridgeServer(configOrOverrides = {}) {
  const isFullConfig =
    configOrOverrides && typeof configOrOverrides === "object" &&
    configOrOverrides.tasksDir && configOrOverrides.filesRoot && configOrOverrides.notesRoot &&
    configOrOverrides.reposRoot && configOrOverrides.oauthStateFile &&
    (configOrOverrides.ownerPassphrase || configOrOverrides.accountKeys?.size > 0) &&
    configOrOverrides.adminToken;

  const config = isFullConfig ? (ensureStorageDirs(configOrOverrides), configOrOverrides) : loadConfig(configOrOverrides);
  const store = new TaskStore(config.tasksDir);
  const oauth = new OAuthManager(config.oauthStateFile, config);
  const audit = new AuditLogger(
    config.auditLogFile || path.join(config.dataDir || path.dirname(config.tasksDir), "audit.jsonl"),
    { redactionEnabled: Boolean(config.redactionEnabled) }
  );
  const snapshots = new SnapshotStore(
    config.snapshotsDir || path.join(config.dataDir || path.dirname(config.tasksDir), "snapshots"),
    { retentionPerFile: config.snapshotRetention }
  );
  const handleMcp = createMcpHandler({ store, oauth, config, audit, snapshots });
  const splitAdminPort = config.adminPort !== null && config.adminPort !== undefined;

  const server = http.createServer(async (req, res) => {
    if (process.env.NODE_ENV !== "test" && config.port !== 0) {
      res.on("finish", () => {
        console.log(`[http] ${req.method} ${redactKeySegments(String(req.url || "/").split("?")[0])} -> ${res.statusCode}`);
      });
    }
    try {
      const url = parseRequestUrl(req, `${config.host}:${config.port}`);
      if (enforceOrigin(req, res, config, url.pathname)) return;
      if (req.method === "OPTIONS") { res.writeHead(204); res.end(); return; }
      if (await handleOAuthRequest(req, res, url, config, oauth, audit)) return;
      if (url.pathname === "/mcp") { await handleMcp(req, res); return; }
      const pathKeyMatch = url.pathname.match(/^\/mcp\/u\/([^/]+)\/?$/);
      if (pathKeyMatch) {
        let rawKey;
        try { rawKey = decodeURIComponent(pathKeyMatch[1]); }
        catch { sendJson(res, 403, { error: "forbidden", message: "Invalid MCP account key" }); return; }
        await handleMcp(req, res, { pathKey: rawKey });
        return;
      }
      if (url.pathname.startsWith("/api/")) {
        if (splitAdminPort && url.pathname !== "/api/health") {
          sendJson(res, 403, { error: "admin_port_isolated", message: "Admin API is isolated to ADMIN_PORT" });
          return;
        }
        if (await handleAdminApiRequest(req, res, url, config, store, { audit })) return;
      }
      if (req.method === "GET" && cachedLogoSvg && (url.pathname === "/assets/logo.svg" || url.pathname === "/logo.svg" || url.pathname === "/favicon.ico")) {
        res.writeHead(200, { "Content-Type": "image/svg+xml; charset=utf-8", "Content-Length": cachedLogoSvg.length, "Cache-Control": "public, max-age=3600" });
        res.end(cachedLogoSvg);
        return;
      }
      if (url.pathname === "/" && req.method === "GET") {
        sendJson(res, 200, { name: "gemini-handoff-mcp", version: APP_VERSION, profile: config.mcpProfile, redaction_enabled: Boolean(config.redactionEnabled), mcp_endpoint: "/mcp", health_endpoint: "/api/health" });
        return;
      }
      sendJson(res, 404, { error: "not_found", path: redactKeySegments(url.pathname) });
    } catch (err) {
      sendUnhandledError(res, err);
    }
  });

  server.on("close", () => { handleMcp.stop?.(); });

  let adminServer = null;
  if (splitAdminPort) {
    adminServer = http.createServer(async (req, res) => {
      try {
        const url = parseRequestUrl(req, `${config.adminHost}:${config.adminPort}`);
        if (enforceOrigin(req, res, config, url.pathname)) return;
        if (req.method === "OPTIONS") { res.writeHead(204); res.end(); return; }
        if (await handleAdminApiRequest(req, res, url, config, store, { audit })) return;
        sendJson(res, 404, { error: "not_found", path: redactKeySegments(url.pathname) });
      } catch (err) {
        sendUnhandledError(res, err);
      }
    });
  }

  return { server, adminServer, store, oauth, audit, snapshots, config };
}

export const createHandoffServer = createBridgeServer;

const isMain = Boolean(process.argv[1]) && path.resolve(fileURLToPath(import.meta.url)) === path.resolve(process.argv[1]);
if (isMain) {
  const cliOverrides = parseServerCliArgs(process.argv.slice(2));
  const { server, adminServer, config } = createBridgeServer(cliOverrides);
  server.listen(config.port, config.host, () => {
    const publicHint = config.publicBaseUrl ? ` (public: ${config.publicBaseUrl})` : "";
    console.log(`gemini-handoff-mcp v${APP_VERSION} [profile=${config.mcpProfile}, redaction=${config.redactionEnabled ? "on" : "off"}] listening on http://${config.host}:${config.port}${publicHint}`);
  });
  if (adminServer) {
    adminServer.listen(config.adminPort, config.adminHost, () => {
      console.log(`admin API listening on http://${config.adminHost}:${config.adminPort}`);
    });
  }
  const shutdown = () => { adminServer?.close(); server.close(() => process.exit(0)); };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}
