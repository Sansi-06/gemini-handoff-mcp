import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { resolveAccountByPassphrase, resolveAccountByPathKey } from "./config.mjs";
import { SlidingWindowRateLimiter } from "./harness.mjs";
import { extractBearerToken, readRawBody, sendHtml, sendJson } from "./http-utils.mjs";
import { escapeHtml, timingSafeEqualStr } from "./security.mjs";
import { atomicWriteFileSync } from "./store.mjs";

const sha256Hex = (s) => crypto.createHash("sha256").update(s).digest("hex");
const computeS256 = (v) => crypto.createHash("sha256").update(v).digest("base64url");

export function isValidRedirectUri(uri) {
  try {
    const u = new URL(uri);
    return u.protocol === "https:" || (u.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname));
  } catch { return false; }
}

export function getBaseUrl(req, config) {
  if (config?.publicBaseUrl) return config.publicBaseUrl;
  const proto = String(req?.headers?.["x-forwarded-proto"] || "http").split(",")[0].trim();
  const host = String(req?.headers?.["x-forwarded-host"] || req?.headers?.host || `${config?.host || "127.0.0.1"}:${config?.port || 8787}`).split(",")[0].trim();
  return `${proto}://${host}`;
}

export class OAuthManager {
  constructor(stateFile, config = {}) {
    this.stateFile = path.resolve(stateFile);
    this.config = config;
    this.clients = new Map();
    this.codes = new Map();
    this.accessTokens = new Map();
    this.refreshTokens = new Map();
    this.csrfTokens = new Map();
    this.#load();
  }
  #load() {
    try {
      const data = JSON.parse(fs.readFileSync(this.stateFile, "utf8"));
      for (const [k, v] of Object.entries(data.clients || {})) this.clients.set(k, v);
      for (const [k, v] of Object.entries(data.accessTokens || {})) this.accessTokens.set(k, v);
      for (const [k, v] of Object.entries(data.refreshTokens || {})) this.refreshTokens.set(k, v);
    } catch {}
    this.pruneExpired();
  }
  pruneExpired() {
    const now = Date.now();
    for (const [k, v] of this.codes) if (v.expiresAt <= now) this.codes.delete(k);
    for (const [k, v] of this.accessTokens) if (v.expiresAt <= now) this.accessTokens.delete(k);
    for (const [k, v] of this.refreshTokens) if (v.expiresAt <= now) this.refreshTokens.delete(k);
    for (const [k, v] of this.csrfTokens) if (v.expiresAt <= now) this.csrfTokens.delete(k);
  }
  save() {
    this.pruneExpired();
    const state = {
      clients: Object.fromEntries(this.clients),
      accessTokens: Object.fromEntries(this.accessTokens),
      refreshTokens: Object.fromEntries(this.refreshTokens),
    };
    atomicWriteFileSync(this.stateFile, `${JSON.stringify(state, null, 2)}\n`);
  }
  flush() { this.save(); }
  registerClient({ client_name = "mcp-client", redirect_uris = [], token_endpoint_auth_method = "none" } = {}) {
    if (!Array.isArray(redirect_uris) || !redirect_uris.length || !redirect_uris.every(isValidRedirectUri)) {
      throw new Error("Invalid redirect_uris");
    }
    const client_id = `gb_c_${crypto.randomBytes(12).toString("hex")}`;
    const client_secret = token_endpoint_auth_method === "none" ? undefined : `gb_s_${crypto.randomBytes(18).toString("hex")}`;
    const rec = { client_id, client_name: String(client_name).slice(0, 120), redirect_uris, token_endpoint_auth_method, ...(client_secret ? { client_secret_hash: sha256Hex(client_secret) } : {}), created_at: Date.now() };
    this.clients.set(client_id, rec);
    while (this.clients.size > 128) this.clients.delete(this.clients.keys().next().value);
    this.save();
    return { client_id, ...(client_secret ? { client_secret } : {}), client_name: rec.client_name, redirect_uris, token_endpoint_auth_method };
  }
  resolveClient(id) {
    if (this.config.staticOAuthClientId && id === this.config.staticOAuthClientId) {
      return { client_id: id, redirect_uris: this.config.allowedRedirectUris || [], static: true };
    }
    return this.clients.get(id) || null;
  }
  isRedirectAllowed(client, uri) {
    if (!isValidRedirectUri(uri)) return false;
    if (Array.isArray(client?.redirect_uris) && client.redirect_uris.length) return client.redirect_uris.includes(uri);
    if (this.config.allowedRedirectUris?.length) return this.config.allowedRedirectUris.includes(uri);
    return true;
  }
  verifyClientSecret(client, secret) {
    if (!client) return false;
    if (client.static) return !this.config.staticOAuthClientSecret || timingSafeEqualStr(String(secret || ""), this.config.staticOAuthClientSecret);
    if (!client.client_secret_hash) return true;
    return timingSafeEqualStr(sha256Hex(String(secret || "")), client.client_secret_hash);
  }
  issueCsrfToken(meta = {}) {
    this.pruneExpired();
    while (this.csrfTokens.size >= 256) this.csrfTokens.delete(this.csrfTokens.keys().next().value);
    const token = crypto.randomBytes(16).toString("hex");
    this.csrfTokens.set(token, { ...meta, expiresAt: Date.now() + 10 * 60_000 });
    return token;
  }
  consumeCsrfToken(token) {
    const rec = this.csrfTokens.get(token);
    this.csrfTokens.delete(token);
    return rec && rec.expiresAt > Date.now() ? rec : null;
  }
  issueAuthorizationCode({ clientId, redirectUri, codeChallenge, scope = "mcp:tools", accountId = "default" }) {
    const code = `gb_code_${crypto.randomBytes(18).toString("hex")}`;
    this.codes.set(code, { clientId, redirectUri, codeChallenge, scope, accountId, expiresAt: Date.now() + 5 * 60_000 });
    return code;
  }
  issueTokenPair({ clientId, scope = "mcp:tools", accountId = "default" }) {
    const access_token = `gb_at_${crypto.randomBytes(24).toString("hex")}`;
    const refresh_token = `gb_rt_${crypto.randomBytes(24).toString("hex")}`;
    const now = Date.now();
    this.accessTokens.set(sha256Hex(access_token), { clientId, scope, accountId, expiresAt: now + 3600_000 });
    this.refreshTokens.set(sha256Hex(refresh_token), { clientId, scope, accountId, expiresAt: now + 30 * 86400_000 });
    this.save();
    return { access_token, token_type: "Bearer", expires_in: 3600, refresh_token, scope };
  }
  exchangeAuthorizationCode({ code, clientId, redirectUri, codeVerifier }) {
    const rec = this.codes.get(code);
    this.codes.delete(code);
    if (!rec || rec.expiresAt <= Date.now() || rec.clientId !== clientId || rec.redirectUri !== redirectUri) return null;
    if (rec.codeChallenge && computeS256(String(codeVerifier || "")) !== rec.codeChallenge) return null;
    return this.issueTokenPair({ clientId, scope: rec.scope, accountId: rec.accountId });
  }
  exchangeRefreshToken({ refreshToken, clientId }) {
    const hash = sha256Hex(String(refreshToken || ""));
    const rec = this.refreshTokens.get(hash);
    if (!rec || rec.expiresAt <= Date.now() || rec.clientId !== clientId) return null;
    this.refreshTokens.delete(hash);
    return this.issueTokenPair({ clientId, scope: rec.scope, accountId: rec.accountId });
  }
  validateAccessToken(token) {
    const rec = this.accessTokens.get(sha256Hex(String(token || "")));
    return rec && rec.expiresAt > Date.now() ? rec : null;
  }
}

export function verifyBearerToken(req, config, oauth) {
  const token = extractBearerToken(req);
  if (!token) return { ok: false };
  if (config.adminToken && timingSafeEqualStr(token, config.adminToken)) return { ok: true, mode: "admin", scope: "admin", accountId: "admin" };
  const rec = oauth?.validateAccessToken?.(token);
  if (rec) return { ok: true, mode: "oauth", scope: rec.scope, accountId: rec.accountId || "default" };
  return { ok: false };
}

export function getClientKey(req) {
  const remote = String(req?.socket?.remoteAddress || "unknown");
  const isLoopback = remote === "127.0.0.1" || remote === "::1" || remote === "::ffff:127.0.0.1";
  if (isLoopback) {
    const xff = String(req?.headers?.["x-forwarded-for"] || "").split(",")[0].trim();
    if (xff) return xff;
    const xri = String(req?.headers?.["x-real-ip"] || "").trim();
    if (xri) return xri;
  }
  return remote;
}

const authLimiter = new SlidingWindowRateLimiter({ limit: 30, windowMs: 60_000 });

function extractValidPathKeyAccount(rawSegment, config) {
  if (typeof rawSegment !== "string" || !rawSegment) return null;
  try {
    const decoded = decodeURIComponent(rawSegment);
    const matched = resolveAccountByPathKey(decoded, config);
    return matched ? { key: decoded, account: matched.name } : null;
  } catch { return null; }
}

export async function handleOAuthRequest(req, res, url, config, oauth) {
  const p = url.pathname;
  const base = getBaseUrl(req, config);
  if (req.method === "GET") {
    const prmScoped = p.match(/^\/\.well-known\/oauth-protected-resource\/mcp\/u\/([^/]+)\/?$/) || p.match(/^\/mcp\/u\/([^/]+)\/\.well-known\/oauth-protected-resource\/?$/);
    if (prmScoped) {
      const found = extractValidPathKeyAccount(prmScoped[1], config);
      if (!found) { sendJson(res, 404, { error: "not_found" }, {}, req); return true; }
      sendJson(res, 200, { resource: `${base}/mcp/u/${found.key}`, authorization_servers: [`${base}/u/${found.key}`], scopes_supported: ["mcp:tools"], bearer_methods_supported: ["header"] }, {}, req);
      return true;
    }
    const asScoped = p.match(/^\/\.well-known\/(?:oauth-authorization-server|openid-configuration)\/(u|mcp\/u)\/([^/]+)\/?$/) || p.match(/^\/(u|mcp\/u)\/([^/]+)\/\.well-known\/(?:oauth-authorization-server|openid-configuration)\/?$/);
    if (asScoped) {
      const found = extractValidPathKeyAccount(asScoped[2], config);
      if (!found) { sendJson(res, 404, { error: "not_found" }, {}, req); return true; }
      sendJson(res, 200, {
        issuer: `${base}/${asScoped[1]}/${found.key}`,
        authorization_endpoint: `${base}/u/${found.key}/oauth/authorize`,
        token_endpoint: `${base}/u/${found.key}/oauth/token`,
        registration_endpoint: `${base}/u/${found.key}/oauth/register`,
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code", "refresh_token"],
        code_challenge_methods_supported: ["S256"],
        token_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"],
        scopes_supported: ["mcp:tools"],
      }, {}, req);
      return true;
    }
  }
  if (p === "/.well-known/oauth-protected-resource" || p === "/.well-known/oauth-protected-resource/mcp") {
    sendJson(res, 200, { resource: `${base}/mcp`, authorization_servers: [base], scopes_supported: ["mcp:tools"], bearer_methods_supported: ["header"] }, {}, req);
    return true;
  }
  if (p === "/.well-known/oauth-authorization-server" || p === "/.well-known/openid-configuration") {
    sendJson(res, 200, {
      issuer: base, authorization_endpoint: `${base}/oauth/authorize`, token_endpoint: `${base}/oauth/token`,
      registration_endpoint: `${base}/oauth/register`, response_types_supported: ["code"],
      grant_types_supported: ["authorization_code", "refresh_token"], code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"],
    }, {}, req);
    return true;
  }

  let effectivePath = p;
  let pathKeyAccount = null;
  const scopedOAuth = p.match(/^\/(?:mcp\/)?u\/([^/]+)(\/oauth\/(?:register|authorize|token))\/?$/);
  if (scopedOAuth) {
    const found = extractValidPathKeyAccount(scopedOAuth[1], config);
    if (!found) { sendJson(res, 403, { error: "forbidden", message: "Invalid MCP account key" }, {}, req); return true; }
    pathKeyAccount = found.account;
    effectivePath = scopedOAuth[2];
  }

  if (effectivePath === "/oauth/register" && req.method === "POST") {
    let body;
    try { body = JSON.parse((await readRawBody(req, 64 * 1024)) || "{}"); }
    catch { sendJson(res, 400, { error: "invalid_request", message: "Invalid JSON body" }, {}, req); return true; }
    try {
      const reg = oauth.registerClient(body);
      sendJson(res, 201, reg, { "Cache-Control": "no-store" }, req);
    } catch (err) {
      sendJson(res, 400, { error: "invalid_client_metadata", message: err.message }, {}, req);
    }
    return true;
  }
  if (effectivePath === "/oauth/authorize") {
    if (req.method === "GET") {
      const q = url.searchParams;
      const client = oauth.resolveClient(q.get("client_id") || "");
      const redirectUri = q.get("redirect_uri") || "";
      if (!client || !oauth.isRedirectAllowed(client, redirectUri)) {
        sendJson(res, 400, { error: "invalid_request", message: "Unknown client_id or disallowed redirect_uri" }, {}, req);
        return true;
      }
      const meta = { clientId: client.client_id, redirectUri, state: q.get("state") || "", codeChallenge: q.get("code_challenge") || "", scope: q.get("scope") || "mcp:tools" };
      if (pathKeyAccount) {
        const code = oauth.issueAuthorizationCode({ ...meta, accountId: pathKeyAccount });
        const dest = new URL(redirectUri);
        dest.searchParams.set("code", code);
        if (meta.state) dest.searchParams.set("state", meta.state);
        res.writeHead(302, { Location: dest.toString(), "Cache-Control": "no-store" });
        res.end();
        return true;
      }
      const csrf = oauth.issueCsrfToken(meta);
      sendHtml(res, 200, `<!doctype html><html><body style="font-family:system-ui;max-width:420px;margin:48px auto"><h2>Authorize Gemini Handoff MCP</h2><form method="POST"><input type="hidden" name="csrf" value="${escapeHtml(csrf)}"/><label>Owner Passphrase<br><input type="password" name="passphrase" required style="width:100%;padding:8px;margin:8px 0"/></label><button type="submit">Approve</button></form></body></html>`, {}, req);
      return true;
    }
    if (req.method === "POST") {
      if (!authLimiter.consume(getClientKey(req)).allowed) { sendJson(res, 429, { error: "too_many_requests" }, {}, req); return true; }
      const form = new URLSearchParams(await readRawBody(req, 32 * 1024));
      const meta = oauth.consumeCsrfToken(form.get("csrf") || "");
      const acc = resolveAccountByPassphrase(form.get("passphrase") || "", config);
      if (!meta || !acc) { sendJson(res, 403, { error: "access_denied" }, {}, req); return true; }
      const code = oauth.issueAuthorizationCode({ ...meta, accountId: acc.name });
      const dest = new URL(meta.redirectUri);
      dest.searchParams.set("code", code);
      if (meta.state) dest.searchParams.set("state", meta.state);
      res.writeHead(302, { Location: dest.toString() });
      res.end();
      return true;
    }
  }
  if (effectivePath === "/oauth/token" && req.method === "POST") {
    const raw = await readRawBody(req, 64 * 1024);
    let body;
    try {
      body = String(req.headers["content-type"] || "").includes("json") ? JSON.parse(raw || "{}") : Object.fromEntries(new URLSearchParams(raw));
    } catch {
      sendJson(res, 400, { error: "invalid_request", message: "Invalid JSON body" }, {}, req);
      return true;
    }
    let clientId = body.client_id;
    let clientSecret = body.client_secret;
    const auth = String(req.headers.authorization || "");
    if (auth.toLowerCase().startsWith("basic ")) {
      try {
        const decoded = Buffer.from(auth.slice(6).trim(), "base64").toString("utf8");
        const idx = decoded.indexOf(":");
        if (idx !== -1) {
          clientId ||= decodeURIComponent(decoded.slice(0, idx));
          clientSecret ||= decodeURIComponent(decoded.slice(idx + 1));
        }
      } catch {}
    }
    const client = oauth.resolveClient(clientId);
    if (!client || !oauth.verifyClientSecret(client, clientSecret)) { sendJson(res, 401, { error: "invalid_client" }, {}, req); return true; }
    const tok = body.grant_type === "refresh_token"
      ? oauth.exchangeRefreshToken({ refreshToken: body.refresh_token, clientId })
      : oauth.exchangeAuthorizationCode({ code: body.code, clientId, redirectUri: body.redirect_uri, codeVerifier: body.code_verifier });
    if (!tok) { sendJson(res, 400, { error: "invalid_grant" }, {}, req); return true; }
    sendJson(res, 200, tok, { "Cache-Control": "no-store" }, req);
    return true;
  }
  return false;
}
