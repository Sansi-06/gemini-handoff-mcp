import crypto from "node:crypto";
import fs from "node:fs";
import { resolveAccountByPassphrase, resolveAccountByPathKey } from "./config.mjs";
import { SlidingWindowRateLimiter } from "./harness.mjs";
import { HttpError, extractBearerToken, readJsonBody, readRawBody, sendHtml, sendJson } from "./http-utils.mjs";
import { escapeHtml, timingSafeEqualStr } from "./security.mjs";
import { atomicWriteFile } from "./store.mjs";

const OAUTH_MAX_BODY_BYTES = 64 * 1024;
const MAX_STATE_LENGTH = 16384;
const AUTH_CODE_TTL_MS = 5 * 60 * 1000;
const ACCESS_TOKEN_TTL_MS = 24 * 60 * 60 * 1000;
const REFRESH_TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const CSRF_TTL_MS = 15 * 60 * 1000;
const SAFE_HOST_RE = /^(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+)(:[0-9]{1,5})?$/;

function sha256Hex(value) { return crypto.createHash("sha256").update(value, "utf8").digest("hex"); }
function computeS256Challenge(verifier) { return crypto.createHash("sha256").update(verifier, "utf8").digest("base64url"); }

function isValidRedirectUri(rawUri, allowedRedirectUris = []) {
  if (typeof rawUri !== "string" || rawUri.length === 0 || rawUri.length > 2048) return false;
  if (allowedRedirectUris.includes(rawUri)) return true;
  try {
    const parsed = new URL(rawUri);
    if (parsed.hash) return false;
    if (parsed.protocol === "https:") return Boolean(parsed.hostname);
    if (parsed.protocol === "http:") return parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1";
    return false;
  } catch { return false; }
}

export function getBaseUrl(req, config) {
  if (config.publicBaseUrl) return config.publicBaseUrl.replace(/\/+$/, "");
  const rawProto = String(req.headers["x-forwarded-proto"] || "").split(",")[0].trim().toLowerCase();
  const proto = rawProto === "https" || rawProto === "http" ? rawProto : req.socket?.encrypted ? "https" : "http";
  const rawHost = String(req.headers["x-forwarded-host"] || req.headers.host || "").split(",")[0].trim();
  const host = SAFE_HOST_RE.test(rawHost) ? rawHost : `127.0.0.1:${config.port}`;
  return `${proto}://${host}`;
}

export class OAuthManager {
  constructor(stateFile, config) {
    this.stateFile = stateFile;
    this.config = config;
    this.clients = new Map();
    this.codes = new Map();
    this.accessTokens = new Map();
    this.refreshTokens = new Map();
    this.csrfTokens = new Map();
    this._saveQueue = Promise.resolve();
    this.authFailureLimiter = new SlidingWindowRateLimiter({ maxRequests: config?.oauthMaxFailedAuth ?? 15, windowMs: 15 * 60 * 1000 });
    this.registerLimiter = new SlidingWindowRateLimiter({ maxRequests: 30, windowMs: 60 * 60 * 1000 });
    this.#loadFromDisk();
  }
  #loadFromDisk() {
    if (!this.stateFile || !fs.existsSync(this.stateFile)) return;
    try {
      const parsed = JSON.parse(fs.readFileSync(this.stateFile, "utf8"));
      for (const [k, v] of Object.entries(parsed.clients ?? {})) this.clients.set(k, v);
      for (const [k, v] of Object.entries(parsed.accessTokens ?? {})) this.accessTokens.set(k, v);
      for (const [k, v] of Object.entries(parsed.refreshTokens ?? {})) this.refreshTokens.set(k, v);
      this.pruneExpired();
    } catch {}
  }
  pruneExpired() {
    const now = Date.now();
    for (const [k, v] of this.codes) if (v.expiresAt <= now) this.codes.delete(k);
    for (const [k, v] of this.csrfTokens) if (v.expiresAt <= now) this.csrfTokens.delete(k);
    for (const [k, v] of this.accessTokens) if (v.expiresAt <= now) this.accessTokens.delete(k);
    for (const [k, v] of this.refreshTokens) if (v.expiresAt <= now) this.refreshTokens.delete(k);
  }
  save() {
    this.pruneExpired();
    const snapshot = JSON.stringify({ clients: Object.fromEntries(this.clients), accessTokens: Object.fromEntries(this.accessTokens), refreshTokens: Object.fromEntries(this.refreshTokens) }, null, 2);
    const nextSave = this._saveQueue.catch(() => {}).then(() => atomicWriteFile(this.stateFile, `${snapshot}\n`));
    this._saveQueue = nextSave;
    return nextSave;
  }
  async registerClient(payload) {
    const redirectUris = payload?.redirect_uris;
    if (!Array.isArray(redirectUris) || redirectUris.length === 0) throw new HttpError(400, "redirect_uris must be a non-empty array");
    const cleanedUris = redirectUris.map((u) => String(u));
    for (const uri of cleanedUris) if (!isValidRedirectUri(uri, this.config.allowedRedirectUris)) throw new HttpError(400, `Invalid redirect_uri: ${uri}`);
    const authMethod = ["none", "client_secret_post", "client_secret_basic"].includes(payload?.token_endpoint_auth_method) ? payload.token_endpoint_auth_method : "client_secret_post";
    const clientId = `gb_c_${crypto.randomBytes(12).toString("hex")}`;
    const clientSecret = authMethod === "none" ? null : `gb_s_${crypto.randomBytes(16).toString("hex")}`;
    const record = {
      client_id: clientId, client_secret_hash: clientSecret ? sha256Hex(clientSecret) : null,
      client_id_issued_at: Math.floor(Date.now() / 1000), redirect_uris: cleanedUris,
      token_endpoint_auth_method: authMethod, grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"], client_name: String(payload?.client_name || "Gemini MCP Client").slice(0, 120),
      scope: String(payload?.scope || "mcp:tools"),
    };
    this.clients.set(clientId, record);
    await this.save();
    return { client_id: record.client_id, client_id_issued_at: record.client_id_issued_at, redirect_uris: record.redirect_uris, token_endpoint_auth_method: record.token_endpoint_auth_method, grant_types: record.grant_types, response_types: record.response_types, client_name: record.client_name, scope: record.scope, ...(clientSecret ? { client_secret: clientSecret, client_secret_expires_at: 0 } : {}) };
  }
  resolveClient(clientId) {
    if (!clientId) return null;
    const dcr = this.clients.get(clientId);
    if (dcr) return { ...dcr, isStatic: false };
    if (this.config.staticOAuthClientId && timingSafeEqualStr(clientId, this.config.staticOAuthClientId)) {
      return { client_id: this.config.staticOAuthClientId, client_secret_plain: this.config.staticOAuthClientSecret || null, redirect_uris: this.config.allowedRedirectUris, token_endpoint_auth_method: this.config.staticOAuthClientSecret ? "client_secret_post" : "none", client_name: "Static OAuth Client", scope: "mcp:tools", isStatic: true };
    }
    return null;
  }
  isRedirectAllowed(client, redirectUri) {
    if (!client || !redirectUri) return false;
    if (!client.isStatic) return client.redirect_uris.includes(redirectUri);
    return client.redirect_uris.length > 0 ? client.redirect_uris.includes(redirectUri) : isValidRedirectUri(redirectUri, this.config.allowedRedirectUris);
  }
  verifyClientSecret(client, providedSecret) {
    if (client.token_endpoint_auth_method === "none") return true;
    if (!providedSecret) return false;
    return client.isStatic ? timingSafeEqualStr(providedSecret, client.client_secret_plain || "") : timingSafeEqualStr(sha256Hex(providedSecret), client.client_secret_hash || "");
  }
  issueCsrfToken() { this.pruneExpired(); const t = crypto.randomBytes(24).toString("base64url"); this.csrfTokens.set(t, { expiresAt: Date.now() + CSRF_TTL_MS }); return t; }
  consumeCsrfToken(t) { if (!t) return false; const e = this.csrfTokens.get(t); if (!e) return false; this.csrfTokens.delete(t); return e.expiresAt > Date.now(); }
  issueAuthorizationCode({ clientId, redirectUri, codeChallenge, codeChallengeMethod, scope, resource, accountId = "default" }) {
    this.pruneExpired();
    const code = crypto.randomBytes(32).toString("base64url");
    this.codes.set(code, { clientId, redirectUri, codeChallenge: codeChallenge || null, codeChallengeMethod: codeChallengeMethod || null, scope: scope || "mcp:tools", resource: resource || null, accountId: accountId || "default", expiresAt: Date.now() + AUTH_CODE_TTL_MS });
    return code;
  }
  async issueTokenPair({ clientId, scope, resource, accountId = "default" }) {
    const accessToken = `gb_at_${crypto.randomBytes(32).toString("base64url")}`;
    const refreshToken = `gb_rt_${crypto.randomBytes(32).toString("base64url")}`;
    const now = Date.now();
    this.accessTokens.set(sha256Hex(accessToken), { clientId, scope, resource: resource || null, accountId, expiresAt: now + ACCESS_TOKEN_TTL_MS });
    this.refreshTokens.set(sha256Hex(refreshToken), { clientId, scope, resource: resource || null, accountId, expiresAt: now + REFRESH_TOKEN_TTL_MS });
    await this.save();
    return { access_token: accessToken, token_type: "Bearer", expires_in: Math.floor(ACCESS_TOKEN_TTL_MS / 1000), refresh_token: refreshToken, scope, account_id: accountId };
  }
  async exchangeAuthorizationCode({ code, client, redirectUri, codeVerifier }) {
    if (!code) throw new HttpError(400, "Missing authorization code");
    const record = this.codes.get(code);
    this.codes.delete(code);
    if (!record || record.expiresAt <= Date.now()) throw new HttpError(400, "Invalid or expired authorization code");
    if (record.clientId !== client.client_id) throw new HttpError(400, "Client mismatch");
    if (record.redirectUri !== redirectUri) throw new HttpError(400, "redirect_uri mismatch");
    if (record.codeChallenge && (!codeVerifier || !timingSafeEqualStr(computeS256Challenge(codeVerifier), record.codeChallenge))) throw new HttpError(400, "Invalid PKCE code_verifier");
    return this.issueTokenPair({ clientId: client.client_id, scope: record.scope, resource: record.resource, accountId: record.accountId || "default" });
  }
  async exchangeRefreshToken({ refreshToken, client }) {
    if (!refreshToken) throw new HttpError(400, "Missing refresh_token");
    const hash = sha256Hex(refreshToken);
    const record = this.refreshTokens.get(hash);
    if (!record || record.expiresAt <= Date.now()) { this.refreshTokens.delete(hash); throw new HttpError(400, "Invalid or expired refresh_token"); }
    if (record.clientId !== client.client_id) throw new HttpError(400, "Client mismatch");
    this.refreshTokens.delete(hash);
    return this.issueTokenPair({ clientId: client.client_id, scope: record.scope, resource: record.resource, accountId: record.accountId || "default" });
  }
  validateAccessToken(token) {
    if (!token) return null;
    const entry = this.accessTokens.get(sha256Hex(token));
    return entry && entry.expiresAt > Date.now() ? entry : null;
  }
}

export function verifyBearerToken(req, config, oauth) {
  const token = extractBearerToken(req);
  if (!token) return { ok: false };
  if (timingSafeEqualStr(token, config.adminToken)) return { ok: true, mode: "admin", scope: "mcp:tools", accountId: "admin" };
  const rec = oauth.validateAccessToken(token);
  return rec ? { ok: true, mode: "oauth", scope: rec.scope, clientId: rec.clientId, accountId: rec.accountId || "default" } : { ok: false };
}

function validateAuthorizeParams(params, oauth) {
  const responseType = params.get("response_type") || "", clientId = params.get("client_id") || "", redirectUri = params.get("redirect_uri") || "", state = params.get("state") || "", codeChallenge = params.get("code_challenge") || "", codeChallengeMethod = params.get("code_challenge_method") || "", scope = params.get("scope") || "mcp:tools", resource = params.get("resource") || "";
  if (responseType !== "code") throw new HttpError(400, "Unsupported response_type");
  if (state.length > MAX_STATE_LENGTH) throw new HttpError(400, "state too long");
  const client = oauth.resolveClient(clientId);
  if (!client) throw new HttpError(400, "Unknown client_id");
  if (!oauth.isRedirectAllowed(client, redirectUri)) throw new HttpError(400, "Invalid redirect_uri");
  if (client.token_endpoint_auth_method === "none" && !codeChallenge) throw new HttpError(400, "PKCE required");
  if (codeChallenge && codeChallengeMethod !== "S256") throw new HttpError(400, "Only S256 supported");
  return { client, clientId, redirectUri, state, codeChallenge, codeChallengeMethod, scope, resource };
}

function renderConsentHtml({ clientName, scope, csrfToken, clientId, redirectUri, state, codeChallenge, codeChallengeMethod, resource, errorMessage = "" }) {
  const h = (n, v) => `<input type="hidden" name="${escapeHtml(n)}" value="${escapeHtml(v)}">`;
  return `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>授权 Gemini Handoff MCP</title></head><body><h1>授权接入工作区</h1><p>客户端：${escapeHtml(clientName)} (${escapeHtml(scope)})</p>${errorMessage ? `<p style="color:red">${escapeHtml(errorMessage)}</p>` : ""}<form method="POST" action="/oauth/authorize">${h("csrf_token", csrfToken)}${h("response_type", "code")}${h("client_id", clientId)}${h("redirect_uri", redirectUri)}${h("state", state)}${h("code_challenge", codeChallenge)}${h("code_challenge_method", codeChallengeMethod)}${h("scope", scope)}${h("resource", resource)}<input name="passphrase" type="password" required placeholder="输入授权口令"><button type="submit">确认授权</button></form></body></html>`;
}

function extractClientCredentials(req, params) {
  const auth = req.headers.authorization;
  let basicId = null, basicSecret = null;
  if (typeof auth === "string" && auth.toLowerCase().startsWith("basic ")) {
    try {
      const decoded = Buffer.from(auth.slice(6).trim(), "base64").toString("utf8");
      const idx = decoded.indexOf(":");
      if (idx !== -1) { basicId = decodeURIComponent(decoded.slice(0, idx)); basicSecret = decodeURIComponent(decoded.slice(idx + 1)); }
    } catch { return { clientId: "", clientSecret: null }; }
  }
  return { clientId: basicId || params.client_id || "", clientSecret: basicSecret !== null ? basicSecret : params.client_secret || null };
}

async function parseTokenBody(req) {
  const ct = String(req.headers["content-type"] || "").toLowerCase();
  const raw = await readRawBody(req, OAUTH_MAX_BODY_BYTES);
  if (ct.includes("application/json")) { try { return JSON.parse(raw || "{}"); } catch { throw new HttpError(400, "Invalid JSON"); } }
  return Object.fromEntries(new URLSearchParams(raw).entries());
}

function getClientKey(req) {
  const peer = String(req.socket?.remoteAddress || "unknown");
  if (peer === "127.0.0.1" || peer === "::1" || peer === "::ffff:127.0.0.1") {
    const cfIp = req.headers["cf-connecting-ip"];
    if (typeof cfIp === "string" && cfIp.trim()) return cfIp.trim().slice(0, 64);
    const xff = req.headers["x-forwarded-for"];
    if (typeof xff === "string" && xff.trim()) return xff.split(",")[0].trim().slice(0, 64);
  }
  return peer.slice(0, 64);
}

function extractValidPathKeyAccount(rawSegment, config) {
  if (typeof rawSegment !== "string" || !rawSegment) return null;
  try {
    const decoded = decodeURIComponent(rawSegment);
    const matched = resolveAccountByPathKey(decoded, config);
    return matched ? { key: decoded, account: matched.name } : null;
  } catch { return null; }
}

export async function handleOAuthRequest(req, res, url, config, oauth, audit) {
  const pathname = url.pathname, base = getBaseUrl(req, config), clientKey = getClientKey(req);
  if (req.method === "GET") {
    const prmMatch = pathname.match(/^\/\.well-known\/oauth-protected-resource\/mcp\/u\/([^/]+)\/?$/) || pathname.match(/^\/mcp\/u\/([^/]+)\/\.well-known\/oauth-protected-resource\/?$/);
    if (prmMatch) {
      const found = extractValidPathKeyAccount(prmMatch[1], config);
      if (!found) { sendJson(res, 404, { error: "not_found" }); return true; }
      sendJson(res, 200, { resource: `${base}/mcp/u/${found.key}`, authorization_servers: [`${base}/u/${found.key}`], bearer_methods_supported: ["header"], scopes_supported: ["mcp:tools"] });
      return true;
    }
    const asMatch = pathname.match(/^\/\.well-known\/(?:oauth-authorization-server|openid-configuration)\/(u|mcp\/u)\/([^/]+)\/?$/) || pathname.match(/^\/(u|mcp\/u)\/([^/]+)\/\.well-known\/(?:oauth-authorization-server|openid-configuration)\/?$/);
    if (asMatch) {
      const found = extractValidPathKeyAccount(asMatch[2], config);
      if (!found) { sendJson(res, 404, { error: "not_found" }); return true; }
      sendJson(res, 200, { issuer: `${base}/${asMatch[1]}/${found.key}`, authorization_endpoint: `${base}/u/${found.key}/oauth/authorize`, token_endpoint: `${base}/u/${found.key}/oauth/token`, registration_endpoint: `${base}/u/${found.key}/oauth/register`, response_types_supported: ["code"], grant_types_supported: ["authorization_code", "refresh_token"], token_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"], code_challenge_methods_supported: ["S256"], scopes_supported: ["mcp:tools"] });
      return true;
    }
    if (pathname === "/.well-known/oauth-protected-resource" || pathname === "/.well-known/oauth-protected-resource/mcp") {
      sendJson(res, 200, { resource: `${base}/mcp`, authorization_servers: [base], bearer_methods_supported: ["header"], scopes_supported: ["mcp:tools"] });
      return true;
    }
    if (pathname === "/.well-known/oauth-authorization-server" || pathname === "/.well-known/openid-configuration") {
      sendJson(res, 200, { issuer: base, authorization_endpoint: `${base}/oauth/authorize`, token_endpoint: `${base}/oauth/token`, registration_endpoint: `${base}/oauth/register`, response_types_supported: ["code"], grant_types_supported: ["authorization_code", "refresh_token"], token_endpoint_auth_methods_supported: ["none", "client_secret_post", "client_secret_basic"], code_challenge_methods_supported: ["S256"], scopes_supported: ["mcp:tools"] });
      return true;
    }
  }

  let effectivePath = pathname, pathKeyAccount = null;
  const scopedOAuthMatch = pathname.match(/^\/(?:mcp\/)?u\/([^/]+)(\/oauth\/(?:register|authorize|token))$/);
  if (scopedOAuthMatch) {
    const found = extractValidPathKeyAccount(scopedOAuthMatch[1], config);
    if (!found) { oauth.authFailureLimiter.consume(clientKey); sendJson(res, 403, { error: "forbidden" }); return true; }
    pathKeyAccount = found.account;
    effectivePath = scopedOAuthMatch[2];
  }

  if (effectivePath === "/oauth/register") {
    if (req.method !== "POST") { sendJson(res, 405, { error: "method_not_allowed" }, { Allow: "POST" }); return true; }
    const regQuota = oauth.registerLimiter.consume(clientKey);
    if (!regQuota.allowed) { sendJson(res, 429, { error: "too_many_requests" }); return true; }
    const client = await oauth.registerClient(await readJsonBody(req, OAUTH_MAX_BODY_BYTES));
    audit?.log({ category: "oauth", action: "dcr_register", status: "ok", actor: clientKey });
    sendJson(res, 201, client, { "Cache-Control": "no-store" });
    return true;
  }

  if (effectivePath === "/oauth/authorize") {
    if (req.method === "GET") {
      const authReq = validateAuthorizeParams(url.searchParams, oauth);
      if (pathKeyAccount) {
        const code = oauth.issueAuthorizationCode({ ...authReq, accountId: pathKeyAccount });
        const target = new URL(authReq.redirectUri);
        target.searchParams.set("code", code);
        if (authReq.state) target.searchParams.set("state", authReq.state);
        res.writeHead(302, { Location: target.toString(), "Cache-Control": "no-store" });
        res.end();
        return true;
      }
      sendHtml(res, 200, renderConsentHtml({ clientName: authReq.client.client_name, csrfToken: oauth.issueCsrfToken(), ...authReq }));
      return true;
    }
    if (req.method === "POST") {
      const form = new URLSearchParams(await readRawBody(req, OAUTH_MAX_BODY_BYTES));
      const authReq = validateAuthorizeParams(form, oauth);
      if (!oauth.consumeCsrfToken(form.get("csrf_token") || "")) {
        sendHtml(res, 403, renderConsentHtml({ clientName: authReq.client.client_name, csrfToken: oauth.issueCsrfToken(), ...authReq, errorMessage: "页面授权已过期，请重试。" }));
        return true;
      }
      const matched = resolveAccountByPassphrase(form.get("passphrase") || "", config);
      if (!matched) {
        oauth.authFailureLimiter.consume(clientKey);
        sendHtml(res, 403, renderConsentHtml({ clientName: authReq.client.client_name, csrfToken: oauth.issueCsrfToken(), ...authReq, errorMessage: "授权口令不正确。" }));
        return true;
      }
      const code = oauth.issueAuthorizationCode({ ...authReq, accountId: matched.name });
      const target = new URL(authReq.redirectUri);
      target.searchParams.set("code", code);
      if (authReq.state) target.searchParams.set("state", authReq.state);
      res.writeHead(302, { Location: target.toString(), "Cache-Control": "no-store" });
      res.end();
      return true;
    }
    sendJson(res, 405, { error: "method_not_allowed" }, { Allow: "GET, POST" });
    return true;
  }

  if (effectivePath === "/oauth/token") {
    if (req.method !== "POST") { sendJson(res, 405, { error: "method_not_allowed" }, { Allow: "POST" }); return true; }
    const body = await parseTokenBody(req);
    const { clientId, clientSecret } = extractClientCredentials(req, body);
    const client = oauth.resolveClient(clientId);
    if (!client || !oauth.verifyClientSecret(client, clientSecret)) { sendJson(res, 401, { error: "invalid_client" }); return true; }
    try {
      const tokenResponse = body.grant_type === "authorization_code"
        ? await oauth.exchangeAuthorizationCode({ code: body.code, client, redirectUri: body.redirect_uri, codeVerifier: body.code_verifier })
        : body.grant_type === "refresh_token"
          ? await oauth.exchangeRefreshToken({ refreshToken: body.refresh_token, client })
          : null;
      if (!tokenResponse) { sendJson(res, 400, { error: "unsupported_grant_type" }); return true; }
      sendJson(res, 200, tokenResponse, { "Cache-Control": "no-store", Pragma: "no-cache" });
      return true;
    } catch (err) {
      if (err instanceof HttpError && err.status === 400) { sendJson(res, 400, { error: "invalid_grant", error_description: err.message }); return true; }
      throw err;
    }
  }
  return false;
}
