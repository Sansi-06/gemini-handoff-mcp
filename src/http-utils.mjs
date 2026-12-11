import crypto from "node:crypto";
import zlib from "node:zlib";

const COMPRESS_MIN_BYTES = 512;
const BR_OPTS = { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 4 } };
const compCache = new Map(); // key (enc:sha1) -> Buffer

export const netStats = {
  tx_raw_bytes: 0,
  tx_wire_bytes: 0,
  rx_raw_bytes: 0,
  rx_wire_bytes: 0,
  compressed_responses: 0,
  comp_cache_hits: 0,
  not_modified_304: 0,
};

export class HttpError extends Error {
  constructor(status, message, headers = {}) {
    super(message);
    this.status = status;
    this.headers = headers;
  }
}

export function normalizeSlashes(v) {
  return String(v).replace(/\\/g, "/");
}

export function clampInt(value, fallback, min, max) {
  if (value === undefined || value === null || value === "") return fallback;
  const num = Number(value);
  return Number.isFinite(num) ? Math.max(min, Math.min(max, Math.trunc(num))) : fallback;
}

export function truncateUtf8(str, maxBytes, suffix = "…") {
  const text = String(str ?? "");
  if (Buffer.byteLength(text, "utf8") <= maxBytes) return text;
  const budget = Math.max(0, maxBytes - Buffer.byteLength(suffix, "utf8"));
  let out = "";
  let used = 0;
  for (const ch of text) {
    const b = Buffer.byteLength(ch, "utf8");
    if (used + b > budget) break;
    out += ch;
    used += b;
  }
  return out + (budget > 0 ? suffix : "");
}

function decompressBuffer(buf, encoding, maxBytes) {
  const opts = { maxOutputLength: maxBytes + 1 };
  let out;
  if (encoding === "gzip" || encoding === "x-gzip") out = zlib.gunzipSync(buf, opts);
  else if (encoding === "br") out = zlib.brotliDecompressSync(buf, opts);
  else if (encoding === "deflate") out = zlib.inflateSync(buf, opts);
  else throw new HttpError(415, `Unsupported Content-Encoding: ${encoding}`);
  if (out.length > maxBytes) throw new HttpError(413, `Decompressed body exceeds ${maxBytes} bytes limit`);
  return out;
}

export async function readRawBody(req, maxBytes = 3 * 1024 * 1024) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes) throw new HttpError(413, `Request body exceeds ${maxBytes} bytes limit`);
    chunks.push(chunk);
  }
  const wireBuf = Buffer.concat(chunks);
  netStats.rx_wire_bytes += wireBuf.length;
  const ce = String(req.headers?.["content-encoding"] || "").trim().toLowerCase();
  const rawBuf = ce && ce !== "identity" ? decompressBuffer(wireBuf, ce, maxBytes) : wireBuf;
  netStats.rx_raw_bytes += rawBuf.length;
  return rawBuf.toString("utf8");
}

export async function readJsonBody(req, maxBytes = 3 * 1024 * 1024) {
  const raw = await readRawBody(req, maxBytes);
  if (!raw.trim()) return {};
  try {
    return JSON.parse(raw);
  } catch {
    throw new HttpError(400, "Invalid JSON body");
  }
}

function negotiateEncoding(req) {
  const ae = String(req?.headers?.["accept-encoding"] || "").toLowerCase();
  if (!ae) return "";
  if (ae.includes("br")) return "br";
  if (ae.includes("gzip")) return "gzip";
  if (ae.includes("deflate")) return "deflate";
  return "";
}

function encodePayloadCached(buf, enc) {
  const key = `${enc}:${buf.length}:${crypto.createHash("sha1").update(buf).digest("base64url").slice(0, 14)}`;
  const hit = compCache.get(key);
  if (hit) {
    netStats.comp_cache_hits += 1;
    return hit;
  }
  const out = enc === "br"
    ? zlib.brotliCompressSync(buf, BR_OPTS)
    : enc === "gzip"
      ? zlib.gzipSync(buf, { level: 6 })
      : zlib.deflateSync(buf, { level: 6 });
  compCache.set(key, out);
  while (compCache.size > 128) compCache.delete(compCache.keys().next().value);
  return out;
}

export function computeEtag(bufOrStr) {
  return `"${crypto.createHash("sha1").update(bufOrStr).digest("base64url").slice(0, 16)}"`;
}

export function sendEncoded(res, status, contentType, body, headers = {}, req = null, { etag = false } = {}) {
  const rawBuf = Buffer.isBuffer(body) ? body : Buffer.from(String(body ?? ""), "utf8");
  netStats.tx_raw_bytes += rawBuf.length;
  const outHeaders = { "Content-Type": contentType, ...headers };
  if (etag && req) {
    const tag = computeEtag(rawBuf);
    outHeaders.ETag = tag;
    if (req.headers?.["if-none-match"] === tag) {
      netStats.not_modified_304 += 1;
      res.writeHead(304, outHeaders);
      res.end();
      return;
    }
  }
  const enc = rawBuf.length >= COMPRESS_MIN_BYTES ? negotiateEncoding(req) : "";
  let wireBuf = rawBuf;
  if (enc) {
    const compressed = encodePayloadCached(rawBuf, enc);
    if (compressed.length < rawBuf.length) {
      wireBuf = compressed;
      outHeaders["Content-Encoding"] = enc;
      outHeaders.Vary = outHeaders.Vary ? `${outHeaders.Vary}, Accept-Encoding` : "Accept-Encoding";
      netStats.compressed_responses += 1;
    }
  }
  netStats.tx_wire_bytes += wireBuf.length;
  outHeaders["Content-Length"] = wireBuf.length;
  res.writeHead(status, outHeaders);
  res.end(wireBuf);
}

export function sendJson(res, status, payload, headers = {}, req = null, opts = {}) {
  const body = typeof payload === "string" ? payload : JSON.stringify(payload);
  sendEncoded(res, status, "application/json; charset=utf-8", body, headers, req, opts);
}

export function sendHtml(res, status, html, headers = {}, req = null, opts = {}) {
  sendEncoded(res, status, "text/html; charset=utf-8", html, { "Cache-Control": "no-store", ...headers }, req, opts);
}

export function sendText(res, status, text = "", headers = {}, req = null, opts = {}) {
  sendEncoded(res, status, "text/plain; charset=utf-8", text, headers, req, opts);
}

export function extractBearerToken(req) {
  const header = req.headers?.authorization;
  if (typeof header !== "string") return null;
  const match = header.match(/^Bearer\s+(.+)$/i);
  const token = match ? match[1].trim() : "";
  return token || null;
}
