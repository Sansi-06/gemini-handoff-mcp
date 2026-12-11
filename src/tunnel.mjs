import crypto from "node:crypto";

const PAIR_TTL_MS = 120_000;
const PAIR_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

function randomCodeSegment(len = 4) {
  const bytes = crypto.randomBytes(len);
  let out = "";
  for (let i = 0; i < len; i += 1) out += PAIR_ALPHABET[bytes[i] % PAIR_ALPHABET.length];
  return out;
}

export class PairingManager {
  constructor({ ttlMs = PAIR_TTL_MS, nowFn = () => Date.now() } = {}) {
    this.ttlMs = Math.max(10_000, Number(ttlMs) || PAIR_TTL_MS);
    this.nowFn = nowFn;
    this._codes = new Map();
  }
  issue({ publicUrl = "", mcpPath = "/mcp", account = "default", mode = "trial" } = {}) {
    this.prune();
    const code = `${randomCodeSegment(4)}-${randomCodeSegment(4)}`;
    const now = this.nowFn();
    const rec = {
      code,
      public_url: String(publicUrl || "").replace(/\/+$/, ""),
      mcp_url: publicUrl ? `${String(publicUrl).replace(/\/+$/, "")}${mcpPath}` : "",
      account,
      mode,
      created_at: now,
      expires_at: now + this.ttlMs,
      used: false,
    };
    this._codes.set(code, rec);
    return rec;
  }
  redeem(rawCode) {
    this.prune();
    const code = String(rawCode || "").trim().toUpperCase();
    const rec = this._codes.get(code);
    if (!rec) return { ok: false, error: "invalid_or_expired_pair_code" };
    if (rec.used) return { ok: false, error: "pair_code_already_used" };
    if (this.nowFn() > rec.expires_at) {
      this._codes.delete(code);
      return { ok: false, error: "invalid_or_expired_pair_code" };
    }
    rec.used = true;
    this._codes.delete(code);
    return {
      ok: true,
      public_url: rec.public_url,
      mcp_url: rec.mcp_url,
      account: rec.account,
      mode: rec.mode,
    };
  }
  prune() {
    const now = this.nowFn();
    for (const [k, v] of this._codes.entries()) {
      if (v.used || now > v.expires_at) this._codes.delete(k);
    }
  }
  activeCount() {
    this.prune();
    return this._codes.size;
  }
}

export function buildTunnelCommand({ port = 8787, cfToken = "", bin = "cloudflared" } = {}) {
  if (cfToken) {
    return { bin, mode: "persistent", args: ["tunnel", "--no-autoupdate", "run", "--token", cfToken] };
  }
  return { bin, mode: "trial", args: ["tunnel", "--no-autoupdate", "--url", `http://127.0.0.1:${port}`] };
}
