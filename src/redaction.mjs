/**
 * Toggleable secret redaction service (REDACTION_ENABLED=true|false).
 * Applies pattern-based masking to tool outputs and audit strings before truncation.
 */

const SECRET_PATTERNS = [
  {
    re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replace: "[REDACTED_PRIVATE_KEY]",
  },
  {
    re: /\b(gb_(?:adm|at|rt|s|k)_[A-Za-z0-9._~-]{8,})\b/g,
    replace: "[REDACTED_BRIDGE_TOKEN]",
  },
  {
    re: /\b(Bearer\s+)[A-Za-z0-9._~+/-]{16,}=*/gi,
    replace: "$1[REDACTED_TOKEN]",
  },
  {
    re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    replace: "[REDACTED_JWT]",
  },
  {
    re: /\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{35}|AKIA[0-9A-Z]{16})\b/g,
    replace: "[REDACTED_API_KEY]",
  },
  {
    re: /((?:OWNER_PASSPHRASE|OWNER_PASSPHRASES|ADMIN_TOKEN|MCP_ACCOUNT_KEYS|STATIC_OAUTH_CLIENT_SECRET|api_?key|access_?token|refresh_?token|client_?secret|password|passphrase)\s*[:=]\s*["']?)([^\s"',;}\]]{6,})/gi,
    replace: "$1[REDACTED]",
  },
];

export function redactText(text, enabled = true) {
  if (!enabled || typeof text !== "string" || !text) {
    return text;
  }
  let out = text;
  for (const rule of SECRET_PATTERNS) {
    out = out.replace(rule.re, rule.replace);
  }
  return out;
}

export function createRedactionService(options = {}) {
  let enabled = options?.enabled !== undefined ? Boolean(options.enabled) : true;
  return {
    isEnabled() {
      return enabled;
    },
    setEnabled(next) {
      enabled = Boolean(next);
    },
    redact(text) {
      return redactText(text, enabled);
    },
  };
}
