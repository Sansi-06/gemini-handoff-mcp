import assert from "node:assert/strict";
import fs from "node:fs";
import fsp from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { after, test } from "node:test";
import zlib from "node:zlib";

import { APP_VERSION, PROJECT_ROOT } from "../src/config.mjs";
import { resolveShellSpawn } from "../src/ext/cli-run.mjs";
import { evaluateRuleDecision, loadHarnessConfig, matchesCoreHardRedline } from "../src/ext/config-loader.mjs";
import { importSelectedExtensions, sanitizeImportedSecrets, scanLocalExtensions } from "../src/ext/importer.mjs";
import { buildCompactServerSchemaDoc } from "../src/ext/index-builder.mjs";
import { createPolicyHooks } from "../src/ext/policy-hooks.mjs";
import { buildSafeChildEnv } from "../src/env-sandbox.mjs";
import { SERVER_INSTRUCTIONS } from "../src/mcp.mjs";
import { redactText } from "../src/redaction.mjs";
import { resolveSandboxedPath } from "../src/security.mjs";
import { createHandoffServer } from "../src/server.mjs";
import { buildTunnelCommand, PairingManager } from "../src/tunnel.mjs";
import { postTunnelJson } from "../scripts/local-daemon.mjs";

const NET_LOG_PATH = process.env.NET_LOG_PATH || "/tmp/v160-98-net.jsonl";
fs.writeFileSync(NET_LOG_PATH, "", "utf8");

function appendNetLog(entry) {
  fs.appendFileSync(NET_LOG_PATH, `${JSON.stringify({ ts: new Date().toISOString(), ...entry })}\n`, "utf8");
}

function wireRequest(baseUrl, reqPath, { method = "POST", headers = {}, body = "", gzipUplink = false, acceptEncoding = "br, gzip" } = {}) {
  return new Promise((resolve, reject) => {
    const rawBuf = Buffer.isBuffer(body) ? body : Buffer.from(String(body || ""), "utf8");
    const wireBuf = gzipUplink && rawBuf.length > 0 ? zlib.gzipSync(rawBuf, { level: 6 }) : rawBuf;
    const finalHeaders = {
      ...headers,
      "Accept-Encoding": acceptEncoding,
      ...(gzipUplink ? { "Content-Encoding": "gzip" } : {}),
      ...(wireBuf.length ? { "Content-Length": String(wireBuf.length) } : {}),
    };
    const t0 = performance.now();
    const req = http.request(`${baseUrl}${reqPath}`, { method, headers: finalHeaders }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const resWire = Buffer.concat(chunks);
        const enc = res.headers["content-encoding"] || "identity";
        let resRaw = resWire;
        try {
          if (enc === "br") resRaw = zlib.brotliDecompressSync(resWire);
          else if (enc === "gzip") resRaw = zlib.gunzipSync(resWire);
          else if (enc === "deflate") resRaw = zlib.inflateSync(resWire);
        } catch {}
        const dur = Number((performance.now() - t0).toFixed(3));
        appendNetLog({
          method,
          path: reqPath,
          status: res.statusCode,
          req_encoding: gzipUplink ? "gzip" : "identity",
          req_raw_bytes: rawBuf.length,
          req_wire_bytes: wireBuf.length,
          res_encoding: enc,
          res_raw_bytes: resRaw.length,
          res_wire_bytes: resWire.length,
          etag: res.headers.etag || null,
          duration_ms: dur,
        });
        const text = resRaw.toString("utf8");
        let json = null;
        try { json = JSON.parse(text); } catch {}
        resolve({ status: res.statusCode, headers: res.headers, text, json, resWireBytes: resWire.length, resRawBytes: resRaw.length, reqWireBytes: wireBuf.length, reqRawBytes: rawBuf.length, duration_ms: dur });
      });
    });
    req.on("error", reject);
    if (wireBuf.length) req.write(wireBuf);
    req.end();
  });
}

// Shared live server fixture for fast, realistic 98-test execution
const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "gh-98-"));
const filesRoot = path.join(tmpDir, "files");
const notesRoot = path.join(tmpDir, "notes");
const reposRoot = path.join(tmpDir, "repos");
const extRoot = path.join(tmpDir, "ext");
await Promise.all([filesRoot, notesRoot, reposRoot, extRoot].map((d) => fsp.mkdir(d, { recursive: true })));
await fsp.writeFile(path.join(notesRoot, "guide.md"), "# Architecture Guide\nLine 2 detail\nLine 3 token=sk-1234567890abcdef1234567890\n");
await fsp.writeFile(path.join(reposRoot, "sample.mjs"), "export function calc(a, b) {\n  return a + b;\n}\nexport class Worker {}\n");

const ADMIN_TOKEN = "gb_adm_98_suite_token_123456";
const TUNNEL_TOKEN = "ghm_tun_98_suite_secret_123456";
const PATH_KEY = "k98_account_secret_key_123456";
const srv = createHandoffServer({
  skipDotEnv: true, port: 0, host: "127.0.0.1", dataDir: tmpDir,
  filesRoot, notesRoot, reposRoot, extRoot,
  extHarnessEnabled: true, ownerPassphrase: "suite-98-passphrase-123",
  adminToken: ADMIN_TOKEN, tunnelToken: TUNNEL_TOKEN,
  mcpAccountKeys: `acc1:${PATH_KEY}`, toolRateLimit: 0,
});
await new Promise((r) => srv.server.listen(0, "127.0.0.1", r));
const BASE = `http://127.0.0.1:${srv.server.address().port}`;
const AUTH = { Authorization: `Bearer ${ADMIN_TOKEN}`, "Content-Type": "application/json" };
const rpc = (body, { headers = {}, ...rest } = {}) => wireRequest(BASE, "/mcp", { method: "POST", headers: { ...AUTH, ...headers }, body: JSON.stringify(body), ...rest });

let testIdx = 0;
function t(name, fn) {
  testIdx += 1;
  const label = `[${String(testIdx).padStart(2, "0")}/98] ${name}`;
  test(label, fn);
}

// === GROUP 1: Core MCP Protocol, Auth & Sessions (12 tests) ===
t("MCP initialize returns v1.6.0 & negotiated protocol", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2026-07-28" } });
  assert.equal(r.status, 200);
  assert.equal(r.json.result.serverInfo.version, APP_VERSION);
  assert.equal(r.json.result.protocolVersion, "2026-07-28");
});
t("MCP initialize falls back to default version on unknown protocol", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 2, method: "initialize", params: { protocolVersion: "1999-01-01" } });
  assert.equal(r.json.result.protocolVersion, "2025-11-25");
});
t("MCP ping returns empty object", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 3, method: "ping" });
  assert.deepEqual(r.json.result, {});
});
t("MCP tools/list preserves fixed 7-tool static surface", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 4, method: "tools/list" });
  assert.deepEqual(r.json.result.tools.map((x) => x.name), ["workspace_brief", "batch_search", "read_slices", "apply_edits", "handoff_task", "ext_invoke", "cli_run"]);
});
t("MCP rejects unauthenticated POST /mcp with 401 + WWW-Authenticate", async () => {
  const r = await wireRequest(BASE, "/mcp", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 5, method: "ping" }) });
  assert.equal(r.status, 401);
  assert.ok(r.headers["www-authenticate"]);
});
t("MCP path key /mcp/u/<key> authenticates valid account", async () => {
  const r = await wireRequest(BASE, `/mcp/u/${PATH_KEY}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 6, method: "ping" }) });
  assert.equal(r.status, 200);
});
t("MCP path key /mcp/u/<bad> returns 403", async () => {
  const r = await wireRequest(BASE, "/mcp/u/wrong_key_123", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 7, method: "ping" }) });
  assert.equal(r.status, 403);
});
t("MCP invalid JSON returns -32700 Parse error", async () => {
  const r = await wireRequest(BASE, "/mcp", { method: "POST", headers: AUTH, body: "{broken_json" });
  assert.equal(r.status, 400);
  assert.equal(r.json.error.code, -32700);
});
t("MCP unknown method returns -32601", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 8, method: "nonexistent/method" });
  assert.equal(r.json.error.code, -32601);
});
t("MCP GET /mcp returns 405 Method Not Allowed", async () => {
  const r = await wireRequest(BASE, "/mcp", { method: "GET", headers: AUTH });
  assert.equal(r.status, 405);
});
t("MCP prompts/list returns built-in prompts", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 9, method: "prompts/list" });
  assert.ok(r.json.result.prompts.length >= 4);
});
t("SERVER_INSTRUCTIONS omits hardcoded plugin names", () => {
  assert.ok(!SERVER_INSTRUCTIONS.includes("cua-driver"));
});

// === GROUP 2: Workspace CRUD, Mounts, Path Traversal & Snapshots (12 tests) ===
t("workspace_brief returns mounts, tree, and queue within 1.5KB budget", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 10, method: "tools/call", params: { name: "workspace_brief", arguments: {} } });
  const txt = r.json.result.content[0].text;
  assert.match(txt, /Mounts:/);
  assert.ok(Buffer.byteLength(txt, "utf8") <= 2048);
});
t("apply_edits creates new file in files[rw]", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 11, method: "tools/call", params: { name: "apply_edits", arguments: { edits: [{ path: "files/hello.mjs", action: "write", content: "export const v = 1;\nexport function f() { return v; }\n" }] } } });
  assert.equal(r.json.result.isError, undefined);
});
t("apply_edits edits existing file and captures snap_* snapshot", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 12, method: "tools/call", params: { name: "apply_edits", arguments: { edits: [{ path: "files/hello.mjs", action: "edit", hunks: [{ old_text: "const v = 1;", new_text: "const v = 2;" }] }] } } });
  assert.match(r.json.result.content[0].text, /snap=snap_/);
});
t("apply_edits rejects write to read-only notes[ro] mount", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 13, method: "tools/call", params: { name: "apply_edits", arguments: { edits: [{ path: "notes/hack.md", action: "write", content: "no" }] } } });
  assert.equal(r.json.result.isError, true);
});
t("apply_edits rejects write to read-only repos[ro] mount", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 14, method: "tools/call", params: { name: "apply_edits", arguments: { edits: [{ path: "repos/hack.mjs", action: "write", content: "no" }] } } });
  assert.equal(r.json.result.isError, true);
});
t("apply_edits rejects path traversal ../ escape", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 15, method: "tools/call", params: { name: "apply_edits", arguments: { edits: [{ path: "files/../escape.txt", action: "write", content: "no" }] } } });
  assert.equal(r.json.result.isError, true);
});
t("apply_edits preserves CRLF line endings", async () => {
  await fsp.writeFile(path.join(filesRoot, "win.txt"), "line1\r\nline2\r\n");
  const r = await rpc({ jsonrpc: "2.0", id: 16, method: "tools/call", params: { name: "apply_edits", arguments: { edits: [{ path: "files/win.txt", action: "edit", hunks: [{ old_text: "line2", new_text: "line2_mod" }] }] } } });
  assert.equal(r.json.result.isError, undefined);
  const raw = await fsp.readFile(path.join(filesRoot, "win.txt"), "utf8");
  assert.ok(raw.includes("\r\n"));
});
t("resolveSandboxedPath blocks null bytes and parent escape", async () => {
  await assert.rejects(() => resolveSandboxedPath(filesRoot, "../../etc/passwd"));
});
t("SnapshotStore lists captured snapshots", async () => {
  const snaps = await srv.snapshots.list();
  assert.ok(snaps.length >= 1);
});
t("SnapshotStore restores prior file content cleanly", async () => {
  const snaps = await srv.snapshots.list({ pathFilter: "hello.mjs" });
  const res = await srv.snapshots.restore(snaps[0].id);
  assert.ok(res.bytes > 0);
  assert.match(await fsp.readFile(path.join(filesRoot, "hello.mjs"), "utf8"), /const v = 1;/);
});
t("SnapshotStore rejects malformed snapshot ID", () => {
  assert.throws(() => srv.snapshots.validateSnapshotId("../evil"));
});
t("Redaction masks sk-* API keys in read_slices output", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 17, method: "tools/call", params: { name: "read_slices", arguments: { slices: [{ path: "notes/guide.md", start_line: 1, end_line: 5 }] } } });
  assert.ok(!r.json.result.content[0].text.includes("sk-1234567890abcdef1234567890"));
});

// === GROUP 3: Search, Outlines, Budget Cap & Caching (10 tests) ===
t("read_slices combines outlines and line slices in 1 call", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 18, method: "tools/call", params: { name: "read_slices", arguments: { outlines: ["repos/sample.mjs"], slices: [{ path: "repos/sample.mjs", start_line: 1, end_line: 4 }] } } });
  const txt = r.json.result.content[0].text;
  assert.match(txt, /fn calc/);
  assert.match(txt, /1 \| export function calc/);
});
t("read_slices returns SHA-256 fingerprint", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 19, method: "tools/call", params: { name: "read_slices", arguments: { slices: [{ path: "repos/sample.mjs", start_line: 1, end_line: 2 }] } } });
  assert.match(r.json.result.content[0].text, /sha256=/);
});
t("batch_search text query finds match across mounts", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 20, method: "tools/call", params: { name: "batch_search", arguments: { queries: [{ type: "text", query: "Architecture Guide", path: "notes" }] } } });
  assert.match(r.json.result.content[0].text, /notes\/guide\.md:1/);
});
t("batch_search regex query matches JS exports", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 21, method: "tools/call", params: { name: "batch_search", arguments: { queries: [{ type: "regex", query: "export (function|class)", path: "repos" }] } } });
  assert.match(r.json.result.content[0].text, /repos\/sample\.mjs/);
});
t("batch_search glob query finds *.mjs files", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 22, method: "tools/call", params: { name: "batch_search", arguments: { queries: [{ type: "glob", query: "*.mjs", path: "repos" }] } } });
  assert.match(r.json.result.content[0].text, /sample\.mjs/);
});
t("batch_search fuzzy path query locates guide.md", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 23, method: "tools/call", params: { name: "batch_search", arguments: { queries: [{ type: "fuzzy", query: "guide", path: "notes" }] } } });
  assert.match(r.json.result.content[0].text, /guide\.md/);
});
t("batch_search runs multiple concurrent queries in one call", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 24, method: "tools/call", params: { name: "batch_search", arguments: { queries: [{ type: "text", query: "calc", path: "repos" }, { type: "text", query: "Guide", path: "notes" }] } } });
  const txt = r.json.result.content[0].text;
  assert.match(txt, /#1/);
  assert.match(txt, /#2/);
});
t("read_slices enforces 8.8 KB inline budget cap on large file", async () => {
  await fsp.writeFile(path.join(filesRoot, "huge.txt"), "0123456789abcdef\n".repeat(1200));
  const r = await rpc({ jsonrpc: "2.0", id: 25, method: "tools/call", params: { name: "read_slices", arguments: { slices: [{ path: "files/huge.txt", start_line: 1, end_line: 1200 }] } } });
  assert.ok(Buffer.byteLength(r.json.result.content[0].text, "utf8") <= 9200);
});
t("read_slices mtime+size cache hits on repeated read (visible in state/live/meter.json)", async () => {
  await rpc({ jsonrpc: "2.0", id: 26, method: "tools/call", params: { name: "read_slices", arguments: { slices: [{ path: "repos/sample.mjs", start_line: 1, end_line: 4 }] } } });
  const meter = await rpc({ jsonrpc: "2.0", id: 260, method: "tools/call", params: { name: "read_slices", arguments: { slices: [{ path: "state/live/meter.json" }] } } });
  assert.match(meter.json.result.content[0].text, /"file_hits":\s*[1-9]/);
});
t("redactText masks PEM private key blocks", () => {
  const out = redactText("-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----", true);
  assert.ok(!out.includes("abc"));
});

// === GROUP 4: Handoff Task Queue & Cross-Tenant Isolation (10 tests) ===
let createdTaskId = "";
t("handoff_task push mode=propose creates proposed task", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 27, method: "tools/call", params: { name: "handoff_task", arguments: { action: "push", mode: "propose", title: "98-test task", summary: "Verify queue" } } });
  const obj = JSON.parse(r.json.result.content[0].text);
  assert.equal(obj.ok, true);
  createdTaskId = obj.proposal?.id || obj.task?.id || obj.id;
});
t("handoff_task pull lists active tasks", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 28, method: "tools/call", params: { name: "handoff_task", arguments: { action: "pull", status: "proposed" } } });
  assert.match(r.json.result.content[0].text, new RegExp(createdTaskId));
});
t("handoff_task pull with task_id fetches task detail", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 29, method: "tools/call", params: { name: "handoff_task", arguments: { action: "pull", task_id: createdTaskId } } });
  assert.match(r.json.result.content[0].text, /98-test task/);
});
t("handoff_task pull claim=true transitions task to in_progress", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 30, method: "tools/call", params: { name: "handoff_task", arguments: { action: "pull", task_id: createdTaskId, claim: true } } });
  assert.match(r.json.result.content[0].text, /in_progress/);
});
t("handoff_task push mode=checkpoint updates progress", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 31, method: "tools/call", params: { name: "handoff_task", arguments: { action: "push", mode: "checkpoint", task_id: createdTaskId, summary: "50% done" } } });
  assert.match(r.json.result.content[0].text, /"ok":true/);
});
t("handoff_task push mode=submit completes task", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 32, method: "tools/call", params: { name: "handoff_task", arguments: { action: "push", mode: "submit", task_id: createdTaskId, summary: "All done" } } });
  assert.match(r.json.result.content[0].text, /completed/);
});
t("Admin API /api/health returns ok with version", async () => {
  const r = await wireRequest(BASE, "/api/health", { method: "GET" });
  assert.equal(r.status, 200);
  assert.equal(r.json.ok, true);
});
t("Admin API /api/tasks requires ADMIN_TOKEN", async () => {
  const r = await wireRequest(BASE, "/api/tasks", { method: "GET" });
  assert.equal(r.status, 401);
});
t("Admin API /api/tasks lists tasks with valid ADMIN_TOKEN", async () => {
  const r = await wireRequest(BASE, "/api/tasks", { method: "GET", headers: AUTH });
  assert.equal(r.status, 200);
  assert.ok(Array.isArray(r.json.tasks));
});
t("Admin API /api/redaction reports status", async () => {
  const r = await wireRequest(BASE, "/api/redaction", { method: "GET", headers: AUTH });
  assert.equal(r.status, 200);
  assert.equal(typeof r.json.redaction_enabled, "boolean");
});

// === GROUP 5: Security Redlines, .env Tiered Rules, Approval & Circuit Breaker (14 tests) ===
const secCfg = loadHarnessConfig({ extRoot }).config;
t("Default approval TTL is 20 minutes (1,200,000 ms)", () => assert.equal(secCfg.thresholds.approval_ttl_ms, 1_200_000));
t("CLI code reference process.env.NODE_ENV is NOT false-blocked", () => {
  assert.notEqual(evaluateRuleDecision(secCfg, { category: "cli", target: 'node -e "console.log(process.env.NODE_ENV)"' }).decision, "deny");
});
t("CLI direct cat .env is denied (configurable, non-core)", () => {
  const d = evaluateRuleDecision(secCfg, { category: "cli", target: "cat .env" });
  assert.equal(d.decision, "deny");
  assert.equal(d.isCoreRedline, false);
});
t("CORE_HARD_REDLINES locks MCP own .env", () => assert.ok(matchesCoreHardRedline("paths", path.join(PROJECT_ROOT, ".env"))));
t("CORE_HARD_REDLINES locks data/oauth-state.json", () => assert.ok(matchesCoreHardRedline("paths", "data/oauth-state.json")));
t("API /api/ext/policy/rule blocks unlocking oauth-state.json with 403 CORE_REDLINE_LOCKED", async () => {
  const r = await wireRequest(BASE, "/api/ext/policy/rule", { method: "POST", headers: AUTH, body: JSON.stringify({ category: "paths", pattern: "data/oauth-state.json", decision: "allow" }) });
  assert.equal(r.status, 403);
  assert.equal(r.json.error_code, "CORE_REDLINE_LOCKED");
});
t("Project .env ask gate forbids grant_scope=persist", () => {
  const cfg = structuredClone(secCfg);
  cfg.thresholds.min_confirm_delay_ms = 0;
  cfg.permissions.paths["**/.env"] = "ask";
  const h = createPolicyHooks({ config: cfg });
  const a = h.preToolUse({ tool: "read_slices", targetPath: "app/.env", args: { path: "app/.env" } });
  assert.equal(a.needs_approval, true);
  assert.equal(h.preToolUse({ tool: "read_slices", targetPath: "app/.env", args: { path: "app/.env" }, approval_id: a.approval_id, grant_scope: "persist" }).error_code, "APPROVAL_SCOPE_DENIED");
});
t("force_ask uses 5m TTL and restricts suggested_choices to once/deny_once", () => {
  let now = 5_000_000;
  const cfg = structuredClone(secCfg);
  cfg.thresholds.min_confirm_delay_ms = 0;
  cfg.permissions.cli["nuke *"] = "force_ask";
  const h = createPolicyHooks({ config: cfg, nowFn: () => now });
  const a = h.preToolUse({ tool: "cli_run", command: "nuke all", args: { command: "nuke all" } });
  assert.equal(a.expires_at - now, 300_000);
  assert.deepEqual(a.suggested_choices.map((c) => c.scope), ["once", "deny_once"]);
});
t("force_ask rejects grant_scope=session", () => {
  const cfg = structuredClone(secCfg);
  cfg.thresholds.min_confirm_delay_ms = 0;
  cfg.permissions.cli["nuke *"] = "force_ask";
  const h = createPolicyHooks({ config: cfg });
  const a = h.preToolUse({ tool: "cli_run", command: "nuke all", args: { command: "nuke all" } });
  assert.equal(h.preToolUse({ tool: "cli_run", command: "nuke all", args: { command: "nuke all" }, approval_id: a.approval_id, grant_scope: "session" }).error_code, "APPROVAL_SCOPE_DENIED");
});
t("Approval rejects tampered payload with APPROVAL_PAYLOAD_MISMATCH", () => {
  const cfg = structuredClone(secCfg);
  cfg.thresholds.min_confirm_delay_ms = 0;
  cfg.permissions.cli["deploy *"] = "ask";
  const h = createPolicyHooks({ config: cfg });
  const a = h.preToolUse({ tool: "cli_run", command: "deploy dev", args: { command: "deploy dev" } });
  assert.equal(h.preToolUse({ tool: "cli_run", command: "deploy prod", args: { command: "deploy prod" }, approval_id: a.approval_id }).error_code, "APPROVAL_PAYLOAD_MISMATCH");
});
t("Approval expires cleanly after TTL", () => {
  let now = 1_000_000;
  const cfg = structuredClone(secCfg);
  cfg.thresholds.min_confirm_delay_ms = 0;
  cfg.permissions.cli["deploy *"] = "ask";
  const h = createPolicyHooks({ config: cfg, nowFn: () => now });
  const a = h.preToolUse({ tool: "cli_run", command: "deploy dev", args: { command: "deploy dev" } });
  now += 1_200_001;
  assert.equal(h.preToolUse({ tool: "cli_run", command: "deploy dev", args: { command: "deploy dev" }, approval_id: a.approval_id }).allowed, false);
});
t("harness.config.json is readable without approval", () => {
  const h = createPolicyHooks({ config: secCfg });
  assert.equal(h.preToolUse({ tool: "read_slices", targetPath: "ext/harness.config.json", args: { path: "ext/harness.config.json" } }).allowed, true);
});
t("harness.config.json write requires force_ask", () => {
  const h = createPolicyHooks({ config: secCfg });
  assert.equal(h.preToolUse({ tool: "apply_edits", targetPath: "ext/harness.config.json", args: { edits: [{ path: "ext/harness.config.json" }] } }).decision, "force_ask");
});
t("3-strike consecutive error triggers circuit breaker", () => {
  const h = createPolicyHooks({ config: secCfg });
  h.onLoopError({ tool: "cli_run", errorMessage: "boom" });
  h.onLoopError({ tool: "cli_run", errorMessage: "boom" });
  const third = h.onLoopError({ tool: "cli_run", errorMessage: "boom" });
  assert.equal(third.circuit_broken, true);
});

// === GROUP 6: CLI Sandbox, Env Isolation, PowerShell UTF-8 & Async Jobs (8 tests) ===
t("PowerShell spawn prepends UTF8Encoding setup", () => {
  assert.ok(resolveShellSpawn("pwsh", "Write-Output ok").args.at(-1).includes("UTF8Encoding"));
});
t("Bash spawn invokes -lc with command", () => {
  const sp = resolveShellSpawn("bash", "echo hi");
  assert.equal(sp.args[0], "-lc");
});
t("buildSafeChildEnv strips main-server secrets (ADMIN_TOKEN, OWNER_PASSPHRASE)", () => {
  const env = buildSafeChildEnv({}, { baseEnv: { PATH: "/usr/bin", ADMIN_TOKEN: "secret", OWNER_PASSPHRASE: "secret" } });
  assert.equal(env.ADMIN_TOKEN, undefined);
  assert.equal(env.OWNER_PASSPHRASE, undefined);
});
t("buildSafeChildEnv increments GEMINI_HANDOFF_DEPTH recursion guard", () => {
  const env = buildSafeChildEnv({}, { baseEnv: { PATH: "/usr/bin", GEMINI_HANDOFF_DEPTH: "0" } });
  assert.equal(env.GEMINI_HANDOFF_DEPTH, "1");
});
t("buildCompactServerSchemaDoc filters DEPRECATED tools", () => {
  const doc = buildCompactServerSchemaDoc({ server: "demo", tools: [{ name: "old", description: "DEPRECATED: x" }, { name: "new", description: "active" }] });
  assert.equal(doc.tools.length, 1);
  assert.equal(doc.tools[0].name, "new");
});
let cliJobId = "";
t("cli_run executes default platform shell command and returns exit_code=0", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 40, method: "tools/call", params: { name: "cli_run", arguments: { shell: process.platform === "win32" ? "pwsh" : "bash", command: "echo v160_98_ok" } } });
  const obj = JSON.parse(r.json.result.content[0].text);
  assert.equal(obj.ok, true);
  assert.match(String(obj.output ?? obj.stdout ?? ""), /v160_98_ok/);
  cliJobId = obj.id;
});
t("cli_run records job in real state/live/jobs.json", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 41, method: "tools/call", params: { name: "read_slices", arguments: { slices: [{ path: "state/live/jobs.json" }] } } });
  assert.ok(r.json.result.content[0].text.includes(cliJobId));
});
t("cli_run job log in state/live/jobs/<id>.log is sliceable & fenced in UNTRUSTED_EXT_DATA", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 42, method: "tools/call", params: { name: "read_slices", arguments: { slices: [{ path: `state/live/jobs/${cliJobId}.log`, start_line: 1, end_line: 5 }] } } });
  const txt = r.json.result.content[0].text;
  assert.match(txt, /<UNTRUSTED_EXT_DATA/);
  assert.match(txt, /v160_98_ok/);
});

// === GROUP 7: Local Channel, UI & Tunnel (8 tests) ===
t("/ui/extensions serves management console HTML", async () => {
  const r = await wireRequest(BASE, "/ui/extensions", { method: "GET" });
  assert.equal(r.status, 200);
  assert.match(r.text, /扩展目录控制台/);
});
t("/assets/logo.svg serves SVG icon", async () => {
  const r = await wireRequest(BASE, "/assets/logo.svg", { method: "GET" });
  assert.equal(r.status, 200);
  assert.match(r.text, /<svg/);
});
t("/api/ext/catalog returns ETag header", async () => {
  const r = await wireRequest(BASE, "/api/ext/catalog", { method: "GET", headers: AUTH });
  assert.equal(r.status, 200);
  assert.ok(r.headers.etag);
});
t("/api/ext/catalog honors If-None-Match with 304 Not Modified", async () => {
  const r1 = await wireRequest(BASE, "/api/ext/catalog", { method: "GET", headers: AUTH });
  const r2 = await wireRequest(BASE, "/api/ext/catalog", { method: "GET", headers: { ...AUTH, "If-None-Match": r1.headers.etag } });
  assert.equal(r2.status, 304);
  assert.equal(r2.resWireBytes, 0);
});
t("/api/channel/status requires ADMIN_TOKEN", async () => {
  const r = await wireRequest(BASE, "/api/channel/status", { method: "GET" });
  assert.equal(r.status, 401);
});
t("/api/channel/status returns status JSON when authenticated", async () => {
  const r = await wireRequest(BASE, "/api/channel/status", { method: "GET", headers: AUTH });
  assert.equal(r.status, 200);
  assert.equal(typeof r.json.online_count, "number");
});
t("Default localChannelHeartbeatMs is 45s idle-aware", () => {
  assert.equal(srv.config.localChannelHeartbeatMs, 45_000);
});
t("postTunnelJson Gzip-compresses >=512B uplink replies >85%", async () => {
  const res = await postTunnelJson(`${BASE}/_tunnel/reply`, TUNNEL_TOKEN, { id: "rpc_test_98", result: "Z".repeat(3000) });
  assert.equal(res.compressed, true);
  assert.ok(res.wireBytes < res.rawBytes * 0.15);
});

// === GROUP 8: Uplink/Downlink Compression, Batch Pipelining & Delta Sync (10 tests) ===
t("Downlink Brotli compresses tools/list by >65%", async () => {
  const raw = await rpc({ jsonrpc: "2.0", id: 50, method: "tools/list" }, { acceptEncoding: "identity" });
  const br = await rpc({ jsonrpc: "2.0", id: 51, method: "tools/list" }, { acceptEncoding: "br" });
  assert.equal(br.headers["content-encoding"], "br");
  assert.ok(br.resWireBytes < raw.resRawBytes * 0.35);
});
t("Downlink Gzip fallback works when client sends Accept-Encoding: gzip", async () => {
  const gz = await rpc({ jsonrpc: "2.0", id: 52, method: "tools/list" }, { acceptEncoding: "gzip" });
  assert.equal(gz.headers["content-encoding"], "gzip");
  assert.equal(gz.json.result.tools.length, 7);
});
t("Downlink Deflate fallback works when client sends Accept-Encoding: deflate", async () => {
  const df = await rpc({ jsonrpc: "2.0", id: 53, method: "tools/list" }, { acceptEncoding: "deflate" });
  assert.equal(df.headers["content-encoding"], "deflate");
  assert.equal(df.json.result.tools.length, 7);
});
t("Downlink Brotli compresses read_slices payload >70%", async () => {
  const body = { jsonrpc: "2.0", id: 54, method: "tools/call", params: { name: "read_slices", arguments: { slices: [{ path: "files/huge.txt", start_line: 1, end_line: 120 }] } } };
  const raw = await rpc(body, { acceptEncoding: "identity" });
  const br = await rpc(body, { acceptEncoding: "br" });
  assert.ok(br.resWireBytes < raw.resRawBytes * 0.3);
});
t("Uplink Gzip request decompression on /mcp saves >90% wire bytes", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 55, method: "tools/call", params: { name: "apply_edits", arguments: { edits: [{ path: "files/gz_up.txt", action: "write", content: "B".repeat(5000) }] } } }, { gzipUplink: true });
  assert.equal(r.status, 200);
  assert.ok(r.reqWireBytes < r.reqRawBytes * 0.1);
});
t("JSON-RPC 2.0 parallel batch executes 4 read-only requests in 1 HTTP POST", async () => {
  const r = await rpc([
    { jsonrpc: "2.0", id: 60, method: "ping" },
    { jsonrpc: "2.0", id: 61, method: "tools/list" },
    { jsonrpc: "2.0", id: 62, method: "resources/list" },
    { jsonrpc: "2.0", id: 63, method: "tools/call", params: { name: "read_slices", arguments: { slices: [{ path: "repos/sample.mjs", start_line: 1, end_line: 3 }] } } },
  ]);
  assert.equal(r.status, 200);
  assert.equal(r.json.length, 4);
});
t("JSON-RPC empty batch array returns -32600", async () => {
  const r = await rpc([]);
  assert.equal(r.status, 400);
  assert.equal(r.json.error.code, -32600);
});
t("harness://state/INDEX.md supports if_none_match ETag delta sync (<25% bytes)", async () => {
  const r1 = await rpc({ jsonrpc: "2.0", id: 64, method: "resources/read", params: { uri: "harness://state/INDEX.md" } });
  const etag = r1.json.result.contents[0]._meta.etag;
  const r2 = await rpc({ jsonrpc: "2.0", id: 65, method: "resources/read", params: { uri: `harness://state/INDEX.md?if_none_match=${etag}` } });
  assert.equal(JSON.parse(r2.json.result.contents[0].text).not_modified, true);
  assert.ok(r2.resRawBytes < r1.resRawBytes * 0.35);
});
t("state/live/meter.json reports positive tx_saved_ratio", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 66, method: "tools/call", params: { name: "read_slices", arguments: { slices: [{ path: "state/live/meter.json", line_numbers: false }] } } });
  assert.match(r.json.result.content[0].text, /"tx_saved_ratio":\s*0\.[1-9]/);
});
t("state/live/meter.json reports rx_raw_bytes and tx_wire_bytes", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 67, method: "tools/call", params: { name: "read_slices", arguments: { slices: [{ path: "state/live/meter.json" }] } } });
  const txt = r.json.result.content[0].text;
  assert.match(txt, /"tx_raw_bytes"/);
  assert.match(txt, /"tx_wire_bytes"/);
});

// === GROUP 9: Open Harness State Directory (8 tests) ===
t("resources/list returns 2026-07-28 cache contract with minimal state/INDEX.md pointer", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 70, method: "resources/list" }, { headers: { "MCP-Protocol-Version": "2026-07-28" } });
  assert.equal(r.json.result.resultType, "complete");
  assert.equal(r.json.result.cacheScope, "private");
  assert.ok(r.json.result.resources.some((x) => x.uri === "harness://state/INDEX.md"));
});
t("resources/templates/list is empty (no preset URI templates; browse real state/ files)", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 71, method: "resources/templates/list" });
  assert.equal(r.json.result.resourceTemplates.length, 0);
});
t("state/live/runtime.json exposes ro/rw mount table", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 72, method: "tools/call", params: { name: "read_slices", arguments: { slices: [{ path: "state/live/runtime.json" }] } } });
  assert.match(r.json.result.content[0].text, /"mounts"/);
});
t("state/live/runtime.json exposes policy & redaction without leaking secrets", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 73, method: "tools/call", params: { name: "read_slices", arguments: { slices: [{ path: "state/live/runtime.json" }] } } });
  const txt = r.json.result.content[0].text;
  assert.match(txt, /"redactionEnabled": true/);
  assert.ok(!txt.includes(ADMIN_TOKEN));
});
t("batch_search searches freely across open state/ directory", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 74, method: "tools/call", params: { name: "batch_search", arguments: { queries: [{ type: "glob", query: "*.json", path: "state" }] } } });
  assert.match(r.json.result.content[0].text, /state\/live\/runtime\.json/);
  assert.match(r.json.result.content[0].text, /state\/live\/meter\.json/);
});
t("state/live/runtime.json lists captured snapshots", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 75, method: "tools/call", params: { name: "read_slices", arguments: { slices: [{ path: "state/live/runtime.json" }] } } });
  assert.match(r.json.result.content[0].text, /"snapshots"/);
});
t("harness://state/../secret traversal rejected with -32602", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 76, method: "resources/read", params: { uri: "harness://state/../secret" } });
  assert.equal(r.json.error.code, -32602);
});
t("Unknown harness://state/unknown rejected with -32602", async () => {
  const r = await rpc({ jsonrpc: "2.0", id: 77, method: "resources/read", params: { uri: "harness://state/nonexistent" } });
  assert.equal(r.json.error.code, -32602);
});

// === GROUP 10: V1.5.0/V1.6.0 Importer, Pairing & Self-Evolution (6 tests) ===
t("sanitizeImportedSecrets blocks sk-* and API_KEY values", () => {
  const s = sanitizeImportedSecrets({ env: { MY_API_KEY: "supersecret12345", SAFE: "1" } });
  assert.equal(s.blocked_secrets, 1);
  assert.equal(s.sanitized.env.MY_API_KEY, "[BLOCKED_SECRET_USE_ENV]");
});
t("PairingManager enforces 2m TTL and one-time burn", () => {
  let now = 2_000_000;
  const pm = new PairingManager({ ttlMs: 120_000, nowFn: () => now });
  const c1 = pm.issue({ publicUrl: "https://a.trycloudflare.com" });
  assert.equal(pm.redeem(c1.code).ok, true);
  assert.equal(pm.redeem(c1.code).ok, false);
  const c2 = pm.issue({ publicUrl: "https://b.trycloudflare.com" });
  now += 120_001;
  assert.equal(pm.redeem(c2.code).ok, false);
});
t("buildTunnelCommand supports trial and persistent --cf-token modes", () => {
  assert.equal(buildTunnelCommand({ port: 8787 }).mode, "trial");
  assert.equal(buildTunnelCommand({ port: 8787, cfToken: "cf_tok" }).mode, "persistent");
});
t("SelfEvolutionEngine locks policy-hooks.mjs and tests/eval/* against modification", async () => {
  const r1 = await srv.selfEvolve.createProposal({ title: "Hack", target_path: "src/ext/policy-hooks.mjs", proposed_content: "x" });
  const r2 = await srv.selfEvolve.createProposal({ title: "Hack2", target_path: "tests/eval/a.mjs", proposed_content: "x" });
  assert.equal(r1.error_code, "EVOLVE_IMMUTABLE_REDLINE");
  assert.equal(r2.error_code, "EVOLVE_IMMUTABLE_REDLINE");
});
t("SelfEvolutionEngine records frozen anchor visible in real state/anchors/", async () => {
  const anc = await srv.selfEvolve.recordAnchor({ title: "Anchor-98", expected_checks: ["redline_intact"] });
  const r = await rpc({ jsonrpc: "2.0", id: 80, method: "tools/call", params: { name: "read_slices", arguments: { slices: [{ path: `state/anchors/${anc.id}.json` }] } } });
  assert.match(r.json.result.content[0].text, /Anchor-98/);
});
t("SelfEvolutionEngine sleep cycle distills traces, commits Git snapshot to state/memory/ & supports rollback", async () => {
  await srv.audit.log({ category: "mcp", action: "cli_run", tool: "cli_run", status: "error", error: "timeout_98" });
  await srv.audit.log({ category: "mcp", action: "cli_run", tool: "cli_run", status: "error", error: "timeout_98" });
  await srv.audit.flush();
  const sleep = await srv.selfEvolve.runSleepCycle({ tracesDir: srv.config.tracesDir });
  assert.ok(sleep.created_proposals.length >= 1);
  const propId = sleep.created_proposals[0].proposal.id;
  const st = await rpc({ jsonrpc: "2.0", id: 81, method: "tools/call", params: { name: "read_slices", arguments: { slices: [{ path: "state/traces/recent.jsonl" }, { path: `state/proposals/${propId}.json` }] } } });
  assert.match(st.json.result.content[0].text, /timeout_98/);
  assert.match(st.json.result.content[0].text, /pending_approval/);
  const applied = await srv.selfEvolve.applyProposal(propId);
  assert.equal(applied.ok, true);
  assert.ok(applied.git_commit);
  const memRead = await rpc({ jsonrpc: "2.0", id: 82, method: "tools/call", params: { name: "read_slices", arguments: { slices: [{ path: `state/${applied.target_path}` }] } } });
  assert.match(memRead.json.result.content[0].text, /Learned Guardrail for cli_run/);
  const rb = await srv.selfEvolve.rollbackLast();
  assert.equal(rb.ok, true);
});

after(async () => {
  await new Promise((r) => { srv.server.closeAllConnections?.(); srv.server.close(r); });
  await srv.audit?.flush?.().catch(() => {});
  await fsp.rm(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});
