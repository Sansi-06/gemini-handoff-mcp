import assert from "node:assert/strict";
import fsp from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import zlib from "node:zlib";

import { PROJECT_ROOT } from "../src/config.mjs";
import { SERVER_INSTRUCTIONS } from "../src/mcp.mjs";
import { createHandoffServer } from "../src/server.mjs";
import { resolveShellSpawn } from "../src/ext/cli-run.mjs";
import { evaluateRuleDecision, loadHarnessConfig, loadHarnessConfigCached, matchesCoreHardRedline } from "../src/ext/config-loader.mjs";
import { buildCompactServerSchemaDoc } from "../src/ext/index-builder.mjs";
import { createExtBridge } from "../src/ext/mcp-ext-bridge.mjs";
import { createPolicyHooks } from "../src/ext/policy-hooks.mjs";
import { postTunnelJson } from "../scripts/local-daemon.mjs";

async function startTestServer(extra = {}) {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "gh-v150-"));
  const filesRoot = path.join(tmpDir, "files");
  const extRoot = path.join(tmpDir, "ext");
  await fsp.mkdir(filesRoot, { recursive: true });
  await fsp.mkdir(extRoot, { recursive: true });
  const adminToken = "gb_adm_v150_test_token_123456";
  const tunnelToken = "ghm_tun_v150_test_secret_123456";
  const srv = createHandoffServer({
    skipDotEnv: true,
    port: 0,
    host: "127.0.0.1",
    dataDir: tmpDir,
    filesRoot,
    notesRoot: path.join(tmpDir, "notes"),
    reposRoot: path.join(tmpDir, "repos"),
    extRoot,
    extHarnessEnabled: true,
    ownerPassphrase: "test-owner-passphrase-123",
    adminToken,
    tunnelToken,
    ...extra,
  });
  await new Promise((r) => srv.server.listen(0, "127.0.0.1", r));
  const baseUrl = `http://127.0.0.1:${srv.server.address().port}`;
  return {
    srv, tmpDir, filesRoot, extRoot, adminToken, tunnelToken, baseUrl,
    async rpc(body, headers = {}) {
      const res = await fetch(`${baseUrl}/mcp`, {
        method: "POST",
        headers: { Authorization: `Bearer ${adminToken}`, "Content-Type": "application/json", ...headers },
        body: JSON.stringify(body),
      });
      return { status: res.status, headers: res.headers, json: await res.json() };
    },
    async close() {
      await new Promise((r) => { srv.server.closeAllConnections?.(); srv.server.close(r); });
      await srv.audit?.flush?.().catch(() => {});
      await fsp.rm(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    },
  };
}

test("1. Fixed 7-tool static surface + full base workspace CRUD (brief, search, read_slices, apply_edits, handoff_task)", async () => {
  const ctx = await startTestServer();
  try {
    const init = await ctx.rpc({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-11-25" } });
    assert.equal(init.status, 200);
    assert.equal(init.json.result.serverInfo.version, "1.6.0");

    const list = await ctx.rpc({ jsonrpc: "2.0", id: 2, method: "tools/list" });
    const names = list.json.result.tools.map((t) => t.name);
    assert.deepEqual(names, ["workspace_brief", "batch_search", "read_slices", "apply_edits", "handoff_task", "ext_invoke", "cli_run"]);

    // Write + edit + read + outline + search
    const wr = await ctx.rpc({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "apply_edits", arguments: { edits: [{ path: "files/demo.mjs", action: "write", content: "export function greet(name) {\n  return `hi ${name}`;\n}\n" }] } } });
    assert.equal(wr.json.result.isError, undefined);

    const rd = await ctx.rpc({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "read_slices", arguments: { outlines: ["files/demo.mjs"], slices: [{ path: "files/demo.mjs", start_line: 1, end_line: 3 }] } } });
    assert.match(rd.json.result.content[0].text, /fn greet \[1-3\]/);
    assert.match(rd.json.result.content[0].text, /1 \| export function greet/);

    const ed = await ctx.rpc({ jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "apply_edits", arguments: { edits: [{ path: "files/demo.mjs", action: "edit", hunks: [{ old_text: "hi ${name}", new_text: "hello ${name}" }] }] } } });
    assert.match(ed.json.result.content[0].text, /snap=snap_/);

    const sr = await ctx.rpc({ jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "batch_search", arguments: { queries: [{ type: "text", query: "hello", path: "files" }] } } });
    assert.match(sr.json.result.content[0].text, /files\/demo\.mjs:2/);

    // Handoff task propose -> pull
    const prop = await ctx.rpc({ jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: "handoff_task", arguments: { action: "push", mode: "propose", title: "Test proposal", summary: "Verify v1.5.0" } } });
    assert.match(prop.json.result.content[0].text, /"ok":true/);
  } finally {
    await ctx.close();
  }
});

test("2. v1.4.2 security invariants: .env tiered protection, 20m TTL, force_ask 5m, tamper rejection, readonly harness.config.json", async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "gh-v150-sec-"));
  try {
    const defCfg = loadHarnessConfig({ extRoot: tmpDir }).config;
    assert.equal(defCfg.thresholds.approval_ttl_ms, 1_200_000);
    assert.notEqual(evaluateRuleDecision(defCfg, { category: "cli", target: 'node -e "console.log(entry.env, process.env.NODE_ENV)"' }).decision, "deny");
    const envRead = evaluateRuleDecision(defCfg, { category: "cli", target: "cat .env" });
    assert.equal(envRead.decision, "deny");
    assert.equal(envRead.isCoreRedline, false);
    assert.ok(matchesCoreHardRedline("paths", path.join(PROJECT_ROOT, ".env")));
    assert.ok(matchesCoreHardRedline("paths", "data/oauth-state.json"));

    let now = 1_000_000;
    defCfg.thresholds.min_confirm_delay_ms = 0;
    defCfg.permissions.cli["deploy *"] = "ask";
    defCfg.permissions.cli["nuke *"] = "force_ask";
    defCfg.permissions.paths["**/.env"] = "ask";
    const hooks = createPolicyHooks({ config: defCfg, nowFn: () => now });

    const askEnv = hooks.preToolUse({ tool: "read_slices", targetPath: "app/.env", args: { path: "app/.env" }, sessionId: "s1" });
    assert.equal(askEnv.needs_approval, true);
    const persistDenied = hooks.preToolUse({ tool: "read_slices", targetPath: "app/.env", args: { path: "app/.env" }, approval_id: askEnv.approval_id, grant_scope: "persist", sessionId: "s1" });
    assert.equal(persistDenied.error_code, "APPROVAL_SCOPE_DENIED");

    const forceAsk = hooks.preToolUse({ tool: "cli_run", command: "nuke db", args: { command: "nuke db" } });
    assert.equal(forceAsk.expires_at - now, 300_000);
    assert.deepEqual(forceAsk.suggested_choices.map((c) => c.scope), ["once", "deny_once"]);
    const scopeDenied = hooks.preToolUse({ tool: "cli_run", command: "nuke db", args: { command: "nuke db" }, approval_id: forceAsk.approval_id, grant_scope: "session" });
    assert.equal(scopeDenied.error_code, "APPROVAL_SCOPE_DENIED");

    const depAsk = hooks.preToolUse({ tool: "cli_run", command: "deploy staging", args: { command: "deploy staging" } });
    assert.deepEqual(depAsk.suggested_choices.map((c) => c.scope), ["once", "session", "persist", "deny_once"]);
    const tampered = hooks.preToolUse({ tool: "cli_run", command: "deploy prod", args: { command: "deploy prod" }, approval_id: depAsk.approval_id });
    assert.equal(tampered.error_code, "APPROVAL_PAYLOAD_MISMATCH");

    assert.equal(hooks.preToolUse({ tool: "read_slices", targetPath: "ext/harness.config.json", args: { path: "ext/harness.config.json" } }).allowed, true);
    assert.equal(hooks.preToolUse({ tool: "apply_edits", targetPath: "ext/harness.config.json", args: { edits: [{ path: "ext/harness.config.json" }] } }).decision, "force_ask");

    hooks.onLoopError({ tool: "cli_run", errorMessage: "e" });
    hooks.onLoopError({ tool: "cli_run", errorMessage: "e" });
    const brk = hooks.onLoopError({ tool: "cli_run", errorMessage: "e" });
    assert.equal(brk.circuit_broken, true);
    assert.ok(brk.error_code);

    assert.ok(resolveShellSpawn("pwsh", "Write-Output hi").args.at(-1).includes("UTF8Encoding"));
    assert.ok(!SERVER_INSTRUCTIONS.includes("cua-driver"));
    assert.equal(buildCompactServerSchemaDoc({ server: "s", tools: [{ name: "a", description: "DEPRECATED: old" }, { name: "b", description: "ok" }] }).tools.length, 1);
  } finally {
    await fsp.rm(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test("3. Network optimization: Brotli/Gzip downlink compression, ETag 304, and Gzip uplink decompression", async () => {
  const ctx = await startTestServer();
  try {
    // Downlink Brotli compression on tools/list
    const rawRes = await fetch(`${ctx.baseUrl}/mcp`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ctx.adminToken}`, "Content-Type": "application/json", "Accept-Encoding": "identity" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 10, method: "tools/list" }),
    });
    const rawText = await rawRes.text();

    // Use raw http to inspect compressed wire bytes without auto-decompression
    const http = await import("node:http");
    const wireBytes = await new Promise((resolve, reject) => {
      const req = http.request(`${ctx.baseUrl}/mcp`, {
        method: "POST",
        headers: { Authorization: `Bearer ${ctx.adminToken}`, "Content-Type": "application/json", "Accept-Encoding": "br, gzip" },
      }, (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => resolve({ enc: res.headers["content-encoding"], buf: Buffer.concat(chunks) }));
      });
      req.on("error", reject);
      req.end(JSON.stringify({ jsonrpc: "2.0", id: 11, method: "tools/list" }));
    });
    assert.equal(wireBytes.enc, "br");
    assert.ok(wireBytes.buf.length < Buffer.byteLength(rawText) * 0.55, `Expected >45% compression, got ${wireBytes.buf.length}/${Buffer.byteLength(rawText)}`);
    assert.equal(JSON.parse(zlib.brotliDecompressSync(wireBytes.buf).toString("utf8")).result.tools.length, 7);

    // Uplink Gzip request body decompression on /mcp
    const bigReq = JSON.stringify({ jsonrpc: "2.0", id: 12, method: "tools/call", params: { name: "apply_edits", arguments: { edits: [{ path: "files/up.txt", action: "write", content: "A".repeat(4000) }] } } });
    const gzBody = zlib.gzipSync(Buffer.from(bigReq, "utf8"));
    assert.ok(gzBody.length < 200);
    const upRes = await fetch(`${ctx.baseUrl}/mcp`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ctx.adminToken}`, "Content-Type": "application/json", "Content-Encoding": "gzip" },
      body: gzBody,
    });
    assert.equal(upRes.status, 200);
    assert.match((await upRes.json()).result.content[0].text, /files\/up\.txt/);

    // ETag + 304 Not Modified on /api/ext/catalog
    const cat1 = await fetch(`${ctx.baseUrl}/api/ext/catalog`, { headers: { Authorization: `Bearer ${ctx.adminToken}` } });
    assert.equal(cat1.status, 200);
    const etag = cat1.headers.get("etag");
    assert.ok(etag);
    const cat2 = await fetch(`${ctx.baseUrl}/api/ext/catalog`, { headers: { Authorization: `Bearer ${ctx.adminToken}`, "If-None-Match": etag } });
    assert.equal(cat2.status, 304);

    // Tunnel uplink helper uses Gzip for >= 512B payloads
    const replyRes = await postTunnelJson(`${ctx.baseUrl}/_tunnel/reply`, ctx.tunnelToken, { id: "rpc_missing", result: "X".repeat(2000) });
    assert.equal(replyRes.compressed, true);
    assert.ok(replyRes.wireBytes < replyRes.rawBytes * 0.15);
  } finally {
    await ctx.close();
  }
});

test("4. Open Harness State Directory (state/INDEX.md + real state/* files + security guardrails)", async () => {
  const ctx = await startTestServer();
  try {
    // 1. Minimal MCP resources/list points to harness://state/INDEX.md (no 13 hardcoded views)
    const rList = await ctx.rpc({ jsonrpc: "2.0", id: 20, method: "resources/list" }, { "MCP-Protocol-Version": "2026-07-28" });
    assert.equal(rList.json.result.resultType, "complete");
    assert.equal(rList.json.result.cacheScope, "private");
    assert.ok(rList.json.result.resources.some((r) => r.uri === "harness://state/INDEX.md"));

    // 2. Run a CLI job, then inspect real state/ files via read_slices & resources/read
    const cli = await ctx.rpc({ jsonrpc: "2.0", id: 22, method: "tools/call", params: { name: "cli_run", arguments: { shell: process.platform === "win32" ? "pwsh" : "bash", command: "echo hello_v150_state" } } });
    const cliObj = JSON.parse(cli.json.result.content[0].text);
    assert.equal(cliObj.ok, true);

    const viaRes = await ctx.rpc({ jsonrpc: "2.0", id: 23, method: "resources/read", params: { uri: "harness://state/INDEX.md" } });
    assert.match(viaRes.json.result.contents[0].text, /Harness Open State Index/);
    assert.match(viaRes.json.result.contents[0].text, /jobs=1/);
    assert.ok(viaRes.json.result.contents[0]._meta.etag.startsWith("sha256:"));

    const viaTool = await ctx.rpc({
      jsonrpc: "2.0", id: 24, method: "tools/call",
      params: { name: "read_slices", arguments: { slices: [{ path: "state/live/meter.json" }, { path: `state/live/jobs/${cliObj.id}.log`, start_line: 1, end_line: 5 }] } },
    });
    const toolText = viaTool.json.result.content[0].text;
    assert.match(toolText, /tx_saved_ratio/);
    assert.match(toolText, /<UNTRUSTED_EXT_DATA source="job:/);
    assert.match(toolText, /hello_v150_state/);

    // 3. Traversal & retired URI strictly rejected with -32602
    const bad = await ctx.rpc({ jsonrpc: "2.0", id: 25, method: "resources/read", params: { uri: "harness://state/../secret" } });
    assert.equal(bad.json.error.code, -32602);
  } finally {
    await ctx.close();
  }
});

test("5. /ui/extensions + /api/ext/* catalog, plugin toggle, and CORE_REDLINE_LOCKED", async () => {
  const ctx = await startTestServer();
  try {
    const plugDir = path.join(ctx.extRoot, "plugins", "demo-plug");
    await fsp.mkdir(path.join(plugDir, "skills", "hi"), { recursive: true });
    await fsp.writeFile(path.join(plugDir, "plugin.json"), JSON.stringify({ id: "demo-plug", name: "demo-plug", description: "Demo" }));
    await fsp.writeFile(path.join(plugDir, "skills", "hi", "SKILL.md"), "---\nname: hi\ndescription: Hi skill\n---\nBody\n");

    const ui = await fetch(`${ctx.baseUrl}/ui/extensions`);
    assert.equal(ui.status, 200);
    assert.match(await ui.text(), /扩展目录控制台/);

    const tog = await fetch(`${ctx.baseUrl}/api/ext/plugins/toggle`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ctx.adminToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ plugin_id: "demo-plug", enabled: false }),
    });
    assert.equal(tog.status, 200);
    assert.match(await fsp.readFile(path.join(ctx.extRoot, "index.md"), "utf8"), /Disabled Plugins: demo-plug/);

    const red = await fetch(`${ctx.baseUrl}/api/ext/policy/rule`, {
      method: "POST",
      headers: { Authorization: `Bearer ${ctx.adminToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ category: "paths", pattern: "data/oauth-state.json", decision: "allow" }),
    });
    assert.equal(red.status, 403);
    assert.equal((await red.json()).error_code, "CORE_REDLINE_LOCKED");
  } finally {
    await ctx.close();
  }
});
