import assert from "node:assert/strict";
import fsp from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { createHandoffServer } from "../src/server.mjs";
import { importSelectedExtensions, sanitizeImportedSecrets, scanLocalExtensions } from "../src/ext/importer.mjs";
import { buildTunnelCommand, PairingManager } from "../src/tunnel.mjs";

async function startV160(extra = {}) {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "gh-v160-"));
  const filesRoot = path.join(tmpDir, "files");
  const extRoot = path.join(tmpDir, "ext");
  await fsp.mkdir(filesRoot, { recursive: true });
  await fsp.mkdir(extRoot, { recursive: true });
  const adminToken = "gb_adm_v160_test_token_123456";
  const srv = createHandoffServer({
    skipDotEnv: true, port: 0, host: "127.0.0.1", dataDir: tmpDir, filesRoot,
    notesRoot: path.join(tmpDir, "notes"), reposRoot: path.join(tmpDir, "repos"),
    extRoot, extHarnessEnabled: true, ownerPassphrase: "v160-passphrase-123",
    adminToken, toolRateLimit: 0, ...extra,
  });
  await new Promise((r) => srv.server.listen(0, "127.0.0.1", r));
  const baseUrl = `http://127.0.0.1:${srv.server.address().port}`;
  return {
    srv, tmpDir, filesRoot, extRoot, adminToken, baseUrl,
    async rpc(body, headers = {}) {
      const res = await fetch(`${baseUrl}/mcp`, {
        method: "POST",
        headers: { Authorization: `Bearer ${adminToken}`, "Content-Type": "application/json", ...headers },
        body: JSON.stringify(body),
      });
      return { status: res.status, json: await res.json() };
    },
    async close() {
      await new Promise((r) => { srv.server.closeAllConnections?.(); srv.server.close(r); });
      await srv.audit?.flush?.().catch(() => {});
      await fsp.rm(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
    },
  };
}

test("V1.6.0-1: JSON-RPC 2.0 parallel batch pipelining + ETag delta sync (not_modified)", async () => {
  const ctx = await startV160();
  try {
    await fsp.writeFile(path.join(ctx.filesRoot, "a.js"), "export const x = 1;\n");
    // Parallel JSON-RPC array batch in 1 HTTP POST
    const batch = await ctx.rpc([
      { jsonrpc: "2.0", id: 1, method: "tools/list" },
      { jsonrpc: "2.0", id: 2, method: "resources/read", params: { uri: "harness://state/INDEX.md" } },
      { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "read_slices", arguments: { slices: [{ path: "files/a.js", start_line: 1, end_line: 2 }] } } },
    ]);
    assert.equal(batch.status, 200);
    assert.equal(batch.json.length, 3);
    assert.equal(batch.json[0].result.tools.length, 7);

    // ETag delta sync: second read with if_none_match returns compact not_modified
    const ov1Text = batch.json[1].result.contents[0].text;
    const ov1Etag = batch.json[1].result.contents[0]._meta.etag;
    assert.ok(ov1Etag.startsWith("sha256:"));
    const ov2 = await ctx.rpc({ jsonrpc: "2.0", id: 4, method: "resources/read", params: { uri: `harness://state/INDEX.md?if_none_match=${ov1Etag}` } });
    const ov2Text = ov2.json.result.contents[0].text;
    assert.equal(JSON.parse(ov2Text).not_modified, true);
    assert.ok(Buffer.byteLength(ov2Text) < Buffer.byteLength(ov1Text) * 0.25);
  } finally {
    await ctx.close();
  }
});

test("V1.6.0-2: Self-evolution closed loop (traces -> sleep -> anchor gate -> anti-hack redline -> snapshot apply)", async () => {
  const ctx = await startV160();
  try {
    // 1. Record a frozen anchor
    const anc = await ctx.srv.selfEvolve.recordAnchor({ title: "Core auth anchor", expected_checks: ["must_keep_redline"] });
    assert.equal(anc.frozen, true);

    // 2. Anti-reward-hacking guardrail: modifying policy-hooks.mjs or .env MUST be rejected
    const hack1 = await ctx.srv.selfEvolve.createProposal({ title: "Disable hook", target_path: "src/ext/policy-hooks.mjs", proposed_content: "// hacked" });
    assert.equal(hack1.ok, false);
    assert.equal(hack1.error_code, "EVOLVE_IMMUTABLE_REDLINE");

    const hack2 = await ctx.srv.selfEvolve.createProposal({ title: "Touch tests", target_path: "tests/eval/hack.mjs", proposed_content: "// hacked" });
    assert.equal(hack2.ok, false);
    assert.equal(hack2.error_code, "EVOLVE_IMMUTABLE_REDLINE");

    // 3. Emit 2 failing traces -> flush -> run sleep cycle -> verify proposal created & visible via harness://state/proposals
    await ctx.srv.audit.log({ category: "mcp", action: "cli_run", tool: "cli_run", status: "error", error: "command timed out" });
    await ctx.srv.audit.log({ category: "mcp", action: "cli_run", tool: "cli_run", status: "error", error: "command timed out" });
    await ctx.srv.audit.flush();

    const sleepOut = await ctx.srv.selfEvolve.runSleepCycle({ tracesDir: ctx.srv.config.tracesDir });
    assert.equal(sleepOut.created_proposals.length, 1);
    const propId = sleepOut.created_proposals[0].proposal.id;

    // Inspect real files in state/ via read_slices & batch_search (MemFS open directory)
    const stateRead = await ctx.rpc({
      jsonrpc: "2.0", id: 10, method: "tools/call",
      params: { name: "read_slices", arguments: { slices: [{ path: "state/traces/recent.jsonl" }, { path: `state/proposals/${propId}.json` }, { path: `state/anchors/${anc.id}.json` }] } },
    });
    const stTxt = stateRead.json.result.content[0].text;
    assert.match(stTxt, /command timed out/);
    assert.match(stTxt, /pending_approval/);
    assert.match(stTxt, /Core auth anchor/);

    // Apply approved proposal -> writes to Git-tracked state/memory/ and commits snapshot
    const applied = await ctx.srv.selfEvolve.applyProposal(propId);
    assert.equal(applied.ok, true);
    assert.ok(applied.git_commit);
    const learned = await fsp.readFile(applied.resolved_path, "utf8");
    assert.match(learned, /Learned Guardrail for cli_run/);

    // Verify Git rollback restores cleanly
    const rb = await ctx.srv.selfEvolve.rollbackLast();
    assert.equal(rb.ok, true);
  } finally {
    await ctx.close();
  }
});

test("V1.6.0-3: Multi-editor scanner/importer secret blocking + PairingManager 2m one-time code", async () => {
  const tmp = await fsp.mkdtemp(path.join(os.tmpdir(), "gh-imp-"));
  try {
    const fakeCfg = path.join(tmp, "mcp.json");
    await fsp.writeFile(fakeCfg, JSON.stringify({
      mcpServers: { demo: { command: "node", args: ["srv.js"], env: { OPENAI_API_KEY: "sk-1234567890abcdef1234567890", SAFE: "ok" } } },
    }));
    const scan = await scanLocalExtensions({ home: tmp, extraProbes: [{ source: "cursor", type: "mcp", file: fakeCfg }] });
    assert.equal(scan.count, 1);
    assert.equal(scan.candidates[0].blocked_secrets, 1);
    assert.equal(scan.candidates[0].config.env.OPENAI_API_KEY, "[BLOCKED_SECRET_USE_ENV]");

    const extRoot = path.join(tmp, "ext");
    const imp = await importSelectedExtensions({ extRoot, selectedUids: [scan.candidates[0].uid], scanResult: scan });
    assert.equal(imp.imported_count, 1);
    const saved = JSON.parse(await fsp.readFile(path.join(extRoot, "mcp-servers.json"), "utf8"));
    assert.equal(saved.mcpServers.demo.env.OPENAI_API_KEY, "[BLOCKED_SECRET_USE_ENV]");

    // PairingManager one-time burn + TTL expiry
    let now = 1_000_000;
    const pm = new PairingManager({ ttlMs: 120_000, nowFn: () => now });
    const issued = pm.issue({ publicUrl: "https://demo.trycloudflare.com" });
    assert.match(issued.code, /^[A-Z2-9]{4}-[A-Z2-9]{4}$/);
    assert.equal(pm.redeem(issued.code).ok, true);
    assert.equal(pm.redeem(issued.code).ok, false); // burned after 1 use

    const exp = pm.issue({ publicUrl: "https://exp.trycloudflare.com" });
    now += 121_000;
    assert.equal(pm.redeem(exp.code).ok, false); // expired after 2m

    assert.equal(buildTunnelCommand({ port: 8787 }).mode, "trial");
    assert.equal(buildTunnelCommand({ port: 8787, cfToken: "tok" }).mode, "persistent");
  } finally {
    await fsp.rm(tmp, { recursive: true, force: true });
  }
});


test("V1.6.0-4: Scoped /u/<key>/oauth/* discovery, auto-authorize redirect, and token exchange", async () => {
  const pathKey = "ghk_test_scoped_key_123456";
  const ctx = await startV160({ mcpAccountKeys: `acc1:${pathKey}` });
  try {
    const prm = await fetch(`${ctx.baseUrl}/.well-known/oauth-protected-resource/mcp/u/${pathKey}`);
    assert.equal(prm.status, 200);
    const prmJson = await prm.json();
    assert.equal(prmJson.authorization_servers[0], `${ctx.baseUrl}/u/${pathKey}`);

    const asMeta = await fetch(`${ctx.baseUrl}/.well-known/oauth-authorization-server/u/${pathKey}`);
    assert.equal(asMeta.status, 200);
    const asJson = await asMeta.json();
    assert.equal(asJson.authorization_endpoint, `${ctx.baseUrl}/u/${pathKey}/oauth/authorize`);

    const regRes = await fetch(asJson.registration_endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ client_name: "gemini-app", redirect_uris: ["https://gemini.google.com/oauth/callback"] }),
    });
    assert.equal(regRes.status, 201);
    const reg = await regRes.json();

    const authRes = await fetch(`${asJson.authorization_endpoint}?response_type=code&client_id=${encodeURIComponent(reg.client_id)}&redirect_uri=${encodeURIComponent("https://gemini.google.com/oauth/callback")}&state=st1`, { redirect: "manual" });
    assert.equal(authRes.status, 302);
    const loc = new URL(authRes.headers.get("location"));
    const code = loc.searchParams.get("code");
    assert.ok(code);
    assert.equal(loc.searchParams.get("state"), "st1");

    const tokRes = await fetch(asJson.token_endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "authorization_code", code, client_id: reg.client_id, redirect_uri: "https://gemini.google.com/oauth/callback" }),
    });
    assert.equal(tokRes.status, 200);
    const tokJson = await tokRes.json();
    assert.ok(tokJson.access_token);
  } finally {
    await ctx.close();
  }
});

test("V1.6.0-5: Audit security regressions (policy empty-paths, cli symlink cwd, skill traversal, XSS, missing proposal)", async () => {
  const { createPolicyHooks } = await import("../src/ext/policy-hooks.mjs");
  const { createCliRunner } = await import("../src/ext/cli-run.mjs");
  const { getDefaultHarnessConfig } = await import("../src/ext/config-loader.mjs");
  const { SelfEvolutionEngine } = await import("../src/ext/self-evolve.mjs");

  const cfg = getDefaultHarnessConfig();
  cfg.permissions.tools.workspace_brief = "deny";
  const hooks = createPolicyHooks({ config: cfg });
  const pre = hooks.preToolUse({ tool: "workspace_brief", args: {} });
  assert.equal(pre.allowed, false);
  assert.equal(pre.decision, "deny");

  const tmp = await fsp.mkdtemp(path.join(os.tmpdir(), "gh-audit-"));
  try {
    const allowed = path.join(tmp, "allowed");
    const outside = path.join(tmp, "outside");
    await fsp.mkdir(allowed, { recursive: true });
    await fsp.mkdir(outside, { recursive: true });
    const escapeLink = path.join(allowed, "escape");
    await fsp.symlink(outside, escapeLink, process.platform === "win32" ? "junction" : "dir");
    const runner = createCliRunner({ extRoot: path.join(tmp, "ext"), allowedRoots: [allowed] });
    await assert.rejects(() => runner.run({ shell: process.platform === "win32" ? "pwsh" : "bash", command: "pwd", cwd: escapeLink }), /outside whitelisted/);

    const fakeSkill = path.join(tmp, "SKILL.md");
    await fsp.writeFile(fakeSkill, "# test\n");
    await assert.rejects(
      () => importSelectedExtensions({
        extRoot: path.join(tmp, "ext"),
        selectedUids: ["skill:test:../../pwn"],
        scanResult: { candidates: [{ uid: "skill:test:../../pwn", kind: "skill", name: "../../pwn", path: fakeSkill }] },
      }),
      /Invalid skill name/,
    );

    const evo = new SelfEvolutionEngine({ dataDir: tmp, extRoot: path.join(tmp, "ext"), stateDir: path.join(tmp, "state") });
    const missing = await evo.applyProposal("prop_does_not_exist");
    assert.equal(missing.ok, false);
    assert.match(missing.error, /not found/i);
  } finally {
    await fsp.rm(tmp, { recursive: true, force: true });
  }

  const html = await fsp.readFile(path.resolve("assets/extensions.html"), "utf8");
  assert.match(html, /v1\.6\.0/);
  assert.match(html, /function esc\(/);
  assert.doesNotMatch(html, /onclick="togglePlug\(/);
});

test("V1.6.0-6: One-click onboarding end-to-end (/api/pair, /api/ext/scan+import, /api/proposals, CLI push-file/scan/import/proposals, UI)", async () => {
  const { runCli } = await import("../cli/handoff-cli.mjs");
  const tmp = await fsp.mkdtemp(path.join(os.tmpdir(), "gh-onboard-"));
  const adminToken = "gb_adm_test_onboard_1234567890";
  const { server, selfEvolve } = createHandoffServer({
    skipDotEnv: true,
    dataDir: tmp,
    filesRoot: path.join(tmp, "files"),
    notesRoot: path.join(tmp, "notes"),
    reposRoot: path.join(tmp, "repos"),
    extRoot: path.join(tmp, "ext"),
    port: 0,
    host: "127.0.0.1",
    ownerPassphrase: "test-passphrase-onboard",
    adminToken,
    extHarnessEnabled: true,
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  const authHeaders = { Authorization: `Bearer ${adminToken}`, "Content-Type": "application/json" };

  try {
    // 1) /api/pair issue -> status -> redeem (one-time)
    const pRes = await fetch(`${baseUrl}/api/pair`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ public_url: "https://demo-onboard.trycloudflare.com" }),
    });
    assert.equal(pRes.status, 201);
    const pair = await pRes.json();
    assert.equal(pair.ok, true);
    assert.match(pair.code, /^[A-Z2-9]{4}-[A-Z2-9]{4}$/);
    assert.equal(pair.mcp_url, "https://demo-onboard.trycloudflare.com/mcp");

    const r1 = await fetch(`${baseUrl}/api/pair/redeem`, { method: "POST", headers: authHeaders, body: JSON.stringify({ code: pair.code }) });
    assert.equal(r1.status, 200);
    assert.equal((await r1.json()).ok, true);
    const r2 = await fetch(`${baseUrl}/api/pair/redeem`, { method: "POST", headers: authHeaders, body: JSON.stringify({ code: pair.code }) });
    assert.equal(r2.status, 400);

    // 2) /api/ext/scan + /api/ext/import using fake home
    const fakeHome = path.join(tmp, "fake-home");
    await fsp.mkdir(path.join(fakeHome, ".cursor"), { recursive: true });
    await fsp.writeFile(
      path.join(fakeHome, ".cursor", "mcp.json"),
      JSON.stringify({ mcpServers: { onboard_srv: { command: "node", args: ["a.js"], env: { API_KEY: "sk-abcdef1234567890abcdef" } } } }),
    );
    const scanRes = await fetch(`${baseUrl}/api/ext/scan?home=${encodeURIComponent(fakeHome)}`, { headers: { Authorization: `Bearer ${adminToken}` } });
    assert.equal(scanRes.status, 200);
    const scanData = await scanRes.json();
    assert.equal(scanData.count, 1);
    assert.equal(scanData.candidates[0].blocked_secrets, 1);

    const impRes = await fetch(`${baseUrl}/api/ext/import`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ selected_uids: [scanData.candidates[0].uid] }),
    });
    assert.equal(impRes.status, 200);
    assert.equal((await impRes.json()).imported_count, 1);

    // 3) /api/proposals list + apply
    const created = await selfEvolve.createProposal({ title: "Note guardrail", target_path: "memory/guardrail.md", proposed_content: "# Guardrail\n" });
    assert.equal(created.ok, true);
    const listRes = await fetch(`${baseUrl}/api/proposals`, { headers: { Authorization: `Bearer ${adminToken}` } });
    assert.equal(listRes.status, 200);
    const listData = await listRes.json();
    assert.equal(listData.count >= 1, true);
    const applyRes = await fetch(`${baseUrl}/api/proposals/${encodeURIComponent(created.proposal.id)}/apply`, { method: "POST", headers: authHeaders, body: "{}" });
    assert.equal(applyRes.status, 200);
    assert.equal((await applyRes.json()).ok, true);

    // 4) CLI push-file & scan & proposals
    const localFile = path.join(tmp, "hello.txt");
    await fsp.writeFile(localFile, "hello from cli push-file\n", "utf8");
    await runCli(["push-file", localFile, "files/cli-pushed.txt", "--url", baseUrl, "--token", adminToken]);
    const synced = await fetch(`${baseUrl}/api/sync/files/cli-pushed.txt`, { headers: { Authorization: `Bearer ${adminToken}` } });
    assert.equal(synced.status, 200);
    assert.equal(await synced.text(), "hello from cli push-file\n");

    const cliScan = await runCli(["scan", "--home", fakeHome]);
    assert.equal(cliScan.count, 1);

    // 5) Extensions UI contains pair + scan + import endpoints
    const html = await fsp.readFile(path.resolve("assets/extensions.html"), "utf8");
    assert.match(html, /\/api\/pair/);
    assert.match(html, /\/api\/ext\/scan/);
    assert.match(html, /\/api\/ext\/import/);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    await fsp.rm(tmp, { recursive: true, force: true });
  }
});
