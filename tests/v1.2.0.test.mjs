import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { createBridgeServer } from "../src/server.mjs";

const execFileAsync = promisify(execFile);

async function startTestServer(overrides = {}) {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "ghm-v110-"));
  const appRepo = path.join(tmpDir, "sample-repo");
  await fs.mkdir(path.join(appRepo, "src"), { recursive: true });
  await fs.writeFile(
    path.join(appRepo, "src", "demo.mjs"),
    ["export function greet(name) {", "  return `hello ${name}`;", "}", "", "export class Worker {", "  run() {", "    return 42;", "  }", "}", "", "export function destructured({ a, b }) {", "  return a + b;", "}", ""].join("\n"),
    "utf8"
  );
  await fs.writeFile(
    path.join(appRepo, "notes.md"),
    "# Architecture\n\nIntro\n\n## Details\n\nSecret sample: sk-proj-1234567890abcdefghijklmno\n",
    "utf8"
  );

  const instance = createBridgeServer({
    skipDotEnv: true,
    baseDir: tmpDir,
    dataDir: path.join(tmpDir, "data"),
    port: 0,
    host: "127.0.0.1",
    ownerPassphrase: "test-passphrase-123456",
    adminToken: "gb_adm_test_token_1234567890",
    mounts: [{ name: "sample", path: appRepo, mode: "ro" }],
    ...overrides,
  });

  await new Promise((resolve) => instance.server.listen(0, "127.0.0.1", resolve));
  const addr = instance.server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  async function rpc(method, params = {}, id = 1) {
    const res = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: { Authorization: `Bearer ${instance.config.adminToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
    });
    assert.equal(res.status, 200);
    return res.json();
  }

  return {
    tmpDir, appRepo, baseUrl, instance, rpc,
    async close() {
      instance.server.closeAllConnections?.();
      await new Promise((resolve) => instance.server.close(resolve));
      await fs.rm(tmpDir, { recursive: true, force: true });
    },
  };
}

test("v1.2.0 exposes exactly 6 compact tools and respects profile/tools filtering", async () => {
  const srv = await startTestServer();
  try {
    const list = await srv.rpc("tools/list");
    assert.deepEqual(list.result.tools.map((t) => t.name), [
      "workspace_brief", "batch_search", "quick_outline", "read_slices", "apply_edits", "handoff_task",
    ]);
  } finally { await srv.close(); }

  const minimal = await startTestServer({ mcpProfile: "minimal", schemaCompat: "minimal" });
  try {
    const list = await minimal.rpc("tools/list");
    assert.equal(list.result.tools.length, 5);
    assert.ok(!list.result.tools.some((t) => t.name === "handoff_task"));
    assert.equal(list.result.tools[0].inputSchema.additionalProperties, undefined);
  } finally { await minimal.close(); }
});

test("workspace_brief, batch_search, quick_outline, read_slices work together within budget", async () => {
  const srv = await startTestServer();
  try {
    const brief = await srv.rpc("tools/call", { name: "workspace_brief", arguments: {} });
    const briefText = brief.result.content[0].text;
    assert.ok(Buffer.byteLength(briefText, "utf8") <= 1536);
    assert.match(briefText, /sample\[ro/);

    const search = await srv.rpc("tools/call", {
      name: "batch_search",
      arguments: {
        queries: [
          { type: "text", query: "greet", path: "sample" },
          { type: "glob", query: "*.mjs|*.md", path: "sample" },
          { type: "fuzzy", query: "demo", path: "sample" },
        ],
      },
    });
    assert.match(search.result.content[0].text, /sample\/src\/demo\.mjs/);

    const outline = await srv.rpc("tools/call", {
      name: "quick_outline",
      arguments: { paths: ["sample/src/demo.mjs", "sample/notes.md"] },
    });
    assert.match(outline.result.content[0].text, /fn greet \[1-3\]/);
    assert.match(outline.result.content[0].text, /fn destructured \[11-13\]/);
    assert.match(outline.result.content[0].text, /h2 Details/);

    const slices = await srv.rpc("tools/call", {
      name: "read_slices",
      arguments: { requests: [{ path: "sample/src/demo.mjs", start_line: 1, end_line: 3 }] },
    });
    assert.match(slices.result.content[0].text, /1 \| export function greet/);
  } finally { await srv.close(); }
});

test("apply_edits enforces ro mounts, atomic rollback, CRLF preservation, and snapshots", async () => {
  const srv = await startTestServer();
  try {
    const roRes = await srv.rpc("tools/call", {
      name: "apply_edits",
      arguments: { edits: [{ path: "sample/src/demo.mjs", action: "write", content: "hack" }] },
    });
    assert.equal(roRes.result.isError, true);

    await srv.rpc("tools/call", {
      name: "apply_edits",
      arguments: { edits: [{ path: "files/doc.txt", action: "write", content: "line1\r\nline2\r\nline3\r\n" }] },
    });

    const failRes = await srv.rpc("tools/call", {
      name: "apply_edits",
      arguments: {
        edits: [
          { path: "files/doc.txt", hunks: [{ old_text: "line2", new_text: "CHANGED" }] },
          { path: "files/missing.txt", action: "edit", hunks: [{ old_text: "x", new_text: "y" }] },
        ],
      },
    });
    assert.equal(failRes.result.isError, true);
    assert.equal(await fs.readFile(path.join(srv.instance.config.filesRoot, "doc.txt"), "utf8"), "line1\r\nline2\r\nline3\r\n");

    const editRes = await srv.rpc("tools/call", {
      name: "apply_edits",
      arguments: { edits: [{ path: "files/doc.txt", hunks: [{ old_text: "line2", new_text: "line2_updated" }] }], diff: true },
    });
    const receipt = JSON.parse(editRes.result.content[0].text);
    assert.equal(receipt.ok, true);
    assert.ok(receipt.committed[0].backup_id);
    assert.equal(await fs.readFile(path.join(srv.instance.config.filesRoot, "doc.txt"), "utf8"), "line1\r\nline2_updated\r\nline3\r\n");
  } finally { await srv.close(); }
});

test("toggleable redaction service masks secrets when ON and preserves raw text when OFF", async () => {
  const srv = await startTestServer({ redactionEnabled: true });
  try {
    const maskedRes = await srv.rpc("tools/call", { name: "read_slices", arguments: { requests: [{ path: "sample/notes.md" }] } });
    assert.ok(maskedRes.result.content[0].text.includes("[REDACTED_API_KEY]"));

    const toggleOff = await fetch(`${srv.baseUrl}/api/redaction`, {
      method: "PUT",
      headers: { Authorization: `Bearer ${srv.instance.config.adminToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ enabled: false }),
    });
    assert.equal(toggleOff.status, 200);
    assert.equal((await toggleOff.json()).redaction_enabled, false);

    const rawRes = await srv.rpc("tools/call", { name: "read_slices", arguments: { requests: [{ path: "sample/notes.md" }] } });
    assert.ok(rawRes.result.content[0].text.includes("sk-proj-1234567890abcdefghijklmno"));
  } finally { await srv.close(); }
});

test("handoff_task supports 1-call pull+claim and 1-call push+inline_files", async () => {
  const srv = await startTestServer();
  try {
    const task = await srv.instance.store.createTask({ title: "Review v1.2.0", objective: "Inspect demo.mjs", attached_files: ["notes:welcome.md"] });
    const pullRes = await srv.rpc("tools/call", { name: "handoff_task", arguments: { action: "pull", task_id: task.id, claim: true } });
    assert.equal(JSON.parse(pullRes.result.content[0].text).status, "in_progress");

    const pushRes = await srv.rpc("tools/call", {
      name: "handoff_task",
      arguments: {
        action: "push", mode: "submit", task_id: task.id, summary: "Reviewed demo.mjs",
        content: "# Review\n\nLooks clean.", inline_files: [{ path: "review-out.md", content: "artifact body" }],
      },
    });
    const pushed = JSON.parse(pushRes.result.content[0].text);
    assert.equal(pushed.status, "completed");
    assert.ok(pushed.artifacts.includes("review-out.md"));
  } finally { await srv.close(); }
});

test("CLI doctor passes against live v1.2.0 server", async () => {
  const srv = await startTestServer();
  try {
    const envPath = path.join(srv.tmpDir, ".env");
    await fs.writeFile(envPath, `ADMIN_TOKEN=${srv.instance.config.adminToken}\nBRIDGE_URL=${srv.baseUrl}\nDATA_DIR=${srv.instance.config.dataDir}\n`, "utf8");
    const { stdout } = await execFileAsync(
      process.execPath,
      [fileURLToPath(new URL("../cli/handoff-cli.mjs", import.meta.url)), "doctor", "--env", envPath, "--json"],
      { timeout: 5000 }
    );
    assert.equal(JSON.parse(stdout).ok, true);
  } finally { await srv.close(); }
});
