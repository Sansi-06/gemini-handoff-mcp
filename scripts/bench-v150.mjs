#!/usr/bin/env node
import { execFile } from "node:child_process";
import fs from "node:fs";
import fsp from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { promisify } from "node:util";
import zlib from "node:zlib";
import { createHandoffServer } from "../src/server.mjs";

const execFileAsync = promisify(execFile);

function countLinesInDir(dir, exts) {
  let total = 0;
  const files = [];
  function walk(d) {
    if (!fs.existsSync(d)) return;
    for (const e of fs.readdirSync(d, { withFileTypes: true })) {
      const full = path.join(d, e.name);
      if (e.isDirectory()) walk(full);
      else if (exts.some((x) => e.name.endsWith(x))) {
        const lines = fs.readFileSync(full, "utf8").split(/\r?\n/).length;
        total += lines;
        files.push({ file: path.relative(path.resolve(dir, ".."), full), lines });
      }
    }
  }
  walk(dir);
  return { total, files };
}

function httpPostRaw(url, bodyStr, headers = {}, agent = null) {
  return new Promise((resolve, reject) => {
    const req = http.request(url, { method: "POST", headers, agent }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, wireBytes: Buffer.concat(chunks).length }));
    });
    req.on("error", reject);
    req.end(bodyStr);
  });
}

async function main() {
  const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..");
  const srcStats = countLinesInDir(path.join(root, "src"), [".mjs"]);
  const cliStats = countLinesInDir(path.join(root, "cli"), [".mjs"]);
  const scrStats = countLinesInDir(path.join(root, "scripts"), [".mjs"]);
  const astStats = countLinesInDir(path.join(root, "assets"), [".html", ".svg"]);
  const v150Lines = srcStats.total + cliStats.total + scrStats.total + astStats.total - fs.readFileSync(path.join(root, "scripts/bench-v150.mjs"), "utf8").split(/\r?\n/).length;
  const v142Lines = 16568;

  // Setup live test workspace with a real git repo & sample files
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), "gh-bench-"));
  const filesRoot = path.join(tmpDir, "files");
  const repoDir = path.join(filesRoot, "demo-repo");
  await fsp.mkdir(repoDir, { recursive: true });
  for (let i = 0; i < 20; i += 1) {
    await fsp.writeFile(path.join(repoDir, `mod_${i}.mjs`), `export function fn_${i}(x) {\n  // module ${i} implementation\n  return x * ${i + 1};\n}\n`.repeat(30));
  }
  await execFileAsync("git", ["init", "-q"], { cwd: repoDir }).catch(() => {});

  const adminToken = "gb_adm_bench_token_123456";
  const srv = createHandoffServer({
    skipDotEnv: true, port: 0, host: "127.0.0.1", dataDir: tmpDir, filesRoot,
    notesRoot: path.join(tmpDir, "notes"), reposRoot: path.join(tmpDir, "repos"),
    extRoot: path.join(tmpDir, "ext"), extHarnessEnabled: true,
    ownerPassphrase: "bench-passphrase-123", adminToken, toolRateLimit: 0,
  });
  await new Promise((r) => srv.server.listen(0, "127.0.0.1", r));
  const baseUrl = `http://127.0.0.1:${srv.server.address().port}`;
  const keepAliveAgent = new http.Agent({ keepAlive: true, maxSockets: 8 });
  const closeAgent = new http.Agent({ keepAlive: false });

  try {
    const authHdr = { Authorization: `Bearer ${adminToken}`, "Content-Type": "application/json" };

    // 1. workspace_brief: Cold (uncached + git spawn) vs Warm (v1.5.0 cached + Keep-Alive)
    const briefBody = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "workspace_brief", arguments: { subpath: "files/demo-repo", include_git: true } } });
    const tBriefCold0 = performance.now();
    await httpPostRaw(`${baseUrl}/mcp`, briefBody, { ...authHdr, "Accept-Encoding": "identity" }, closeAgent);
    const briefColdMs = performance.now() - tBriefCold0;

    const N = 500;
    const tBriefWarm0 = performance.now();
    for (let i = 0; i < N; i += 1) {
      await httpPostRaw(`${baseUrl}/mcp`, briefBody, { ...authHdr, "Accept-Encoding": "br" }, keepAliveAgent);
    }
    const briefWarmMs = (performance.now() - tBriefWarm0) / N;

    // 2. read_slices + outlines: Cold (disk read + SHA-256 + AST outline) vs Warm (mtime+size LRU cache)
    const readBody = JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "read_slices", arguments: { outlines: ["files/demo-repo/mod_0.mjs", "files/demo-repo/mod_1.mjs"], slices: [{ path: "files/demo-repo/mod_0.mjs", start_line: 1, end_line: 60 }] } } });
    const tReadCold0 = performance.now();
    const readRaw = await httpPostRaw(`${baseUrl}/mcp`, readBody, { ...authHdr, "Accept-Encoding": "identity" }, closeAgent);
    const readColdMs = performance.now() - tReadCold0;

    let readBrBytes = 0;
    const tReadWarm0 = performance.now();
    for (let i = 0; i < N; i += 1) {
      const r = await httpPostRaw(`${baseUrl}/mcp`, readBody, { ...authHdr, "Accept-Encoding": "br" }, keepAliveAgent);
      readBrBytes = r.wireBytes;
    }
    const readWarmMs = (performance.now() - tReadWarm0) / N;

    // 3. tools/list: Downlink raw vs Brotli + latency
    const toolsBody = JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/list" });
    const toolsRaw = await httpPostRaw(`${baseUrl}/mcp`, toolsBody, { ...authHdr, "Accept-Encoding": "identity" }, keepAliveAgent);
    const tTools0 = performance.now();
    let toolsBrBytes = 0;
    for (let i = 0; i < N; i += 1) {
      toolsBrBytes = (await httpPostRaw(`${baseUrl}/mcp`, toolsBody, { ...authHdr, "Accept-Encoding": "br" }, keepAliveAgent)).wireBytes;
    }
    const toolsWarmMs = (performance.now() - tTools0) / N;

    // 3b. Multi-file workload: 10 serial uncached calls vs 1 batched warm call
    const tSerial0 = performance.now();
    for (let i = 0; i < 10; i += 1) {
      const single = JSON.stringify({ jsonrpc: "2.0", id: 100 + i, method: "tools/call", params: { name: "read_slices", arguments: { slices: [{ path: `files/demo-repo/mod_${i}.mjs`, start_line: 1, end_line: 30 }] } } });
      await httpPostRaw(`${baseUrl}/mcp`, single, { ...authHdr, "Accept-Encoding": "identity" }, closeAgent);
    }
    const serial10Ms = performance.now() - tSerial0;
    const batch10Body = JSON.stringify({ jsonrpc: "2.0", id: 200, method: "tools/call", params: { name: "read_slices", arguments: { slices: Array.from({ length: 10 }, (_, i) => ({ path: `files/demo-repo/mod_${i}.mjs`, start_line: 1, end_line: 30 })) } } });
    // prime cache once
    await httpPostRaw(`${baseUrl}/mcp`, batch10Body, { ...authHdr, "Accept-Encoding": "br" }, keepAliveAgent);
    const tBatch0 = performance.now();
    for (let i = 0; i < 100; i += 1) {
      await httpPostRaw(`${baseUrl}/mcp`, batch10Body, { ...authHdr, "Accept-Encoding": "br" }, keepAliveAgent);
    }
    const batch10WarmMs = (performance.now() - tBatch0) / 100;

    // 4. Open Harness State direct read latency
    const stateBody = JSON.stringify({ jsonrpc: "2.0", id: 4, method: "resources/read", params: { uri: "harness://state/overview" } });
    const tState0 = performance.now();
    for (let i = 0; i < N; i += 1) {
      await httpPostRaw(`${baseUrl}/mcp`, stateBody, { ...authHdr, "Accept-Encoding": "br" }, keepAliveAgent);
    }
    const stateWarmMs = (performance.now() - tState0) / N;

    // 5. Uplink Gzip compression benchmark (simulated 8 KB tunnel reply)
    const sampleReply = JSON.stringify({ id: "rpc_1", result: { text: "line 1 | export function demo() { return true; }\n".repeat(160) } });
    const uplinkRaw = Buffer.byteLength(sampleReply, "utf8");
    const uplinkGzip = zlib.gzipSync(Buffer.from(sampleReply, "utf8"), { level: 6 }).length;

    const report = {
      codebase_lines: {
        v142_baseline: v142Lines,
        v150_total: v150Lines,
        v150_src: srcStats.total,
        reduction_pct: Number((((v142Lines - v150Lines) / v142Lines) * 100).toFixed(1)),
      },
      latency_ms: {
        workspace_brief_cold_ms: Number(briefColdMs.toFixed(3)),
        workspace_brief_warm_ms: Number(briefWarmMs.toFixed(3)),
        workspace_brief_speedup_x: Number((briefColdMs / briefWarmMs).toFixed(1)),
        read_slices_cold_ms: Number(readColdMs.toFixed(3)),
        read_slices_warm_ms: Number(readWarmMs.toFixed(3)),
        read_slices_speedup_x: Number((readColdMs / readWarmMs).toFixed(1)),
        serial_10files_cold_ms: Number(serial10Ms.toFixed(3)),
        batched_10files_warm_ms: Number(batch10WarmMs.toFixed(3)),
        batched_10files_speedup_x: Number((serial10Ms / batch10WarmMs).toFixed(1)),
        tools_list_warm_ms: Number(toolsWarmMs.toFixed(3)),
        harness_state_warm_ms: Number(stateWarmMs.toFixed(3)),
      },
      bandwidth_bytes: {
        tools_list_raw: toolsRaw.wireBytes,
        tools_list_br: toolsBrBytes,
        tools_list_saved_pct: Number((((toolsRaw.wireBytes - toolsBrBytes) / toolsRaw.wireBytes) * 100).toFixed(1)),
        read_slices_raw: readRaw.wireBytes,
        read_slices_br: readBrBytes,
        read_slices_saved_pct: Number((((readRaw.wireBytes - readBrBytes) / readRaw.wireBytes) * 100).toFixed(1)),
        tunnel_uplink_raw: uplinkRaw,
        tunnel_uplink_gzip: uplinkGzip,
        tunnel_uplink_saved_pct: Number((((uplinkRaw - uplinkGzip) / uplinkRaw) * 100).toFixed(1)),
        idle_heartbeat_reduction_pct: Number((((1 - 10 / 45) * 100)).toFixed(1)),
      },
    };
    console.log(JSON.stringify(report, null, 2));
  } finally {
    keepAliveAgent.destroy();
    closeAgent.destroy();
    await new Promise((r) => { srv.server.closeAllConnections?.(); srv.server.close(r); });
    await srv.audit?.flush?.().catch(() => {});
    await fsp.rm(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
}

main();
