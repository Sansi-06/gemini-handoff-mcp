#!/usr/bin/env node
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { APP_VERSION, PROJECT_ROOT, loadEnvFile } from "../src/config.mjs";
import { importSelectedExtensions, scanLocalExtensions } from "../src/ext/importer.mjs";
import { createBridgeServer } from "../src/server.mjs";
import { buildTunnelCommand } from "../src/tunnel.mjs";

export function parseCliArgs(argv = process.argv.slice(2)) {
  const [cmd = "help", ...rest] = argv;
  const flags = {};
  const positionals = [];
  for (let i = 0; i < rest.length; i += 1) {
    const a = rest[i];
    if (a.startsWith("--")) {
      const eq = a.indexOf("=");
      if (eq > 2) {
        flags[a.slice(2, eq)] = a.slice(eq + 1);
      } else {
        const k = a.slice(2);
        const next = rest[i + 1];
        if (next && !next.startsWith("--")) { flags[k] = next; i += 1; }
        else flags[k] = true;
      }
    } else positionals.push(a);
  }
  return { cmd, flags, positionals };
}

export function resolveCliSettings(flags = {}, env = process.env) {
  const fileEnv = loadEnvFile(flags.env || path.join(PROJECT_ROOT, ".env"));
  const pick = (fk, ek, fb = "") => flags[fk] ?? env[ek] ?? fileEnv[ek] ?? fb;
  const baseUrl = String(pick("url", "HANDOFF_URL", "") || pick("url", "BRIDGE_URL", "") || `http://${pick("host", "HOST", "127.0.0.1")}:${pick("port", "PORT", "8787")}`).replace(/\/+$/, "");
  const adminToken = String(pick("token", "ADMIN_TOKEN", "")).trim();
  const extRoot = path.resolve(PROJECT_ROOT, String(pick("ext-root", "EXT_ROOT", "./data/ext")));
  return { baseUrl, adminToken, extRoot };
}

async function apiReq(settings, method, reqPath, body = null, { rawText = false } = {}) {
  const headers = { "Accept-Encoding": "br, gzip, deflate" };
  if (settings.adminToken) headers.Authorization = `Bearer ${settings.adminToken}`;
  let payload;
  if (body !== null) {
    headers["Content-Type"] = rawText ? "text/plain; charset=utf-8" : "application/json";
    payload = rawText ? String(body) : JSON.stringify(body);
  }
  const res = await fetch(`${settings.baseUrl}${reqPath}`, { method, headers, body: payload });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch {}
  if (!res.ok) throw new Error(`HTTP ${res.status}: ${json?.message || json?.error || text}`);
  return json ?? text;
}

function cmdInitEnv(flags) {
  const target = path.resolve(flags.out || flags.env || path.join(PROJECT_ROOT, ".env"));
  if (fs.existsSync(target) && !flags.force) throw new Error(`.env already exists at ${target} (pass --force to overwrite)`);
  const content = [
    `PORT=8787`,
    `HOST=127.0.0.1`,
    `OWNER_PASSPHRASE=ghm_pass_${crypto.randomBytes(12).toString("hex")}`,
    `ADMIN_TOKEN=gb_adm_${crypto.randomBytes(16).toString("hex")}`,
    `TUNNEL_TOKEN=ghm_tun_${crypto.randomBytes(18).toString("hex")}`,
    `REDACTION_ENABLED=true`,
    `EXT_HARNESS_ENABLED=true`,
    `LOCAL_CHANNEL_HEARTBEAT_MS=45000`,
  ].join("\n") + "\n";
  fs.writeFileSync(target, content, "utf8");
  console.log(`Initialized ${target}`);
  return target;
}

async function cmdDoctor(settings) {
  const major = Number(process.versions.node.split(".")[0]);
  const health = await apiReq(settings, "GET", "/api/health");
  const ok = Boolean(health?.ok);
  console.log(JSON.stringify({ ok, node: process.versions.node, node_ge_22: major >= 22, server: health }, null, 2));
  if (!ok) process.exitCode = 1;
}

async function cmdUp(flags) {
  const envPath = path.resolve(flags.env || path.join(PROJECT_ROOT, ".env"));
  if (!fs.existsSync(envPath) && !flags["no-init"]) {
    cmdInitEnv({ out: envPath });
  }
  const overrides = { envPath };
  if (flags.port !== undefined) overrides.port = Number(flags.port);
  if (flags.host) overrides.host = String(flags.host);
  const { server, adminServer, config, pairing } = createBridgeServer(overrides);

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(config.port, config.host, resolve);
  });
  const addr = server.address();
  const boundPort = typeof addr === "object" && addr ? addr.port : config.port;
  const localUrl = `http://${config.host}:${boundPort}`;

  if (adminServer) {
    await new Promise((resolve, reject) => {
      adminServer.once("error", reject);
      adminServer.listen(config.adminPort, config.adminHost, resolve);
    });
  }

  console.log(`[gemini-handoff-mcp v${APP_VERSION}] Local MCP server listening on ${localUrl}/mcp`);
  console.log(`[console] ${localUrl}/ui/extensions`);

  let tunnelChild = null;
  const cfToken = String(flags["cf-token"] || process.env.CF_TUNNEL_TOKEN || "").trim();
  const noTunnel = Boolean(flags["no-tunnel"]);

  if (noTunnel) {
    const pair = pairing.issue({ publicUrl: config.publicBaseUrl || localUrl, mode: "local" });
    console.log(`[pair] Code: ${pair.code} (valid 2m) | MCP: ${pair.mcp_url}`);
  } else {
    const cmd = buildTunnelCommand({ port: boundPort, cfToken, bin: String(flags["cloudflared-bin"] || "cloudflared") });
    console.log(`[tunnel] Starting Cloudflare Tunnel (${cmd.mode} mode)...`);
    tunnelChild = spawn(cmd.bin, cmd.args, { stdio: ["ignore", "pipe", "pipe"] });
    let announced = false;
    const onTunnelChunk = (buf) => {
      const s = buf.toString("utf8");
      if (!announced) {
        const m = s.match(/https:\/\/[a-z0-9-]+\.trycloudflare\.com/i);
        if (m) {
          announced = true;
          const pair = pairing.issue({ publicUrl: m[0], mode: "trial" });
          console.log(`[tunnel] Public URL: ${m[0]}`);
          console.log(`[pair]   MCP URL:    ${pair.mcp_url}`);
          console.log(`[pair]   Pair Code:  ${pair.code} (expires in 2m)`);
        }
      }
    };
    tunnelChild.stdout?.on("data", onTunnelChunk);
    tunnelChild.stderr?.on("data", onTunnelChunk);
    tunnelChild.on("error", (err) => {
      if (err?.code === "ENOENT") {
        console.warn(`[tunnel] 'cloudflared' not found in PATH. Install cloudflared or re-run with --no-tunnel.`);
      } else {
        console.warn(`[tunnel] failed to start: ${err.message}`);
      }
    });
    if (cmd.mode === "persistent" && config.publicBaseUrl) {
      const pair = pairing.issue({ publicUrl: config.publicBaseUrl, mode: "persistent" });
      console.log(`[pair]   MCP URL:    ${pair.mcp_url}`);
      console.log(`[pair]   Pair Code:  ${pair.code} (expires in 2m)`);
    }
  }

  const shutdown = () => {
    try { tunnelChild?.kill("SIGTERM"); } catch {}
    try { adminServer?.close(); } catch {}
    server.close(() => process.exit(0));
  };
  process.once("SIGINT", shutdown);
  process.once("SIGTERM", shutdown);
}

async function cmdScan(flags, settings) {
  if (flags.remote) {
    const res = await apiReq(settings, "GET", `/api/ext/scan${flags.home ? `?home=${encodeURIComponent(flags.home)}` : ""}`);
    console.log(JSON.stringify(res, null, 2));
    return res;
  }
  const scan = await scanLocalExtensions({ home: flags.home || undefined });
  console.log(JSON.stringify(scan, null, 2));
  return scan;
}

async function cmdImport(flags, positionals, settings) {
  const rawList = flags.uids ? String(flags.uids).split(",") : positionals.flatMap((p) => String(p).split(","));
  const explicitUids = rawList.map((s) => s.trim()).filter(Boolean);

  if (flags.remote) {
    let uids = explicitUids;
    if (flags.all && !uids.length) {
      const scan = await apiReq(settings, "GET", "/api/ext/scan");
      uids = (scan.candidates || []).map((c) => c.uid);
    }
    if (!uids.length) throw new Error("Specify extension UIDs or pass --all");
    const res = await apiReq(settings, "POST", "/api/ext/import", { selected_uids: uids });
    console.log(JSON.stringify(res, null, 2));
    return res;
  }

  const scanResult = await scanLocalExtensions({ home: flags.home || undefined });
  const selectedUids = flags.all ? scanResult.candidates.map((c) => c.uid) : explicitUids;
  if (!selectedUids.length) throw new Error("Specify extension UIDs (from `gemini-handoff scan`) or pass --all");
  const res = await importSelectedExtensions({ extRoot: settings.extRoot, selectedUids, scanResult });
  console.log(JSON.stringify(res, null, 2));
  return res;
}

async function cmdPushFile(flags, positionals, settings) {
  const localPath = path.resolve(flags.file || positionals[0] || "");
  if (!flags.file && !positionals[0]) throw new Error("Usage: gemini-handoff push-file <localPath> [remotePath] [--bucket files|notes|repos]");
  const content = fs.readFileSync(localPath, "utf8");
  let remoteRaw = String(flags.to || positionals[1] || path.basename(localPath)).replace(/\\/g, "/").replace(/^\/+/, "");
  let bucket = String(flags.bucket || "files").trim();
  const bucketMatch = remoteRaw.match(/^(files|notes|repos)\/(.+)$/);
  if (bucketMatch) {
    bucket = bucketMatch[1];
    remoteRaw = bucketMatch[2];
  }
  const encodedRel = remoteRaw.split("/").map(encodeURIComponent).join("/");
  const qs = flags.account ? `?account=${encodeURIComponent(flags.account)}` : "";
  const out = await apiReq(settings, "PUT", `/api/sync/${bucket}/${encodedRel}${qs}`, content, { rawText: true });
  console.log(JSON.stringify(out, null, 2));
  return out;
}

async function cmdProposals(flags, positionals, settings) {
  const sub = positionals[0] || "list";
  if (sub === "apply") {
    const id = positionals[1] || flags.id || "";
    if (!id) throw new Error("Usage: gemini-handoff proposals apply <proposal_id>");
    const out = await apiReq(settings, "POST", `/api/proposals/${encodeURIComponent(id)}/apply`, {});
    console.log(JSON.stringify(out, null, 2));
    return out;
  }
  const out = await apiReq(settings, "GET", `/api/proposals?limit=${encodeURIComponent(flags.limit || 30)}`);
  console.log(JSON.stringify(out, null, 2));
  return out;
}

export async function runCli(argv = process.argv.slice(2)) {
  const { cmd, flags, positionals } = parseCliArgs(argv);
  if (flags.local && ["dispatch", "list", "pull"].includes(cmd)) {
    throw new Error(`--local is not supported for '${cmd}'`);
  }
  if (cmd === "init-env") return cmdInitEnv(flags);
  if (cmd === "up") return cmdUp(flags);
  const settings = resolveCliSettings(flags);
  if (cmd === "doctor") return cmdDoctor(settings);
  if (cmd === "scan") return cmdScan(flags, settings);
  if (cmd === "import") return cmdImport(flags, positionals, settings);
  if (cmd === "push-file") return cmdPushFile(flags, positionals, settings);
  if (cmd === "proposals") return cmdProposals(flags, positionals, settings);
  if (cmd === "list") return console.log(JSON.stringify(await apiReq(settings, "GET", `/api/tasks?status=${encodeURIComponent(flags.status || "all")}`), null, 2));
  if (cmd === "pull") return console.log(JSON.stringify(await apiReq(settings, "GET", `/api/tasks/${encodeURIComponent(positionals[0] || flags.id || "")}`), null, 2));
  if (cmd === "dispatch") return console.log(JSON.stringify(await apiReq(settings, "POST", "/api/tasks", { title: flags.title || positionals[0], prompt: flags.prompt || positionals[1] || flags.title }), null, 2));
  if (cmd === "redaction") return console.log(JSON.stringify(await apiReq(settings, flags.enabled !== undefined ? "PUT" : "GET", "/api/redaction", flags.enabled !== undefined ? { enabled: flags.enabled === "true" || flags.enabled === true } : null), null, 2));
  if (cmd === "snapshots") return console.log(JSON.stringify(await apiReq(settings, "GET", "/api/snapshots"), null, 2));
  if (cmd === "restore") return console.log(JSON.stringify(await apiReq(settings, "POST", `/api/snapshots/${encodeURIComponent(positionals[0] || "")}/restore`), null, 2));
  console.log([
    `gemini-handoff v${APP_VERSION}`,
    `Commands:`,
    `  up [--port 8787] [--cf-token <token>] [--no-tunnel]  Start MCP server + Cloudflare Tunnel + pairing code`,
    `  init-env [--force]                                   Initialize .env with random tokens`,
    `  doctor                                               Verify Node >=22 and server health`,
    `  scan [--remote] [--home <dir>]                       Scan local editors for MCP servers & skills`,
    `  import <uids|--all> [--remote]                       Import selected extensions (secrets auto-blocked)`,
    `  push-file <localFile> [remotePath] [--bucket files]  Upload a UTF-8 file to workspace bucket`,
    `  proposals [list | apply <id>]                        List or apply self-evolution proposals`,
    `  list | pull <id> | dispatch --title ... --prompt ... Manage handoff tasks`,
    `  redaction | snapshots | restore <id>                 Inspect redaction and restore file snapshots`,
  ].join("\n"));
}

if (process.argv[1] && path.resolve(process.argv[1]).endsWith("handoff-cli.mjs")) {
  runCli().catch((err) => { console.error(err.message); process.exit(1); });
}
