import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { APP_VERSION, resolveTenantFilesRoot } from "./config.mjs";
import { netStats, truncateUtf8 } from "./http-utils.mjs";
import { buildEffectiveMounts } from "./mounts.mjs";
import { redactText } from "./redaction.mjs";
import { atomicWriteFile } from "./store.mjs";

const UNSAFE_URI_RE = /(?:\.\.|%2e%2e|\0|\\)/i;

function wrapUntrusted(source, text) {
  return `<UNTRUSTED_EXT_DATA source="${String(source).replace(/"/g, "'")}">\n${text}\n</UNTRUSTED_EXT_DATA>`;
}

/**
 * Open Harness State Tree (Real Directory Mount: state/ + thin state/INDEX.md).
 * Mirrors the ext/index.md pattern: no 13 hardcoded preset views; live runtime state,
 * resource meter, traces, memory, proposals, and anchors live as real redacted files
 * that the model can browse freely with workspace_brief / batch_search / read_slices.
 */
export function createHarnessStateProvider({
  config,
  store,
  audit,
  snapshots,
  localChannel,
  getExtBridge = () => null,
  getRegistry = () => null,
  getSessionSummary = () => ({ active_sessions: 0 }),
  selfEvolve = null,
}) {
  const startedAt = Date.now();
  const stateDir = path.resolve(config.harnessStateDir || path.join(config.dataDir, "state"));
  const liveDir = path.join(stateDir, "live");
  const jobsLogDir = path.join(liveDir, "jobs");
  const tracesOutDir = path.join(stateDir, "traces");
  let lastSyncAt = 0;
  let lastIndexText = "";
  let lastIndexEtag = "";

  const redact = (s) => redactText(String(s ?? ""), Boolean(config?.redactionEnabled));

  async function writeRedacted(filePath, content) {
    await fs.mkdir(path.dirname(filePath), { recursive: true });
    await atomicWriteFile(filePath, redact(content));
  }

  async function syncStateTree({ account = "", authMode = "admin", force = false } = {}) {
    const now = Date.now();
    if (!force && lastIndexText && now - lastSyncAt < 300) {
      return { indexText: lastIndexText, etag: lastIndexEtag };
    }
    const scopedAccount = authMode === "admin" || config?.tenantIsolation === false ? "" : (account || "default");
    const mounts = buildEffectiveMounts(config, { filesRoot: resolveTenantFilesRoot(config, scopedAccount) });
    const ext = getExtBridge();
    const reg = getRegistry();
    const ch = localChannel?.getStatus?.() || { enabled: false, online: false, online_count: 0, nodes: [] };
    const queue = await store.getQueueStats(scopedAccount);
    const activeTasks = (await store.listTasks({ status: "all", limit: 25, account: scopedAccount }))
      .filter((t) => ["pending", "in_progress", "needs_input", "proposed"].includes(t.status))
      .map((t) => ({ id: t.id, status: t.status, priority: t.priority, title: t.title, updated_at: t.updated_at }));
    const jobs = (ext?.listJobs?.() || []).slice(0, 20);
    const pool = ext?.getPoolStatus?.() || { active: 0, servers: [] };
    const cat = ext?.getCatalog?.() || { enabled: false, skills: [], plugins: [], mcp_servers: [] };
    const approvals = ext?.getPendingApprovals?.() || [];
    const policyStats = ext?.getPolicyStats?.() || {};
    const snapList = snapshots ? await snapshots.list({ limit: 20, account: scopedAccount }) : [];
    const proposals = selfEvolve ? await selfEvolve.listProposals(20) : [];
    const anchors = selfEvolve ? await selfEvolve.listAnchors(20) : [];
    const distilled = selfEvolve ? await selfEvolve.distillRecentTraces(config.tracesDir, { maxRecords: 25 }) : { total_scanned: 0, interesting: [] };

    const txRatio = netStats.tx_raw_bytes > 0 ? Number((1 - netStats.tx_wire_bytes / netStats.tx_raw_bytes).toFixed(3)) : 0;
    const rxRatio = netStats.rx_raw_bytes > 0 ? Number((1 - netStats.rx_wire_bytes / netStats.rx_raw_bytes).toFixed(3)) : 0;
    const uptimeSec = Math.floor((now - startedAt) / 1000);

    const runtimePayload = {
      server: { name: "gemini-handoff-mcp", version: APP_VERSION, uptimeSec },
      sessions: getSessionSummary(),
      mounts: [...mounts.values()].map((m) => ({ name: m.name, mode: m.mode })),
      nodes: ch,
      tasks: { queue, active: activeTasks },
      approvals: { count: approvals.length, pending: approvals },
      policy: { redactionEnabled: Boolean(config.redactionEnabled), readOnlyMode: Boolean(config.readOnlyMode), extHarnessEnabled: Boolean(config.extHarnessEnabled), ...policyStats },
      ext: { pool, skillsCount: (cat.skills || []).length, pluginsCount: (cat.plugins || []).length, servers: (cat.mcp_servers || []).map((s) => ({ name: s.name, ready: Boolean(s.ready), toolCount: s.tool_count || 0 })) },
      snapshots: { count: snapList.length, recent: snapList.map((s) => ({ id: s.id, virtual_path: s.virtual_path, sha256: s.sha256?.slice(0, 12), bytes: s.bytes, created_at: s.created_at })) },
    };

    const meterPayload = {
      uptimeSec,
      network: { ...netStats, tx_saved_ratio: txRatio, rx_saved_ratio: rxRatio },
      cache: reg?.getCacheStats?.() || {},
      audit: audit?.getMetrics?.() || {},
    };

    const jobsPayload = {
      count: jobs.length,
      jobs: jobs.map((j) => ({
        id: j.id, status: j.status, shell: j.shell, exitCode: j.exitCode ?? null,
        startedAt: j.startedAt, endedAt: j.endedAt ?? null,
        logFile: `state/live/jobs/${String(j.id).replace(/[^a-z0-9_-]/gi, "_")}.log`,
      })),
    };

    const indexLines = [
      `# Harness Open State Index (v${APP_VERSION})`,
      `Status: mounts=${mounts.size} | nodes=${ch.online_count || 0} | jobs=${jobs.length} | tasks=${activeTasks.length} | approvals=${approvals.length} | proposals=${proposals.length} | anchors=${anchors.length}`,
      `Meter: tx_saved=${Math.round(txRatio * 100)}% rx_saved=${Math.round(rxRatio * 100)}% | cache_hits=${meterPayload.cache.file_hits || 0} | uptime=${uptimeSec}s`,
      `Map (browse freely with batch_search or read_slices):`,
      `- state/live/runtime.json — mounts, sessions, nodes, tasks, approvals, policy, ext pool, snapshots`,
      `- state/live/meter.json — bandwidth savings, cache hits, tool latency & call counts`,
      `- state/live/jobs.json — async CLI jobs (logs under state/live/jobs/<id>.log)`,
      `- state/traces/recent.jsonl — recent failure/slow traces (${distilled.interesting.length} anomalies / ${distilled.total_scanned} scanned)`,
      `- state/memory/ — Git-tracked learned guardrails & project notes`,
      `- state/proposals/ — sleep-time reflection patches (${proposals.length})`,
      `- state/anchors/ — frozen human-verified evaluation anchors (${anchors.length})`,
      `- ext/index.md — installed plugins, skills, and external MCP servers`,
    ];
    const indexText = redact(`${indexLines.join("\n")}\n`);
    const stableForEtag = indexLines.filter((l) => !l.startsWith("Meter:")).join("\n");
    const etag = `sha256:${crypto.createHash("sha256").update(stableForEtag).digest("hex").slice(0, 12)}`;

    const writes = [
      writeRedacted(path.join(stateDir, "INDEX.md"), indexText),
      writeRedacted(path.join(liveDir, "runtime.json"), `${JSON.stringify(runtimePayload, null, 2)}\n`),
      writeRedacted(path.join(liveDir, "meter.json"), `${JSON.stringify(meterPayload, null, 2)}\n`),
      writeRedacted(path.join(liveDir, "jobs.json"), `${JSON.stringify(jobsPayload, null, 2)}\n`),
      writeRedacted(path.join(tracesOutDir, "recent.jsonl"), distilled.interesting.map((r) => JSON.stringify(r)).join("\n") + (distilled.interesting.length ? "\n" : "")),
    ];

    for (const j of jobs.slice(0, 10)) {
      let rawLog = j.output || "";
      if (j.logFullPath) {
        try { rawLog = await fs.readFile(j.logFullPath, "utf8"); } catch {}
      }
      const safeId = String(j.id).replace(/[^a-z0-9_-]/gi, "_");
      writes.push(writeRedacted(path.join(jobsLogDir, `${safeId}.log`), wrapUntrusted(`job:${j.id}`, truncateUtf8(rawLog, 8192, "\n...[log truncated]"))));
    }

    await Promise.all(writes);
    lastSyncAt = now;
    lastIndexText = indexText;
    lastIndexEtag = etag;
    return { indexText, etag };
  }

  function getStateMountSpec() {
    return { name: "state", path: stateDir, mode: "ro" };
  }

  function listResources() {
    return [{
      uri: "harness://state/INDEX.md",
      name: "Harness Open State Index",
      description: "Thin map of the real state/ directory (live runtime, meter, jobs, traces, Git-tracked memory, proposals, anchors).",
      mimeType: "text/markdown",
      annotations: { audience: ["assistant"], priority: 1.0 },
    }];
  }

  function listTemplates() {
    return [];
  }

  async function read(rawUri, ctx = {}) {
    const raw = String(rawUri || "").trim();
    const qIdx = raw.indexOf("?");
    const uri = qIdx >= 0 ? raw.slice(0, qIdx) : raw;
    const query = qIdx >= 0 ? new URLSearchParams(raw.slice(qIdx + 1)) : null;
    const ifNoneMatch = String(query?.get("if_none_match") || ctx.ifNoneMatch || "").trim();
    if (!uri.startsWith("harness://state/") || UNSAFE_URI_RE.test(uri)) {
      throw Object.assign(new Error(`Invalid or unsafe state URI: ${uri}`), { code: "INVALID_STATE_URI" });
    }
    const sub = uri.slice("harness://state/".length);
    if (sub !== "INDEX.md" && sub !== "overview") {
      throw Object.assign(new Error(`State URI '${uri}' retired; browse real files under state/ via read_slices or batch_search (start at state/INDEX.md).`), { code: "NOT_FOUND" });
    }
    const { indexText, etag } = await syncStateTree({ account: ctx.account, authMode: ctx.authMode, force: true });
    if (ifNoneMatch && ifNoneMatch === etag) {
      return { uri, mimeType: "application/json", etag, ttlMs: 2000, notModified: true, text: JSON.stringify({ not_modified: true, uri, etag }) };
    }
    return { uri, mimeType: "text/markdown", etag, ttlMs: 2000, text: indexText };
  }

  return { stateDir, getStateMountSpec, syncStateTree, listResources, listTemplates, read };
}
