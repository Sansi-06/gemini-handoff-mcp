import { execFile } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";
import { redactText } from "../redaction.mjs";
import { atomicWriteFile } from "../store.mjs";

const execFileAsync = promisify(execFile);

// Immutable paths that self-evolution proposals can NEVER modify (anti-reward-hacking guardrail)
const IMMUTABLE_TARGET_RE = /(policy-hooks\.mjs|oauth-state\.json|(^|\/)\.env($|\.)|tests\/eval\/|anchors\/|harness\.config\.json)/i;
const ALLOWED_LAYER_PREFIXES = ["memory/", "skills/", "templates/"];

export class SelfEvolutionEngine {
  constructor({ dataDir, stateDir = null, extRoot = null, snapshots = null, redactionEnabled = true } = {}) {
    this.dataDir = path.resolve(dataDir);
    this.stateDir = path.resolve(stateDir || path.join(this.dataDir, "state"));
    this.extRoot = path.resolve(extRoot || path.join(this.dataDir, "ext"));
    this.memoryDir = path.join(this.stateDir, "memory");
    this.proposalsDir = path.join(this.stateDir, "proposals");
    this.anchorsDir = path.join(this.stateDir, "anchors");
    this.snapshots = snapshots;
    this.redactionEnabled = Boolean(redactionEnabled);
    this._gitReady = false;
  }

  async _git(args) {
    return execFileAsync("git", args, { cwd: this.stateDir, timeout: 5000, maxBuffer: 512 * 1024 });
  }

  async ensureGitRepo() {
    if (this._gitReady) return true;
    await fs.mkdir(this.stateDir, { recursive: true });
    await fs.mkdir(this.memoryDir, { recursive: true });
    await fs.mkdir(this.proposalsDir, { recursive: true });
    await fs.mkdir(this.anchorsDir, { recursive: true });
    const gitignore = "live/\nINDEX.md\ntraces/\n";
    await atomicWriteFile(path.join(this.stateDir, ".gitignore"), gitignore);
    try {
      await fs.stat(path.join(this.stateDir, ".git"));
    } catch {
      await this._git(["init"]);
      await this._git(["config", "user.name", "gemini-handoff-evolve"]);
      await this._git(["config", "user.email", "evolve@local.harness"]);
      await this._git(["add", ".gitignore"]);
      await this._git(["commit", "-m", "init: harness state memory repo"]).catch(() => {});
    }
    this._gitReady = true;
    return true;
  }

  async _gitCommit(message, relFiles = ["."]) {
    try {
      await this.ensureGitRepo();
      await this._git(["add", ...relFiles]);
      const { stdout: st } = await this._git(["status", "--porcelain"]);
      if (!st.trim()) {
        const { stdout: head } = await this._git(["rev-parse", "--short", "HEAD"]);
        return head.trim();
      }
      await this._git(["commit", "-m", message]);
      const { stdout: sha } = await this._git(["rev-parse", "--short", "HEAD"]);
      return sha.trim();
    } catch {
      return null;
    }
  }

  async rollbackLast() {
    await this.ensureGitRepo();
    const { stdout: countStr } = await this._git(["rev-list", "--count", "HEAD"]);
    if (Number(countStr.trim()) < 2) return { ok: false, error: "No previous evolution commit to roll back to" };
    await this._git(["reset", "--hard", "HEAD~1"]);
    const { stdout: head } = await this._git(["rev-parse", "--short", "HEAD"]);
    return { ok: true, head: head.trim() };
  }

  async listEvolutionCommits(limit = 15) {
    try {
      await this.ensureGitRepo();
      const { stdout } = await this._git(["log", `-${Math.max(1, limit)}`, "--pretty=format:%h|%cI|%s"]);
      return stdout.split(/\r?\n/).filter(Boolean).map((line) => {
        const [sha, date, ...msg] = line.split("|");
        return { sha, date, message: msg.join("|") };
      });
    } catch {
      return [];
    }
  }

  validateTargetPath(relPath) {
    const clean = String(relPath || "").replace(/\\/g, "/").replace(/^\/+/, "");
    if (!clean || clean.includes("..")) {
      return { ok: false, error_code: "EVOLVE_PATH_TRAVERSAL", error: "Invalid target path" };
    }
    if (IMMUTABLE_TARGET_RE.test(clean)) {
      return { ok: false, error_code: "EVOLVE_IMMUTABLE_REDLINE", error: `Target '${clean}' is locked against self-modification` };
    }
    if (!ALLOWED_LAYER_PREFIXES.some((p) => clean.startsWith(p))) {
      return { ok: false, error_code: "EVOLVE_OUTSIDE_ALLOWED_LAYER", error: `Self-evolution only permits ${ALLOWED_LAYER_PREFIXES.join(", ")}` };
    }
    return { ok: true, clean };
  }

  resolveTargetFile(cleanRelPath) {
    // memory/ lives directly in Git-tracked state/memory/ (MemFS pattern);
    // skills/ and templates/ stay in ext/ so ext/index.md & /sync keep working seamlessly.
    if (cleanRelPath.startsWith("memory/")) return { dest: path.resolve(this.stateDir, cleanRelPath), inStateRepo: true };
    return { dest: path.resolve(this.extRoot, cleanRelPath), inStateRepo: false };
  }

  async recordAnchor({ id = "", title, task_type = "general", expected_checks = [], sample_output = "" }) {
    await fs.mkdir(this.anchorsDir, { recursive: true });
    const aid = id || `anc_${crypto.randomBytes(4).toString("hex")}`;
    const rec = {
      id: aid,
      title: String(title || "Untitled Anchor"),
      task_type: String(task_type),
      expected_checks: Array.isArray(expected_checks) ? expected_checks.map(String).slice(0, 10) : [],
      sample_output: redactText(String(sample_output || "").slice(0, 1200), this.redactionEnabled),
      frozen: true,
      created_at: new Date().toISOString(),
    };
    await atomicWriteFile(path.join(this.anchorsDir, `${aid}.json`), `${JSON.stringify(rec, null, 2)}\n`);
    await this._gitCommit(`anchor(${aid}): ${rec.title}`, [`anchors/${aid}.json`]);
    return rec;
  }

  async listAnchors(limit = 30) {
    let entries = [];
    try { entries = await fs.readdir(this.anchorsDir, { withFileTypes: true }); } catch { return []; }
    const out = [];
    for (const e of entries) {
      if (!e.isFile() || !e.name.endsWith(".json")) continue;
      try { out.push(JSON.parse(await fs.readFile(path.join(this.anchorsDir, e.name), "utf8"))); } catch {}
    }
    return out.sort((a, b) => String(b.created_at || "").localeCompare(String(a.created_at || ""))).slice(0, limit);
  }

  async distillRecentTraces(tracesDir, { maxRecords = 25, onlyInteresting = true } = {}) {
    let entries = [];
    try { entries = await fs.readdir(tracesDir); } catch { return { total_scanned: 0, interesting: [] }; }
    const jsonls = entries.filter((f) => f.endsWith(".jsonl")).sort().reverse().slice(0, 3);
    const interesting = [];
    let total = 0;
    for (const f of jsonls) {
      const lines = (await fs.readFile(path.join(tracesDir, f), "utf8")).split(/\r?\n/).filter(Boolean);
      for (let i = lines.length - 1; i >= 0; i -= 1) {
        total += 1;
        try {
          const rec = JSON.parse(lines[i]);
          const isBad = rec.status !== "ok" || (rec.duration_ms ?? 0) >= 1500;
          if (!onlyInteresting || isBad) {
            interesting.push({
              ts: rec.ts,
              tool: rec.tool,
              status: rec.status,
              duration_ms: rec.duration_ms ?? 0,
              error: rec.error ? redactText(String(rec.error).slice(0, 200), this.redactionEnabled) : undefined,
            });
            if (interesting.length >= maxRecords) return { total_scanned: total, interesting };
          }
        } catch {}
      }
    }
    return { total_scanned: total, interesting };
  }

  async runSleepCycle({ tracesDir, verifierFn = null } = {}) {
    const { total_scanned, interesting } = await this.distillRecentTraces(tracesDir);
    const byTool = new Map();
    for (const r of interesting) {
      const cur = byTool.get(r.tool) || { tool: r.tool, failures: 0, slow: 0, sample_error: "" };
      if (r.status !== "ok") { cur.failures += 1; cur.sample_error ||= r.error || r.status; }
      if (r.duration_ms >= 1500) cur.slow += 1;
      byTool.set(r.tool, cur);
    }
    const proposals = [];
    for (const stat of byTool.values()) {
      if (stat.failures < 2 && stat.slow < 2) continue;
      const target = `memory/learned-${String(stat.tool).replace(/[^a-z0-9_-]/gi, "_")}.md`;
      const content = [
        `# Learned Guardrail for ${stat.tool}`,
        `- Observed failures: ${stat.failures}, slow calls: ${stat.slow}`,
        stat.sample_error ? `- Recurring failure signal: ${stat.sample_error}` : "",
        `- Action: Validate inputs and narrow slice/timeout before invoking ${stat.tool}.`,
      ].filter(Boolean).join("\n") + "\n";
      const prop = await this.createProposal({
        title: `Auto-remediate recurring issues in ${stat.tool}`,
        layer: "layer1_memory",
        target_path: target,
        proposed_content: content,
        evidence_count: stat.failures + stat.slow,
        verifierFn,
      });
      proposals.push(prop);
    }
    return { scanned_traces: total_scanned, anomalies: interesting.length, created_proposals: proposals };
  }

  async createProposal({ title, layer = "layer1_memory", target_path, proposed_content, evidence_count = 1, verifierFn = null }) {
    const check = this.validateTargetPath(target_path);
    if (!check.ok) return check;
    const anchors = await this.listAnchors(20);
    const verify = typeof verifierFn === "function"
      ? await verifierFn({ target_path: check.clean, proposed_content, anchors })
      : { passed: true, anchors_checked: anchors.length, notes: "static_gate_ok" };
    const id = `prop_${crypto.randomBytes(4).toString("hex")}`;
    const rec = {
      id,
      title: String(title || "Self-evolution proposal"),
      layer,
      target_path: check.clean,
      proposed_content: String(proposed_content || ""),
      evidence_count: Number(evidence_count) || 1,
      status: verify.passed ? "pending_approval" : "rejected_by_gate",
      verification: verify,
      created_at: new Date().toISOString(),
    };
    await fs.mkdir(this.proposalsDir, { recursive: true });
    await atomicWriteFile(path.join(this.proposalsDir, `${id}.json`), `${JSON.stringify(rec, null, 2)}\n`);
    return { ok: verify.passed, proposal: rec };
  }

  async listProposals(limit = 30) {
    let entries = [];
    try { entries = await fs.readdir(this.proposalsDir, { withFileTypes: true }); } catch { return []; }
    const out = [];
    for (const e of entries) {
      if (!e.isFile() || !e.name.endsWith(".json")) continue;
      try {
        const p = JSON.parse(await fs.readFile(path.join(this.proposalsDir, e.name), "utf8"));
        out.push({ id: p.id, title: p.title, layer: p.layer, target_path: p.target_path, status: p.status, evidence_count: p.evidence_count, verification: p.verification, git_commit: p.git_commit || null, created_at: p.created_at });
      } catch {}
    }
    return out.sort((a, b) => String(b.created_at || "").localeCompare(String(a.created_at || ""))).slice(0, limit);
  }

  async applyProposal(id, { verifierFn = null } = {}) {
    const safeId = String(id).replace(/[^a-z0-9_]/gi, "");
    if (!safeId) return { ok: false, error: "Invalid proposal id" };
    const file = path.join(this.proposalsDir, `${safeId}.json`);
    let prop;
    try { prop = JSON.parse(await fs.readFile(file, "utf8")); }
    catch (err) {
      if (err?.code === "ENOENT") return { ok: false, error: `Proposal not found: ${safeId}` };
      throw err;
    }
    if (prop.status !== "pending_approval") {
      return { ok: false, error: `Proposal is not pending_approval (status=${prop.status})` };
    }
    const check = this.validateTargetPath(prop.target_path);
    if (!check.ok) return check;
    if (typeof verifierFn === "function") {
      const anchors = await this.listAnchors(20);
      const gate = await verifierFn({ target_path: check.clean, proposed_content: prop.proposed_content, anchors });
      if (!gate?.passed) {
        prop.status = "rejected_by_gate";
        prop.verification = gate;
        await atomicWriteFile(file, `${JSON.stringify(prop, null, 2)}\n`);
        return { ok: false, error: "Post-proposal gate failed", verification: gate };
      }
    }
    const { dest, inStateRepo } = this.resolveTargetFile(check.clean);
    let snap = null;
    if (this.snapshots) {
      snap = await this.snapshots.capture({ virtualPath: `${inStateRepo ? "state" : "ext"}/${check.clean}`, fullPath: dest, actor: "self_evolve", reason: `apply_${prop.id}` });
    }
    await fs.mkdir(path.dirname(dest), { recursive: true });
    await atomicWriteFile(dest, prop.proposed_content);
    prop.status = "applied";
    prop.applied_at = new Date().toISOString();
    prop.snapshot_id = snap?.id || null;
    await atomicWriteFile(file, `${JSON.stringify(prop, null, 2)}\n`);
    const commitFiles = inStateRepo ? [check.clean, `proposals/${safeId}.json`] : [`proposals/${safeId}.json`];
    const gitCommit = await this._gitCommit(`evolve(${prop.id}): ${prop.title}`, commitFiles);
    if (gitCommit) {
      prop.git_commit = gitCommit;
      await atomicWriteFile(file, `${JSON.stringify(prop, null, 2)}\n`);
    }
    return { ok: true, id: prop.id, target_path: check.clean, resolved_path: dest, snapshot_id: prop.snapshot_id, git_commit: gitCommit };
  }
}
