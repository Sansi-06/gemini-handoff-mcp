import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { buildSafeChildEnv, killProcessTree } from "../env-sandbox.mjs";
import { clampInt, truncateUtf8 } from "../http-utils.mjs";
import { isWithinRoot } from "../security.mjs";

const BLOCKED_SHELL_RE = /\b(cmd\.exe|cmd\s+\/c|-EncodedCommand|-enc\b)/i;
const PWSH_UTF8_PREFIX = "[Console]::InputEncoding = [Console]::OutputEncoding = $OutputEncoding = [System.Text.UTF8Encoding]::new($false); ";

export function enforceIgnoreScriptsIfInstall(command) {
  const cmd = String(command || "");
  if (/\b(?:npm|pnpm|yarn)\s+(?:i|install|add)\b/i.test(cmd) && !/--ignore-scripts\b/i.test(cmd)) {
    return `${cmd} --ignore-scripts`;
  }
  return cmd;
}

export function resolveShellSpawn(shell, command) {
  const safeCmd = enforceIgnoreScriptsIfInstall(command);
  if (shell === "pwsh") {
    return { bin: "pwsh", args: ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", `${PWSH_UTF8_PREFIX}${safeCmd}`] };
  }
  return { bin: "bash", args: ["-lc", safeCmd] };
}

export function createCliRunner({ extRoot = "", allowedRoots = [], syncTimeoutMs = 8_000, inlineMaxBytes = 6_144 } = {}) {
  const jobs = new Map();
  const logsDir = extRoot ? path.join(extRoot, "logs") : "";

  function resolveReal(p) {
    try { return fs.realpathSync(p); } catch { return path.resolve(p); }
  }

  function resolveCwd(requestedCwd) {
    const roots = allowedRoots.map((r) => path.resolve(r)).filter(Boolean);
    if (!requestedCwd) return roots[0] || process.cwd();
    const resolved = path.resolve(roots[0] || process.cwd(), String(requestedCwd));
    const resolvedReal = resolveReal(resolved);
    if (roots.length && !roots.some((r) => isWithinRoot(r, resolved) && isWithinRoot(resolveReal(r), resolvedReal))) {
      throw new Error(`cwd '${requestedCwd}' is outside whitelisted workspace roots`);
    }
    return resolvedReal;
  }

  async function killJob(jobId) {
    const job = jobs.get(jobId);
    if (!job) return { ok: false, message: `Job not found: ${jobId}` };
    if (job.child && job.status === "running") {
      await killProcessTree(job.child.pid, "SIGTERM");
      job.status = "canceled";
      job.endedAt = new Date().toISOString();
    }
    return { ok: true, id: jobId, status: job.status };
  }

  async function run({ shell = process.platform === "win32" ? "pwsh" : "bash", command = "", cwd = "", timeout_ms = syncTimeoutMs, kill_job_id = "" } = {}) {
    if (kill_job_id) return killJob(kill_job_id);
    if (!command || typeof command !== "string") throw new Error("'command' is required");
    if (BLOCKED_SHELL_RE.test(command)) throw new Error("Blocked shell construct (cmd.exe / -EncodedCommand)");
    if (!["bash", "pwsh"].includes(shell)) throw new Error("shell must be 'bash' or 'pwsh'");

    const workDir = resolveCwd(cwd);
    const waitMs = clampInt(timeout_ms, syncTimeoutMs, 100, 30_000);
    const { bin, args } = resolveShellSpawn(shell, command);
    const jobId = `job_${crypto.randomBytes(4).toString("hex")}`;
    const logFullPath = logsDir ? path.join(logsDir, `${jobId}.log`) : "";
    const logPath = logsDir ? `ext/logs/${jobId}.log` : "";
    if (logsDir) fs.mkdirSync(logsDir, { recursive: true });

    const child = spawn(bin, args, { cwd: workDir, env: buildSafeChildEnv(), stdio: ["ignore", "pipe", "pipe"], detached: process.platform !== "win32" });
    const job = { id: jobId, shell, command: command.slice(0, 200), status: "running", exitCode: null, startedAt: new Date().toISOString(), endedAt: null, output: "", logPath, logFullPath, child };
    jobs.set(jobId, job);
    while (jobs.size > 50) jobs.delete(jobs.keys().next().value);

    const logStream = logFullPath ? fs.createWriteStream(logFullPath, { flags: "a" }) : null;
    const append = (chunk) => {
      const s = chunk.toString("utf8");
      if (job.output.length < 32_768) job.output += s;
      logStream?.write(s);
    };
    child.stdout?.on("data", append);
    child.stderr?.on("data", append);

    return await new Promise((resolve) => {
      let settled = false;
      const done = (payload) => { if (!settled) { settled = true; clearTimeout(timer); resolve(payload); } };
      child.on("error", (err) => {
        job.status = "failed"; job.endedAt = new Date().toISOString(); logStream?.end();
        done({ ok: false, id: jobId, status: "failed", error: err.message, state_uri: `harness://state/jobs/${jobId}` });
      });
      child.on("close", (code) => {
        if (job.status === "running") job.status = code === 0 ? "succeeded" : "failed";
        job.exitCode = code; job.endedAt = new Date().toISOString(); logStream?.end();
        const over = Buffer.byteLength(job.output, "utf8") > inlineMaxBytes;
        done({
          ok: code === 0, id: jobId, status: job.status, exit_code: code,
          output: over ? truncateUtf8(job.output, inlineMaxBytes, `\n...[overflow written to ${logPath}]`) : job.output,
          ...(over && logPath ? { log_path: logPath, log_uri: `harness://state/jobs/${jobId}/logs` } : {}),
        });
      });
      const timer = setTimeout(() => {
        done({ ok: true, id: jobId, status: "running", backgrounded: true, log_path: logPath, log_uri: `harness://state/jobs/${jobId}/logs`, output: truncateUtf8(job.output, 2048) });
      }, waitMs);
      timer.unref?.();
    });
  }

  return {
    run,
    killJob,
    listJobs: () => [...jobs.values()].map(({ child, ...rest }) => rest).reverse(),
    getJob: (id) => { const j = jobs.get(id); if (!j) return null; const { child, ...rest } = j; return rest; },
    shutdownAll: async () => { for (const id of [...jobs.keys()]) await killJob(id); },
  };
}
