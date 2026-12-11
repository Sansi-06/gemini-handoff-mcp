export class LocalAgentManager {
  constructor({ store, threads, runs, config, audit, redact = (s) => s } = {}) {
    this.store = store;
    this.threads = threads;
    this.runs = runs;
    this.config = config;
    this.audit = audit;
    this.redact = redact;
    this.activeRuns = new Map();
    this.pendingApprovals = new Map();
  }
  isEnabled() { return Boolean(this.config?.localAgentEnabled); }
  getStatus() {
    return {
      enabled: this.isEnabled(),
      driver: this.config?.localAgentDriver || "acp:agy",
      mode: this.config?.localAgentMode || "default",
      active_runs: [...this.activeRuns.values()],
      pending_approvals: [...this.pendingApprovals.values()],
    };
  }
  async listRuns(opts = {}) { return this.runs ? this.runs.list(opts) : []; }
  async getRun(id) { return this.runs ? this.runs.get(id) : null; }
  async cancelRun(id) {
    const cur = this.activeRuns.get(id);
    if (!cur) return { ok: false, message: `Run not active: ${id}` };
    this.activeRuns.delete(id);
    if (this.runs) await this.runs.upsert(id, { status: "canceled" });
    return { ok: true, id, status: "canceled" };
  }
}
