// Stand-ins for tests: scripted adapters, and a fake agent that follows nextSteps from a script.
export const fakeVerify = ({ tests = ["pass"], e2e = [], available = true } = {}) => {
  const t = [...tests], e = [...e2e], last = (a, d) => (a.length > 1 ? a.shift() : a[0] ?? d);
  const mk = (s) => ({ status: s, detail: `fake ${s}` });
  return { calls: [], check: () => (available ? { available: true } : { available: false, reason: "fake: no tests", fix: "give --test-command" }),
    async runTests(ctx) { this.calls.push(["tests", ctx.dir]); return mk(last(t, "pass")); },
    async runE2e(ctx) { this.calls.push(["e2e", ctx.dir]); return mk(last(e, "pass")); } };
};
export const fakeHarden = ({ available = true, applyOk = true, restoreOk = true } = {}) => ({ calls: [],
  check: () => (available ? { available: true } : { available: false, reason: "fake: bla missing", fix: "install bla" }),
  async dryRun() { this.calls.push("dry"); return { ok: true, changes: 3, note: "" }; },
  async apply() { this.calls.push("apply"); return applyOk ? { ok: true, dir: "/fake/copy", note: "" } : { ok: false, note: "fake failure" }; },
  async restore() { this.calls.push("restore"); return { ok: restoreOk, note: "" }; } });

/** rounds: [{ simulate, fix, verify }] payloads, one entry per round (the last repeats). Drives a loop the way a coding agent would. */
export async function driveAgent(api, rounds, max = 40) {
  let v = await api.status();
  for (let n = 0; n < max && v.phase !== "stopped"; n++) {
    const r = rounds[Math.min(v.round - 1, rounds.length - 1)];
    v = await api.record(v.phase, v.phase === "simulate" ? r.simulate : v.phase === "fix_and_harden" ? r.fix : r.verify);
    if (!v.ok) return v;
  }
  return v;
}
