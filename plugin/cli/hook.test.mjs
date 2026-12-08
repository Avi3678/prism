import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { MAX_ROUNDS, checkArgs, claudeStop, loopModelCalls, realDeps, scrub } from "./hook.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const LINES = [
  { label: "Attackers blocked", state: "NO", reason: "account B read account A's invoice at /api/invoices/1" },
  { label: "The fix did not break your app", state: "YES", reason: "account A still reaches its own pages" },
];
const report = (overall, exitCode, extra = {}) => ({ schemaVersion: "snare-report-1", verdict: { overall, exitCode, lines: LINES }, findings: [], ...extra });

function deps(over = {}) {
  const store = new Map();
  const calls = [];
  return {
    calls, store,
    d: {
      env: {},
      appUrl: () => "http://localhost:3000",
      changedFiles: () => ["app/routes.py"],
      baseRef: () => "abc1234",
      runAttack: async (url, base) => { calls.push({ url, base }); return { code: 1 }; },
      readReport: () => report("HOLD", 1),
      rounds: { get: (s) => store.get(s) ?? 0, set: (s, n) => store.set(s, n) },
      ...over,
    },
  };
}
const input = { session_id: "s1", cwd: "/repo", stop_hook_active: false };

test("no app address: a note, nothing attacked, no block", async () => {
  const { d, calls } = deps({ appUrl: () => "" });
  const r = await claudeStop(input, d);
  assert.equal(r.decision, undefined);
  assert.match(r.systemMessage, /no app address/);
  assert.equal(calls.length, 0);
});

test("no changed files: nothing to do, and nothing is run", async () => {
  const { d, calls } = deps({ changedFiles: () => [] });
  assert.deepEqual(await claudeStop(input, d), {});
  assert.equal(calls.length, 0);
});

test("SNARE_LOOP=off turns it off", async () => {
  const { d, calls } = deps({ env: { SNARE_LOOP: "off" } });
  assert.deepEqual(await claudeStop(input, d), {});
  assert.equal(calls.length, 0);
});

test("HOLD (exit 1) blocks with both verdict lines, and attacks the changes since the base", async () => {
  const { d, calls } = deps();
  const r = await claudeStop(input, d);
  assert.equal(r.decision, "block");
  assert.match(r.reason, /Snare HOLD/);
  assert.match(r.reason, /Attackers blocked: NO\./);
  assert.match(r.reason, /The fix did not break your app: YES\./);
  assert.deepEqual(calls, [{ url: "http://localhost:3000", base: "abc1234" }]);
});

test("a fourth round does not block", async () => {
  const { d, calls } = deps();
  for (let i = 0; i < MAX_ROUNDS; i++) assert.equal((await claudeStop({ ...input, stop_hook_active: i > 0 }, d)).decision, "block");
  const r = await claudeStop({ ...input, stop_hook_active: true }, d);
  assert.equal(r.decision, undefined);
  assert.match(r.systemMessage, /3 rounds/);
  assert.equal(calls.length, MAX_ROUNDS);
});

test("rounds are per session", async () => {
  const { d } = deps();
  for (let i = 0; i < MAX_ROUNDS; i++) await claudeStop(input, d);
  assert.equal((await claudeStop({ ...input, session_id: "s2" }, d)).decision, "block");
});

test("a timeout (no exit code) never blocks", async () => {
  const { d } = deps({ runAttack: async () => ({ code: null }) });
  const r = await claudeStop(input, d);
  assert.equal(r.decision, undefined);
  assert.match(r.systemMessage, /nothing decided/);
});

test("could not start (2), INCOMPLETE (3) and stopped (130) never block", async () => {
  for (const code of [2, 3, 130]) {
    const { d } = deps({ runAttack: async () => ({ code }), readReport: () => report("INCOMPLETE", 3) });
    const r = await claudeStop(input, d);
    assert.equal(r.decision, undefined, `exit ${code}`);
    assert.match(r.systemMessage, /not decided|not check|could not|stopped/i);
  }
});

test("a HOLD whose report is a leftover from an earlier run is never quoted as this run's", async () => {
  const { d } = deps({ runAttack: async () => ({ code: 2 }), readReport: () => report("HOLD", 1) });
  const r = await claudeStop(input, d);
  assert.equal(r.decision, undefined);
  assert.doesNotMatch(r.systemMessage, /Attackers blocked: NO/);
});

test("CLEAR (0) is a note only, and a pass resets the rounds", async () => {
  const { d, store } = deps();
  await claudeStop(input, d);
  assert.equal(store.get("s1"), 1);
  d.runAttack = async () => ({ code: 0 });
  d.readReport = () => report("CLEAR", 0);
  const r = await claudeStop(input, d);
  assert.equal(r.decision, undefined);
  assert.match(r.systemMessage, /Snare CLEAR/);
  assert.equal(store.get("s1"), 0);
});

test("HOLD without a readable report still blocks, with a pointer to snare attack", async () => {
  const { d } = deps({ readReport: () => null });
  const r = await claudeStop(input, d);
  assert.equal(r.decision, "block");
  assert.match(r.reason, /snare attack/);
});

test("a password or token in a verdict reason is masked, and finding evidence is never printed", async () => {
  const secret = "snarefake0123456789snarefake0123456789sn";
  const rep = report("HOLD", 1, { findings: [{ id: "f-1a2b3c4", evidence: `Authorization: Bearer ${secret}` }] });
  rep.verdict.lines = [{ label: "Attackers blocked", state: "NO", reason: `leaked password=hunter2hunter2 and ${secret}` }, LINES[1]];
  const { d } = deps({ readReport: () => rep });
  const r = await claudeStop(input, d);
  const all = JSON.stringify(r);
  assert.doesNotMatch(all, /hunter2|sk-live|AbCdEf/);
  assert.match(all, /\*\*\*/);
  assert.equal(scrub("token: snarefake0123456789s"), "token: ***");
});

test("snare hook claude-code: always exit 0, JSON on stdout, and silent on bad input", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "snare-hook-"));
  const run = (stdin, env = {}) => spawnSync(process.execPath, [path.join(here, "snare.mjs"), "hook", "claude-code"], { input: stdin, cwd: dir, encoding: "utf8", env: { ...process.env, SNARE_HOME: dir, ...env } });
  let r = run("not json");
  assert.equal(r.status, 0);
  assert.equal(r.stdout, "");
  r = run(JSON.stringify({ session_id: "abc", cwd: dir, stop_hook_active: false }));
  assert.equal(r.status, 0);
  assert.equal(r.stdout, ""); // not a git repository: nothing to check
});

test("the loop runs snare check keyless by default: --since the base, --yes, a validated --max-model-calls, never swarm, deep or approve", async () => {
  const seen = [];
  const run = async (args) => { seen.push(args); return { code: 0 }; };
  await realDeps("/repo", "s1", {}, run).runAttack("http://localhost:3000", "abc1234");
  assert.deepEqual(seen[0], ["check", "--since", "abc1234", "--yes", "--max-model-calls", "0", "--no-attacker"]);
  await realDeps("/repo", "s1", { SNARE_LOOP_MODEL_CALLS: "25" }, run).runAttack("http://localhost:3000", "abc1234");
  assert.deepEqual(seen[1].slice(-3), ["--max-model-calls", "25", "--no-attacker"]);
  for (const a of seen) for (const bad of ["--swarm", "--deep", "--approve", "--allow-remote", "attack"]) assert.ok(!a.includes(bad), bad);
  for (const [raw, want] of [["0", "0"], ["200", "200"], ["201", "0"], ["-1", "0"], ["1.5", "0"], ["abc", "0"], ["", "0"], [" 5", "0"], ["1e2", "0"], ["010", "0"], [undefined, "0"]]) {
    assert.equal(loopModelCalls({ SNARE_LOOP_MODEL_CALLS: raw }), want, String(raw));
  }
  assert.deepEqual(checkArgs("main", {}), ["check", "--since", "main", "--yes", "--max-model-calls", "0", "--no-attacker"]);
  // even with the attacker turned on and a model budget raised, the Stop hook never starts it
  assert.equal(checkArgs("main", { SNARE_ATTACKER: "on", SNARE_LOOP_MODEL_CALLS: "50" }).at(-1), "--no-attacker");
});

test("a check that exits 1 still blocks, 0 clears, and a plan with nothing to attack (exit 3) never blocks", async () => {
  const { d } = deps({ runAttack: async () => ({ code: 3 }), readReport: () => report("INCOMPLETE", 3) });
  const r = await claudeStop(input, d);
  assert.equal(r.decision, undefined);
  assert.match(r.systemMessage, /INCOMPLETE/);
});

function trapDeps({ touched = true, planned = true, plan = { code: 0 }, drill, last = "old" } = {}) {
  const seen = { drills: 0, saved: [] };
  return {
    seen,
    traps: {
      planned: () => planned, touched: () => touched, planCheck: async () => plan,
      drill: async () => { seen.drills++; return drill; }, lastPass: () => last, savePass: (s) => seen.saved.push(s),
    },
  };
}
const drillResult = (results, snapshot = "new") => ({ code: results.includes("FAIL") ? 2 : 0, result: { snapshot, traps: results.map((r, i) => ({ id: `t${i}`, result: r })) } });

test("the drill runs only when the turn touched routes or wiring and traps are planned", async () => {
  const a = trapDeps({ touched: false, drill: drillResult(["PASS"]) });
  await claudeStop(input, deps({ traps: a.traps, runAttack: async () => ({ code: 0 }), readReport: () => report("CLEAR", 0) }).d);
  assert.equal(a.seen.drills, 0);
  const b = trapDeps({ planned: false, drill: drillResult(["PASS"]) });
  await claudeStop(input, deps({ traps: b.traps, runAttack: async () => ({ code: 0 }), readReport: () => report("CLEAR", 0) }).d);
  assert.equal(b.seen.drills, 0);
  const c = trapDeps({ drill: drillResult(["PASS", "PASS"], "s2") });
  const r = await claudeStop(input, deps({ traps: c.traps, runAttack: async () => ({ code: 0 }), readReport: () => report("CLEAR", 0) }).d);
  assert.equal(c.seen.drills, 1);
  assert.deepEqual(c.seen.saved, ["s2"]);
  assert.match(r.systemMessage, /^Snare drill: no trap failed\.\nSnare CLEAR/);
});

test("a drill FAIL caused by the turn blocks; with no earlier pass, or on NOT CHECKED, it never blocks", async () => {
  const fail = trapDeps({ drill: drillResult(["PASS", "FAIL"], "new"), last: "old" });
  const { d, calls } = deps({ traps: fail.traps });
  const r = await claudeStop(input, d);
  assert.equal(r.decision, "block");
  assert.match(r.reason, /Snare drill FAIL on t1 after this change/);
  assert.equal(calls.length, 0, "the check waits for the drill fix");
  const same = trapDeps({ drill: drillResult(["FAIL"], "old"), last: "old" });
  const r2 = await claudeStop(input, deps({ traps: same.traps, runAttack: async () => ({ code: 0 }), readReport: () => report("CLEAR", 0) }).d);
  assert.equal(r2.decision, undefined);
  const none = trapDeps({ drill: drillResult(["FAIL"], "new"), last: null });
  const r3 = await claudeStop(input, deps({ traps: none.traps, runAttack: async () => ({ code: 0 }), readReport: () => report("CLEAR", 0) }).d);
  assert.equal(r3.decision, undefined);
  assert.match(r3.systemMessage, /no earlier passing drill/);
  const nc = trapDeps({ drill: { code: 2, result: { snapshot: "new", traps: [{ id: "a", result: "NOT CHECKED" }] } } });
  const r4 = await claudeStop(input, deps({ traps: nc.traps, runAttack: async () => ({ code: 0 }), readReport: () => report("CLEAR", 0) }).d);
  assert.equal(r4.decision, undefined);
  assert.match(r4.systemMessage, /1 not checked/);
  const late = trapDeps({ drill: { code: null, result: null } });
  const r5 = await claudeStop(input, deps({ traps: late.traps, runAttack: async () => ({ code: 0 }), readReport: () => report("CLEAR", 0) }).d);
  assert.equal(r5.decision, undefined);
});

test("a plan clash is a note, and the real deps run plan --check and drill with no --sinks", async () => {
  const clash = trapDeps({ plan: { code: 1, text: "doc-config: /api/internal/config is now a real route" }, drill: drillResult(["PASS"]) });
  const r = await claudeStop(input, deps({ traps: clash.traps, runAttack: async () => ({ code: 0 }), readReport: () => report("CLEAR", 0) }).d);
  assert.match(r.systemMessage, /a new route clashes with a trap path/);
  const runs = [];
  const real = realDeps(mkdtempSync(path.join(tmpdir(), "snare-hook-")), "s1", {}, async (args, o) => { runs.push([args, o.timeoutMs > 0]); return { code: 0 }; });
  await real.traps.planCheck();
  await real.traps.drill();
  assert.deepEqual(runs, [[["traps", "plan", "--check"], true], [["drill"], true]]);
  assert.equal(real.traps.touched([".github/workflows/ci.yml"]), true);
  assert.equal(real.traps.touched(["README.md"]), false);
});
