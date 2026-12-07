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
const report = (overall, exitCode, extra = {}) => ({ schemaVersion: "prism-report-1", verdict: { overall, exitCode, lines: LINES }, findings: [], ...extra });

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

test("PRISM_LOOP=off turns it off", async () => {
  const { d, calls } = deps({ env: { PRISM_LOOP: "off" } });
  assert.deepEqual(await claudeStop(input, d), {});
  assert.equal(calls.length, 0);
});

test("HOLD (exit 1) blocks with both verdict lines, and attacks the changes since the base", async () => {
  const { d, calls } = deps();
  const r = await claudeStop(input, d);
  assert.equal(r.decision, "block");
  assert.match(r.reason, /Prism HOLD/);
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
  assert.match(r.systemMessage, /Prism CLEAR/);
  assert.equal(store.get("s1"), 0);
});

test("HOLD without a readable report still blocks, with a pointer to prism attack", async () => {
  const { d } = deps({ readReport: () => null });
  const r = await claudeStop(input, d);
  assert.equal(r.decision, "block");
  assert.match(r.reason, /prism attack/);
});

test("a password or token in a verdict reason is masked, and finding evidence is never printed", async () => {
  const secret = "sk-live-AbCdEf0123456789AbCdEf0123456789";
  const rep = report("HOLD", 1, { findings: [{ id: "f-1a2b3c4", evidence: `Authorization: Bearer ${secret}` }] });
  rep.verdict.lines = [{ label: "Attackers blocked", state: "NO", reason: `leaked password=hunter2hunter2 and ${secret}` }, LINES[1]];
  const { d } = deps({ readReport: () => rep });
  const r = await claudeStop(input, d);
  const all = JSON.stringify(r);
  assert.doesNotMatch(all, /hunter2|sk-live|AbCdEf/);
  assert.match(all, /\*\*\*/);
  assert.equal(scrub("token: abcdefghijklmnop1234"), "token: ***");
});

test("prism hook claude-code: always exit 0, JSON on stdout, and silent on bad input", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "prism-hook-"));
  const run = (stdin, env = {}) => spawnSync(process.execPath, [path.join(here, "prism.mjs"), "hook", "claude-code"], { input: stdin, cwd: dir, encoding: "utf8", env: { ...process.env, PRISM_HOME: dir, ...env } });
  let r = run("not json");
  assert.equal(r.status, 0);
  assert.equal(r.stdout, "");
  r = run(JSON.stringify({ session_id: "abc", cwd: dir, stop_hook_active: false }));
  assert.equal(r.status, 0);
  assert.equal(r.stdout, ""); // not a git repository: nothing to check
});

test("the loop runs prism check keyless by default: --since the base, --yes, a validated --max-model-calls, never swarm, deep or approve", async () => {
  const seen = [];
  const run = async (args) => { seen.push(args); return { code: 0 }; };
  await realDeps("/repo", "s1", {}, run).runAttack("http://localhost:3000", "abc1234");
  assert.deepEqual(seen[0], ["check", "--since", "abc1234", "--yes", "--max-model-calls", "0", "--no-attacker"]);
  await realDeps("/repo", "s1", { PRISM_LOOP_MODEL_CALLS: "25" }, run).runAttack("http://localhost:3000", "abc1234");
  assert.deepEqual(seen[1].slice(-3), ["--max-model-calls", "25", "--no-attacker"]);
  for (const a of seen) for (const bad of ["--swarm", "--deep", "--approve", "--allow-remote", "attack"]) assert.ok(!a.includes(bad), bad);
  for (const [raw, want] of [["0", "0"], ["200", "200"], ["201", "0"], ["-1", "0"], ["1.5", "0"], ["abc", "0"], ["", "0"], [" 5", "0"], ["1e2", "0"], ["010", "0"], [undefined, "0"]]) {
    assert.equal(loopModelCalls({ PRISM_LOOP_MODEL_CALLS: raw }), want, String(raw));
  }
  assert.deepEqual(checkArgs("main", {}), ["check", "--since", "main", "--yes", "--max-model-calls", "0", "--no-attacker"]);
  // even with the attacker turned on and a model budget raised, the Stop hook never starts it
  assert.equal(checkArgs("main", { PRISM_ATTACKER: "on", PRISM_LOOP_MODEL_CALLS: "50" }).at(-1), "--no-attacker");
});

test("a check that exits 1 still blocks, 0 clears, and a plan with nothing to attack (exit 3) never blocks", async () => {
  const { d } = deps({ runAttack: async () => ({ code: 3 }), readReport: () => report("INCOMPLETE", 3) });
  const r = await claudeStop(input, d);
  assert.equal(r.decision, undefined);
  assert.match(r.systemMessage, /INCOMPLETE/);
});
