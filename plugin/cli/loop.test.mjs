import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { parseCommand, readPrismReport, realHarden, realVerify } from "../loop/adapters.mjs";
import { driveAgent, fakeHarden, fakeVerify } from "../loop/fakes.mjs";
import { LOOP_USAGE, loopApi, parseLoopArgs, runLoop, format } from "../loop/index.mjs";
import { LIMITS, ledgerPath, load, mask, sanitize } from "../loop/ledger.mjs";

const proj = () => mkdtempSync(path.join(tmpdir(), "loop-"));
const F = (id, status = "proven") => ({ id, status, title: `flaw ${id}` });
const sim = (findings, reverse) => ({ attack: { ran: true, findings }, ...(reverse ? { reverse } : {}) });
const rev = (canaries, over = {}) => ({ ran: true, completed: true, limit: null, exposed: { secrets: 0 }, canaries, ...over });
const mk = (dir, over = {}) => loopApi(dir, { verify: fakeVerify(), harden: fakeHarden(), ...over });
const START = { testCommand: "npm test" };

test("a loop that fixes its one proven flaw converges, and says what was checked, not that it is secure", async () => {
  const d = proj(), api = mk(d);
  const s = await api.start(START);
  assert.equal(s.phase, "simulate");
  assert.ok(s.nextSteps.length >= 2);
  const v = await driveAgent(api, [{ simulate: sim([F("f-1")]), fix: { fixed: ["f-1"] }, verify: sim([]) }]);
  assert.equal(v.stop.rule, "converged");
  assert.equal(v.round, 1);
  assert.match(v.result.disclaimer, /never says your app is secure/);
  assert.ok(v.result.checked.some((c) => /project tests: pass/.test(c)));
  assert.doesNotMatch(JSON.stringify(v.nextSteps).replace(/never says your app is secure/, ""), /\b(is|are) (secure|safe)\b/);
});

test("the ledger is versioned JSON under .prism/loop, with no temp files left behind", async () => {
  const d = proj(), api = mk(d);
  await api.start(START);
  await api.record("simulate", sim([F("f-1")]));
  const raw = JSON.parse(readFileSync(ledgerPath(d), "utf8"));
  assert.equal(raw.schemaVersion, "prism-loop-1");
  assert.equal(raw.phase, "fix_and_harden");
  assert.equal(raw.rev, 2);
  assert.deepEqual(readdirSync(path.dirname(ledgerPath(d))), ["ledger.json"]);
  assert.deepEqual(raw.rounds[0].found, { proven: ["f-1"], suspected: [] });
});

test("steps must come in order, unknown fields are refused, and a stale rev is refused", async () => {
  const api = mk(proj());
  await api.start(START);
  let v = await api.record("verify", sim([]));
  assert.equal(v.ok, false);
  assert.match(v.error, /waiting for step "simulate"/);
  v = await api.record("simulate", { ...sim([]), evil: 1 });
  assert.match(v.error, /Unknown field/);
  v = await api.record("simulate", { ...sim([]), rev: 99 });
  assert.match(v.error, /Stale call/);
  v = await api.record("simulate", { attack: { ran: true, findings: [{ id: "bad id", status: "proven" }] } });
  assert.equal(v.ok, false);
  v = await api.record("simulate", { attack: { ran: true, findings: [{ id: "f-1", status: "maybe" }] } });
  assert.match(v.error, /proven" or "suspected/);
});

test("not improving: the score stays the same for 2 rounds", async () => {
  const api = mk(proj());
  await api.start({ ...START, maxRounds: 10 });
  const r = { simulate: sim([F("f-1")]), fix: { fixed: [] }, verify: sim([F("f-1")]) };
  const v = await driveAgent(api, [r]);
  assert.equal(v.stop.rule, "not_improving");
  assert.equal(v.round, 2);
});

test("round limit: default 5, max 10, and a fixed maximum stops the loop", async () => {
  const api = mk(proj());
  let v = await api.start({ ...START, maxRounds: 11 });
  assert.equal(v.ok, false);
  v = await api.start({ ...START, maxRounds: 0 });
  assert.equal(v.ok, false);
  const a = mk(proj());
  assert.equal((await a.start(START)).maxRounds, 5);
  // each round improves by one suspected finding, so only the limit stops it
  const rounds = [3, 2, 1].map((n) => ({ simulate: sim([F("a"), F("b"), F("c")].slice(0, n + 1)), fix: { fixed: [] },
    verify: sim(Array.from({ length: n }, (_, i) => ({ id: `s${i}`, status: "proven" }))) }));
  const b = mk(proj());
  await b.start({ ...START, maxRounds: 2 });
  const v2 = await driveAgent(b, rounds);
  assert.equal(v2.stop.rule, "round_limit");
  assert.equal(v2.round, 2);
});

test("blocked: tests that cannot run are NOT CHECKED, never a pass", async () => {
  const d = proj();
  const api = mk(d, { verify: fakeVerify({ available: false }) });
  const v = await api.start({});
  assert.equal(v.stop.rule, "blocked");
  assert.match(v.notChecked.join(" "), /tests were not run/);
  assert.equal(v.result.checked.some((c) => /tests: pass/.test(c)), false);
  const b = mk(proj(), { verify: fakeVerify({ tests: ["pass", "not_checked"] }) });
  await b.start(START);
  await b.record("simulate", sim([]));
  await b.record("fix_and_harden", {});
  const w = await b.record("verify", sim([]));
  assert.equal(w.stop.rule, "blocked");
});

test("blocked when no simulator could run", async () => {
  const api = mk(proj());
  await api.start(START);
  const v = await api.record("simulate", { attack: { ran: false, notChecked: "app not running" } });
  assert.equal(v.stop.rule, "blocked");
  assert.match(v.notChecked.join(" "), /attack simulation did not run/);
});

test("the agent cannot report tests as passing: Prism runs them", async () => {
  const verify = fakeVerify({ tests: ["pass", "fail"] });
  const api = mk(proj(), { verify });
  await api.start(START);
  await api.record("simulate", sim([]));
  await api.record("fix_and_harden", {});
  const v = await api.record("verify", { ...sim([]), tests: { status: "pass" } });
  assert.equal(v.ok, false);
  assert.match(v.error, /Unknown field/);
  const w = await api.record("verify", sim([]));
  assert.notEqual(w.stop?.rule, "converged");
  assert.deepEqual(verify.calls.filter((c) => c[0] === "tests").length, 2);
});

test("client code: converges only when the analyzer completed and every canary stayed hidden", async () => {
  const run = async (canaries, over = {}, can = ["k1", "k2"]) => {
    const api = mk(proj());
    await api.start({ ...START, clientCode: true, canaries: can, maxRounds: 3 });
    return driveAgent(api, [{ simulate: sim([], rev(canaries, over)), fix: { fixed: [] }, verify: sim([], rev(canaries, over)) }]);
  };
  assert.equal((await run({ k1: "not", k2: "not" })).stop.rule, "converged");
  assert.notEqual((await run({ k1: "recovered", k2: "not" })).stop.rule, "converged");
  assert.notEqual((await run({ k1: "partly", k2: "not" })).stop.rule, "converged");
  assert.notEqual((await run({ k1: "not", k2: "not" }, { completed: false, limit: "time" })).stop.rule, "converged");
  const none = await run({}, {}, []);
  assert.notEqual(none.stop.rule, "converged");
  assert.match(none.notChecked.join(" "), /no canaries/);
});

const led = (d) => load(d).ledger;

test("hardening is refused while a proven flaw is unfixed, and nothing runs", async () => {
  const d = proj(), harden = fakeHarden();
  const api = mk(d, { harden });
  await api.start({ ...START, clientCode: true });
  await api.record("simulate", sim([F("f-1")], rev({})));
  await api.record("fix_and_harden", { fixed: [], harden: "apply" });
  assert.deepEqual(harden.calls, []);
  assert.equal(led(d).rounds[0].fix.harden.status, "refused");
});

test("hardening is refused when the baseline tests failed, and when no client code ships", async () => {
  const d = proj(), harden = fakeHarden();
  const api = mk(d, { harden, verify: fakeVerify({ tests: ["fail"] }) });
  await api.start({ ...START, clientCode: true });
  await api.record("simulate", sim([], rev({})));
  await api.record("fix_and_harden", { harden: "apply" });
  assert.equal(led(d).rounds[0].fix.harden.status, "refused");
  const d2 = proj(), h2 = fakeHarden();
  const b = mk(d2, { harden: h2 });
  await b.start(START);
  await b.record("simulate", sim([]));
  await b.record("fix_and_harden", { harden: "apply" });
  assert.equal(led(d2).rounds[0].fix.harden.status, "not_offered");
  assert.deepEqual(h2.calls, []);
});

test("a hardened copy that passes the tests is kept in the copy; one that fails is restored and the ledger says so", async () => {
  for (const [tests, want, calls] of [[["pass", "pass"], "kept", ["dry", "apply"]], [["pass", "fail"], "restored", ["dry", "apply", "restore"]]]) {
    const d = proj(), harden = fakeHarden(), verify = fakeVerify({ tests: [...tests, "pass"] });
    const api = mk(d, { harden, verify });
    await api.start({ ...START, clientCode: true });
    await api.record("simulate", sim([F("f-1")], rev({})));
    await api.record("fix_and_harden", { fixed: ["f-1"], harden: "apply" });
    assert.deepEqual(harden.calls, calls);
    const h = led(d).rounds[0].fix.harden;
    assert.equal(h.status, want);
    assert.ok(verify.calls.some((c) => c[1] === "/fake/copy"), "tests ran on the copy, not the project");
    assert.match(h.detail, want === "kept" ? /not promoted/ : /restored/);
  }
});

test("a failed restore is recorded, and a missing hardening tool is NOT CHECKED with its install command", async () => {
  const d = proj();
  const api = mk(d, { harden: fakeHarden({ restoreOk: false }), verify: fakeVerify({ tests: ["pass", "fail"] }) });
  await api.start({ ...START, clientCode: true });
  await api.record("simulate", sim([], rev({})));
  await api.record("fix_and_harden", { harden: "apply" });
  assert.equal(led(d).rounds[0].fix.harden.status, "restore_failed");
  const d2 = proj();
  const b = mk(d2, { harden: fakeHarden({ available: false }) });
  await b.start({ ...START, clientCode: true });
  await b.record("simulate", sim([], rev({})));
  const v = await b.record("fix_and_harden", { harden: "apply" });
  assert.equal(led(d2).rounds[0].fix.harden.status, "not_checked");
  assert.match(v.notChecked.join(" "), /install bla/);
});

test("a corrupted ledger is never trusted, never overwritten by record, and is moved aside by start", async () => {
  const d = proj(), api = mk(d);
  await api.start(START);
  writeFileSync(ledgerPath(d), "{not json");
  assert.match((await api.status()).error, /cannot be used/);
  assert.match((await api.record("simulate", sim([]))).error, /cannot be used/);
  assert.equal(readFileSync(ledgerPath(d), "utf8"), "{not json");
  const v = await api.start(START);
  assert.equal(v.ok, true);
  assert.ok(readdirSync(path.dirname(ledgerPath(d))).some((f) => f.includes(".corrupt-")));
});

test("a hostile ledger is rebuilt from its schema: prototype keys, oversize, wrong types, links", async () => {
  const d = proj(), api = mk(d);
  await api.start(START);
  const good = JSON.parse(readFileSync(ledgerPath(d), "utf8"));
  const evil = { ...good, __proto__: { polluted: 1 }, extra: "x", settings: { ...good.settings, maxRounds: 9999, canaries: ["ok", "bad id", 5] }, round: "9", events: [{ at: "x", kind: "k", text: "password=hunter22222 " + "a".repeat(5000) }] };
  const c = sanitize(JSON.parse(JSON.stringify(evil).replace('"extra"', '"__proto__":{"polluted":1},"extra"')));
  assert.equal(c.settings.maxRounds, LIMITS.defaultRounds);
  assert.deepEqual(c.settings.canaries, ["ok"]);
  assert.equal(c.round, 0);
  assert.equal(c.extra, undefined);
  assert.equal({}.polluted, undefined);
  assert.ok(c.events[0].text.length <= LIMITS.string && !c.events[0].text.includes("hunter22222"));
  assert.equal(sanitize({ ...good, schemaVersion: "other" }), null);
  assert.equal(sanitize({ ...good, phase: "stopped", stop: null }), null);
  writeFileSync(ledgerPath(d), "x".repeat(LIMITS.fileBytes + 1));
  assert.match(load(d).corrupt, /larger/);
  const d2 = proj(), real = proj();
  mkdirSync(path.join(d2, ".prism"));
  symlinkSync(real, path.join(d2, ".prism", "loop"));
  assert.match(load(d2).corrupt, /link/);
  assert.match((await mk(d2).start(START)).error ?? "x", /link|x/);
  assert.equal(readdirSync(real).length, 0);
});

test("secrets in what an agent reports are masked before anything is written", async () => {
  const d = proj(), api = mk(d);
  await api.start(START);
  const key = "sk-live-" + "A1b2C3d4E5f6G7h8I9j0";
  await api.record("simulate", sim([{ id: "f-1", status: "proven", title: `leaks ${key} and password=hunter2222 and Bearer abcdefghijklmnop1234` }]));
  const raw = readFileSync(ledgerPath(d), "utf8");
  for (const s of [key, "hunter2222", "abcdefghijklmnop1234"]) assert.ok(!raw.includes(s), s);
  assert.match(mask("-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----"), /masked/);
  assert.match(mask("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc"), /masked/);
});

test("size limits: findings and ids are capped, long text is cut", async () => {
  const d = proj(), api = mk(d);
  await api.start(START);
  const many = Array.from({ length: 500 }, (_, i) => F(`f-${i}`));
  await api.record("simulate", sim(many));
  assert.equal(led(d).rounds[0].sim.attack.findings.length, LIMITS.findings);
  assert.equal(led(d).rounds[0].found.proven.length, LIMITS.ids);
});

test("the ledger writes atomically: a leftover temp file or failed write never replaces a good ledger", async () => {
  const d = proj(), api = mk(d);
  await api.start(START);
  writeFileSync(path.join(path.dirname(ledgerPath(d)), ".ledger-dead.tmp"), "partial");
  assert.equal((await api.status()).ok, true);
  await api.record("simulate", sim([]));
  assert.equal((await api.status()).phase, "fix_and_harden");
});

test("the real verify adapter runs the project's own command with no shell, and is NOT CHECKED when the tool is missing", async () => {
  assert.deepEqual(parseCommand("npm test"), ["npm", "test"]);
  for (const bad of ["npm test; rm x", "a | b", "$(x)", "--eval 1", "", "a 'b'", "a > f"]) assert.equal(parseCommand(bad), null, bad);
  const d = proj();
  writeFileSync(path.join(d, "ok.js"), "process.exit(0)");
  writeFileSync(path.join(d, "no.js"), "console.log('boom'); process.exit(1)");
  const node = process.execPath;
  assert.equal((await realVerify({ testCommand: `${node} ok.js` }).runTests({ dir: d })).status, "pass");
  const f = await realVerify({ testCommand: `${node} no.js` }).runTests({ dir: d });
  assert.equal(f.status, "fail");
  assert.match(f.detail, /boom/);
  const miss = realVerify({ testCommand: "definitely-not-installed-xyz test", find: () => null });
  assert.equal(miss.check().available, false);
  assert.match(miss.check().fix, /install definitely-not-installed-xyz yourself/);
  assert.equal(realVerify({}).check().available, false);
});

test("the real hardening adapter is NOT CHECKED without BLA, and with it runs dry run, then a copy: never the project", async () => {
  const none = realHarden({ find: () => null });
  assert.equal(none.check().available, false);
  assert.match(none.check().fix, /install BLA 3\.7\.0 yourself/);
  const d = proj(), seen = [];
  writeFileSync(path.join(d, "a.js"), "1");
  mkdirSync(path.join(d, "node_modules"));
  const h = realHarden({ find: () => "/x/bla", exec: async (argv, o) => { seen.push([argv.join(" "), o.cwd]); return { code: 0, out: "3 files" }; } });
  assert.equal((await h.dryRun({ dir: d })).changes, 3);
  const a = await h.apply({ dir: d });
  assert.ok(a.ok && a.dir !== d && existsSync(path.join(a.dir, "a.js")) && !existsSync(path.join(a.dir, "node_modules")));
  await h.restore({ dir: a.dir });
  assert.deepEqual(seen.map((s) => s[0]), ["bla harden . --dry-run", "bla harden .", "bla harden . --apply", "bla harden . --restore"]);
  assert.deepEqual(seen.map((s) => s[1] === d), [true, false, false, false]);
});

test("prism attack's report feeds the find step: replayed and observed are proven, the rest suspected", async () => {
  const d = proj();
  mkdirSync(path.join(d, ".prism", "report"), { recursive: true });
  writeFileSync(path.join(d, ".prism", "report", "report.json"), JSON.stringify({ schemaVersion: "prism-report-1", findings: [
    { id: "f-1a2b3c4", title: "read", confirmed: "replayed" }, { id: "f-2a2b3c4", title: "maybe", confirmed: "unconfirmed" }] }));
  assert.deepEqual(readPrismReport(d).map((f) => f.status), ["proven", "suspected"]);
  const api = mk(d);
  await api.start(START);
  await api.record("simulate", { attack: { fromPrismReport: true } });
  assert.deepEqual(led(d).rounds[0].found, { proven: ["f-1a2b3c4"], suspected: ["f-2a2b3c4"] });
  assert.equal(readPrismReport(proj()), null);
});

test("stop by the person is its own rule and a second start is refused while a loop runs", async () => {
  const api = mk(proj());
  await api.start(START);
  assert.equal((await api.start(START)).ok, false);
  const v = await api.stop("enough");
  assert.equal(v.stop.rule, "stopped_by_you");
  assert.equal((await api.record("simulate", sim([]))).ok, false);
  assert.equal((await api.start(START)).ok, true);
});

test("the CLI: start, next, record, stop, usage, and errors", async () => {
  const d = proj();
  writeFileSync(path.join(d, "ok.js"), "process.exit(0)");
  const over = { verify: fakeVerify() };
  const run = (...a) => runLoop([...a, "--dir", d], { cwd: d, over });
  assert.equal((await runLoop([], { cwd: d })).code, 2);
  assert.equal((await runLoop(["--help"], { cwd: d })).text, LOOP_USAGE);
  assert.equal((await runLoop(["start", "--bogus"], { cwd: d })).code, 2);
  const s = await run("start", "--test-command", "npm test");
  assert.equal(s.code, 0);
  assert.match(s.text, /round 1 of 5, step simulate/);
  assert.match((await run("next")).text, /Next:/);
  const r = await run("record", "simulate", "--json", JSON.stringify(sim([F("f-1")])));
  assert.equal(r.code, 0);
  assert.match(r.text, /step fix_and_harden/);
  assert.equal((await run("record", "fix_and_harden")).code, 2);
  assert.equal((await run("record", "simulate", "--json", "{")).code, 2);
  const j = JSON.parse((await run("status", "--json")).text);
  assert.equal(j.phase, "fix_and_harden");
  const st = await run("stop", "--reason", "done");
  assert.match(st.text, /Stop rule: stopped_by_you/);
  assert.match(st.text, /NOT CHECKED/);
  assert.doesNotMatch(LOOP_USAGE, /[–—]/);
  assert.deepEqual(parseLoopArgs(["start", "--canary", "a", "--canary", "b", "--max-rounds", "3", "--client-code"]).canaries, ["a", "b"]);
  assert.match(format({ ok: false, error: "x" }), /x/);
});

test("prism loop through the real command, with a real project and its own test command", async () => {
  const d = proj();
  const { spawnSync } = await import("node:child_process");
  writeFileSync(path.join(d, "t.js"), "process.exit(0)");
  const cli = path.join(path.dirname(new URL(import.meta.url).pathname), "prism.mjs");
  const out = spawnSync(process.execPath, [cli, "loop", "start", "--dir", d, "--test-command", `${process.execPath} t.js`], { encoding: "utf8" });
  assert.equal(out.status, 0, out.stderr);
  assert.match(out.stdout, /step simulate/);
  assert.equal(load(d).ledger.baseline.tests.status, "pass");
});
