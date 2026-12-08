import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { eventsToken } from "./try-traps.mjs";
import { FIRST_RUN, RUNS, SAMPLE_ACCOUNTS, TRY_USAGE, freePort, runTry, sampleDir, startSample, tryEnv } from "./try.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const base = { here, out: () => {}, nodeVersion: "24.8.0", spawnSync: () => ({ status: 0 }), check: async () => 0, now: () => 0 };
const sample = () => ({ stop: async () => {} });

test("the sample, its attack file and its built-in test accounts match the shipped sample app", () => {
  const server = readFileSync(path.join(sampleDir(here), "server.py"), "utf8");
  for (const [k, v] of Object.entries(SAMPLE_ACCOUNTS)) assert.ok(server.includes(v), `${k} not in the sample`);
  assert.ok(existsSync(path.join(sampleDir(here), "attacks", "private-data.md")));
  assert.deepEqual(RUNS.map((r) => [r.mode, r.expect]), [[{}, 1], [{ FIXED: "1" }, 0], [{ OVERBLOCK: "1" }, 1]]);
  assert.doesNotMatch(TRY_USAGE, /[–—]/);
});

test("the sample runs with its own accounts and no model; settings for your own app never reach it", () => {
  const env = tryEnv({ PATH: "/bin", SNARE_HOME: "/h", SNARE_A_USERNAME: "me@real.app", SNARE_HEADER: "X: y", SNARE_MODEL_PROVIDER: "anthropic" });
  assert.equal(env.PATH, "/bin");
  assert.equal(env.SNARE_HOME, "/h");
  assert.equal(env.SNARE_A_USERNAME, "ana@example.test");
  assert.equal(env.SNARE_MODEL_PROVIDER, "none");
  assert.equal(env.SNARE_HEADER, undefined);
});

test("three runs on one address in one temporary folder; exit 0 when they go HOLD, CLEAR, HOLD; nothing is left behind", async () => {
  const calls = [], modes = [];
  const codes = [1, 0, 1];
  const attack = async (args, opts) => {
    calls.push({ args, cwd: opts.cwd, attacks: readdirSync(path.join(opts.cwd, "attacks")), snare: existsSync(path.join(opts.cwd, ".snare")), env: opts.env, skip: opts.skipPreflight });
    return codes[calls.length - 1];
  };
  const start = async ({ port, mode }) => { modes.push([port, mode]); return sample(); };
  const lines = [];
  assert.equal(await runTry([], { ...base, attack, start, out: (t) => lines.push(t) }), 0);
  assert.equal(new Set(calls.map((c) => c.args[1])).size, 1); // one address: the baseline is kept per address
  for (const c of calls) assert.ok(c.args.includes("--no-attacker"), "the demo never spends model money");
  assert.equal(new Set(calls.map((c) => c.cwd)).size, 1);
  assert.deepEqual(calls[0].attacks, ["private-data.md"]);
  assert.ok(calls.every((c) => c.snare && c.skip && c.env.SNARE_MODEL_PROVIDER === "none"));
  assert.deepEqual(modes.map((m) => m[1]), [{}, { FIXED: "1" }, { OVERBLOCK: "1" }]);
  assert.equal(existsSync(calls[0].cwd), false);
  const said = lines.join("\n");
  assert.match(said, /Run 1 of 3  the sample as shipped/);
  assert.match(said, /Run 2 of 3  the correct fix +CLEAR +0\.0s/);
  assert.match(said, /Run 3 of 3  a fix that locks the owner out +HOLD +0\.0s/);
  assert.match(said, /written permission/);
  assert.doesNotMatch(said, /ana-test-password|ben-test-password|[–—]/);
});

test("the one-time install and its size are named before it starts, and only while the browser engine is missing", async () => {
  const lines = [];
  const env = { SNARE_E2E_DIR: mkdtempSync(path.join(tmpdir(), "snare-empty-")) };
  await runTry([], { ...base, env, attack: async () => 0, start: async () => sample(), out: (t) => lines.push(t) });
  assert.ok(lines.includes(FIRST_RUN));
  assert.doesNotMatch(FIRST_RUN, /[–—]/);
});

test("a run that does not behave as expected exits 1 and names what happened", async () => {
  const codes = [1, 1, 1];
  let i = 0;
  const lines = [];
  assert.equal(await runTry([], { ...base, attack: async () => codes[i++], start: async () => sample(), out: (t) => lines.push(t) }), 1);
  assert.match(lines.join("\n"), /did not behave as expected \(HOLD, HOLD, HOLD\)/);
});

test("an old Node, a missing uv, a refused install or a sample that will not start stop with exit 2 before any attack", async () => {
  const attack = () => assert.fail("no attack");
  const lines = [];
  assert.equal(await runTry([], { ...base, attack, nodeVersion: "22.22.0", out: (t) => lines.push(t) }), 2);
  assert.match(lines.join(" "), /This is 22\.22\.0/);
  lines.length = 0;
  const noUv = { plan: () => [{ name: "uv", unsupported: true }], fetch: () => assert.fail("nothing to fetch") };
  assert.equal(await runTry([], { ...base, attack, tools: noUv, spawnSync: () => ({ error: Object.assign(new Error("x"), { code: "ENOENT" }) }), out: (t) => lines.push(t) }), 2);
  assert.match(lines.join("\n"), /docs\.astral\.sh\/uv/);
  lines.length = 0;
  assert.equal(await runTry([], { ...base, attack, isTTY: false, check: async () => 2, start: () => assert.fail("no sample"), out: (t) => lines.push(t) }), 2);
  assert.match(lines.at(-1), /snare try --yes/);
  assert.equal(await runTry([], { ...base, attack, start: async () => null }), 2);
  assert.equal(await runTry(["--url", "x"], { ...base, attack }), 2);
});

test("--yes answers the install question; without it the question is asked", async () => {
  let asked;
  const check = async (args, opts) => { asked = await opts.ask.confirm("Install?", true); return 0; };
  await runTry(["--yes"], { ...base, check, attack: async () => 0, start: async () => sample() });
  assert.equal(asked, true);
  await runTry([], { ...base, check, ask: { confirm: async () => false }, attack: async () => 0, start: async () => sample() });
  assert.equal(asked, false);
});

test("the sample is waited for until it answers, and stopped after", async () => {
  const port = await freePort();
  const server = createServer((req, res) => res.end("ok"));
  let killed = false;
  const spawn = (cmd, args, opts) => {
    assert.equal(cmd, "uv");
    assert.ok(args.includes("--quiet") && args.indexOf("--quiet") < args.indexOf("--project")); // no "Using CPython" chatter
    assert.equal(opts.env.UV_NO_PROGRESS, "1");
    assert.ok(args.includes("-I") && args.at(-1) === String(port) && args.at(-2).endsWith("server.py"));
    assert.equal(opts.env.FIXED, "1");
    const child = new EventEmitter();
    child.kill = () => { killed = true; server.close(); setImmediate(() => child.emit("exit", 0)); };
    setTimeout(() => server.listen(port, "127.0.0.1"), 300); // the sample takes a moment to start
    return child;
  };
  const s = await startSample({ port, mode: { FIXED: "1" }, env: {}, here, spawn, timeoutMs: 5000 });
  assert.ok(s);
  await s.stop();
  assert.equal(killed, true);
  const dead = (cmd, args, opts) => { const c = new EventEmitter(); c.kill = () => {}; setImmediate(() => c.emit("exit", 1)); return c; };
  assert.equal(await startSample({ port: await freePort(), mode: {}, env: {}, here, spawn: dead, timeoutMs: 5000 }), null);
});

const UV_ITEM = { name: "uv", version: "0.12.19", line: "Download uv 0.12.19 (MIT OR Apache-2.0, for Snare's Python engine, checksum checked) into /tools" };

test("a missing uv is offered as a pinned download in the same Changes list and the same question, then used", async () => {
  let have = false;
  const fetched = [];
  const tools = { plan: (names) => { assert.deepEqual(names, ["uv"]); return have ? [] : [UV_ITEM]; }, fetch: async (t) => { fetched.push(t.name); have = true; } };
  const spawnSync = (cmd) => (cmd === "uv" && !have ? { error: Object.assign(new Error("x"), { code: "ENOENT" }) } : { status: 0 });
  let seen;
  const check = async (args, opts) => { seen = opts.extra; return (await opts.extra.run()) ?? 0; };
  const lines = [], codes = [1, 0, 1];
  assert.equal(await runTry(["--yes"], { ...base, tools, spawnSync, check, attack: async () => codes.shift(), start: async () => sample(), out: (t) => lines.push(t) }), 0);
  assert.deepEqual(seen.changes, [UV_ITEM.line]);
  assert.deepEqual(fetched, ["uv"]);
  assert.doesNotMatch(lines.join("\n"), /brew install uv/);
});

test("when uv cannot be fetched (unsupported platform) or the person says no, the manual install lines are shown and nothing is attacked", async () => {
  const attack = () => assert.fail("no attack");
  const spawnSync = (cmd) => (cmd === "uv" ? { error: Object.assign(new Error("x"), { code: "ENOENT" }) } : { status: 0 });
  const lines = [];
  const tools = { plan: () => [UV_ITEM], fetch: () => assert.fail("declined") };
  assert.equal(await runTry([], { ...base, tools, spawnSync, attack, check: async () => 2, out: (t) => lines.push(t) }), 2);
  assert.match(lines.join("\n"), /docs\.astral\.sh\/uv/);
  lines.length = 0;
  assert.equal(await runTry([], { ...base, tools: { plan: () => [{ name: "uv", unsupported: true }], fetch: () => assert.fail("none") }, spawnSync, attack, check: () => assert.fail("no install"), out: (t) => lines.push(t) }), 2);
  assert.match(lines.join("\n"), /docs\.astral\.sh\/uv/);
});

test("the sample's engine is started with Snare's tool folder on PATH, so a fetched uv is found", async () => {
  const seen = [];
  const spawn = (cmd, args, opts) => { seen.push(opts.env.PATH); const c = new EventEmitter(); c.kill = () => {}; setImmediate(() => c.emit("exit", 1)); return c; };
  await startSample({ port: await freePort(), mode: {}, env: { SNARE_HOME: "/h", PATH: "/usr/bin" }, here, spawn, timeoutMs: 1000 });
  assert.match(seen[0], /^\/usr\/bin:.*snare-security.tools.bin$/);
});

const SCREEN = (word, reason) => `Snare attack on http://127.0.0.1:61110\n\nSnare verdict for this folder on http://127.0.0.1:61110   ${word}\n`
  + (reason ? `  Attackers blocked              FAIL         ${reason}\n  The fix did not break your app PASS         Account A's own pages still load (2 of 2).\n`
    : "  Attackers blocked              PASS         nothing leaked.\n  The fix did not break your app PASS         Account A's own pages still load.\n")
  + `\nFAIL        Pages reached by following links (no model)\n      long explanation\n\n1 proven finding. Exit code 1.\nReports: .snare/report/report.json, findings.sarif and summary.md.\n`;

function scripted(codes, screens) {
  let i = 0;
  return async (args, opts) => { opts.collect(screens[i].slice(0, 40)); opts.collect(screens[i].slice(40)); return codes[i++]; };
}

test("run 1 shows the attack screen as it comes (without the Reports line for a folder that is deleted); runs 2 and 3 are one line each", async () => {
  const lines = [];
  const attack = scripted([1, 0, 1], [SCREEN("HOLD", "Another account's data is readable by account B: /api/invoices/4821 (replayed, snare rerun f-9426aaa)."), SCREEN("CLEAR"),
    SCREEN("HOLD", "Account A's own invoice is refused: GET /api/invoices/4821 returned 403.")]);
  assert.equal(await runTry([], { ...base, attack, start: async () => sample(), out: (t) => lines.push(t) }), 0);
  const said = lines.join("\n");
  assert.match(said, /Snare verdict for this folder on http:\/\/127\.0\.0\.1:61110   HOLD/); // run 1 in full
  assert.match(said, /Attackers blocked +FAIL +Another account's data is readable/);
  assert.doesNotMatch(said, /Reports:/);
  assert.doesNotMatch(said, /Snare verdict for this folder on http:\/\/127\.0\.0\.1:61110   CLEAR/); // runs 2 and 3 are not shown in full
  assert.match(said, /Run 2 of 3  the correct fix +CLEAR +0\.0s\n/);
  assert.match(said, /Run 3 of 3  a fix that locks the owner out +HOLD +0\.0s +\(Account A's own invoice is refused: GET \/api\/invoices\/4821 returned 403\.\)/);
  assert.match(said, /All three runs behaved as expected/);
  assert.match(said, /Next: snare try --keep +keeps the sample running so you can attack it, fix it and rerun yourself\./);
  assert.doesNotMatch(said, /removed|[–—]/);
});

test("--verbose shows all three runs in full", async () => {
  const lines = [];
  const attack = scripted([1, 0, 1], [SCREEN("HOLD", "a."), SCREEN("CLEAR"), SCREEN("HOLD", "b.")]);
  await runTry(["--verbose"], { ...base, attack, start: async () => sample(), out: (t) => lines.push(t) });
  const said = lines.join("\n");
  for (const w of ["HOLD", "CLEAR", "HOLD"]) assert.match(said, new RegExp(`Snare verdict for this folder on .* +${w}`));
  assert.equal((said.match(/Snare verdict for this folder/g) ?? []).length, 3);
  assert.doesNotMatch(said, /Reports:/);
});

test("a run that is not what was expected says so on its line and the summary names it", async () => {
  const lines = [];
  const attack = scripted([1, 1, 1], [SCREEN("HOLD", "x."), SCREEN("HOLD", "still leaks."), SCREEN("HOLD", "y.")]);
  assert.equal(await runTry([], { ...base, attack, start: async () => sample(), out: (t) => lines.push(t) }), 1);
  assert.match(lines.join("\n"), /Run 2 of 3  the correct fix +HOLD +0\.0s +\(still leaks\.\) +expected CLEAR/);
});

/** A working folder for --keep, and the fakes it needs. */
function keepRig(over = {}) {
  const cwd = mkdtempSync(path.join(tmpdir(), "snare-keep-"));
  const started = [], stopped = [], watchers = [], lines = [];
  const start = async ({ port, mode, serverFile }) => { started.push({ port, mode, serverFile }); return { stop: async () => { stopped.push(port); } };
  };
  let release;
  const waitForStop = new Promise((r) => { release = r; });
  const watch = (file, cb) => { watchers.push({ file, cb }); return () => { watchers.at(-1).closed = true; }; };
  const opts = { ...base, cwd, start, waitForStop, watch, attack: () => assert.fail("--keep attacks nothing"), out: (t) => lines.push(t), ...over };
  return { cwd, started, stopped, watchers, lines, release, opts };
}

test("--keep copies the sample into ./snare-sample after the Changes list and a yes, serves it, and stops on Ctrl+C", async () => {
  const r = keepRig();
  const target = path.join(r.cwd, "snare-sample");
  let existedAtAsk;
  const ask = { confirm: async (q) => { existedAtAsk = existsSync(target); r.lines.push(`ASKED ${q}`); return true; } };
  const done = runTry(["--keep"], { ...r.opts, ask, isTTY: true });
  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.equal(existedAtAsk, false); // nothing is written before the yes
  assert.ok(existsSync(path.join(target, "server.py")) && existsSync(path.join(target, "attacks", "private-data.md")));
  assert.equal(r.started.length, 1);
  assert.equal(r.started[0].serverFile, path.join(target, "server.py"));
  assert.deepEqual(r.started[0].mode, {});
  const env = readFileSync(path.join(target, ".snare", "local.env"), "utf8");
  assert.match(env, new RegExp(`^SNARE_APP_URL=http://127\\.0\\.0\\.1:${r.started[0].port}$`, "m"));
  assert.match(env, /^SNARE_A_PASSWORD=ana-test-password$/m);
  assert.equal(statSync(path.join(target, ".snare", "local.env")).mode & 0o777, 0o600);
  assert.equal(readFileSync(path.join(target, ".snare", ".gitignore"), "utf8"), "*\n");
  const said = r.lines.join("\n");
  assert.match(said, /Changes:\n  - Copy the sample app into \.\/snare-sample/);
  assert.match(said, new RegExp(`The sample is running at http://127\\.0\\.0\\.1:${r.started[0].port} \\(Ctrl\\+C stops it\\)\\.`));
  assert.match(said, /In a second terminal:\n  cd snare-sample\n  snare attack +\(the address is remembered\)\n  open server\.py, find "FIXED", follow the comment, save\n  snare rerun <finding id> +\(it should say: no longer reproduces\)/);
  assert.doesNotMatch(said, /ana-test-password|ben-test-password|[–—]/);
  r.release();
  assert.equal(await done, 0);
  assert.deepEqual(r.stopped, [r.started[0].port]);
  assert.equal(r.watchers[0].closed, true);
});

test("--keep restarts the sample on the same address whenever server.py is saved", async () => {
  const r = keepRig();
  const done = runTry(["--keep", "--yes"], r.opts);
  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.equal(r.watchers.length, 1);
  assert.equal(r.watchers[0].file, path.join(r.cwd, "snare-sample", "server.py"));
  await r.watchers[0].cb();
  assert.equal(r.started.length, 2);
  assert.equal(r.started[1].port, r.started[0].port);
  assert.deepEqual(r.stopped, [r.started[0].port]);
  assert.match(r.lines.join("\n"), /server\.py changed, restarting the sample/);
  r.release();
  assert.equal(await done, 0);
  assert.equal(r.stopped.length, 2);
});

test("--keep refuses an existing, non-empty ./snare-sample before anything else, and says no when asked not to", async () => {
  const r = keepRig({ check: () => assert.fail("nothing is installed for a folder that is in the way") });
  mkdirSync(path.join(r.cwd, "snare-sample"));
  writeFileSync(path.join(r.cwd, "snare-sample", "mine.txt"), "mine");
  assert.equal(await runTry(["--keep", "--yes"], r.opts), 2);
  assert.match(r.lines.join("\n"), /\.\/snare-sample already exists and is not empty/);
  assert.deepEqual(readdirSync(path.join(r.cwd, "snare-sample")), ["mine.txt"]);
  const q = keepRig();
  assert.equal(await runTry(["--keep"], { ...q.opts, ask: { confirm: async () => false }, isTTY: true }), 0);
  assert.equal(existsSync(path.join(q.cwd, "snare-sample")), false);
  assert.equal(q.started.length, 0);
  const empty = keepRig();
  mkdirSync(path.join(empty.cwd, "snare-sample")); // an empty folder is fine
  empty.release();
  assert.equal(await runTry(["--keep", "--yes"], empty.opts), 0);
  assert.ok(existsSync(path.join(empty.cwd, "snare-sample", "server.py")));
});

test("--keep without a terminal and without --yes stops and names --yes; a sample that will not start exits 2", async () => {
  const r = keepRig();
  assert.equal(await runTry(["--keep"], { ...r.opts, isTTY: false }), 2);
  assert.match(r.lines.join("\n"), /snare try --keep --yes/);
  assert.equal(existsSync(path.join(r.cwd, "snare-sample")), false);
  const bad = keepRig({ start: async () => null });
  assert.equal(await runTry(["--keep", "--yes"], bad.opts), 2);
});

const TRAP_PLAN = { schema: "snare-traps-plan-1", traps: [
  { id: "route-a", type: "decoy_route", path: "/api/internal/export" },
  { id: "doc-config", type: "decoy_document", path: "/api/internal/config" },
  { id: "cred-key", type: "honey_credential" } ] };

function fakeTrapsEngine({ verify = "PASS  route-a\nPASS  doc-config\nNOT CHECKED  cred-login  (no sign-in route)\n", codes = {} } = {}) {
  const calls = [];
  const attack = async (args, opts) => {
    calls.push({ verb: args[0], args, command: opts.command, env: opts.env, cwd: opts.cwd, hasSpec: existsSync(path.join(opts.cwd, "openapi.json")) });
    const dir = args[args.indexOf("--dir") + 1];
    if (args[0] === "install") {
      writeFileSync(path.join(dir, "snare-traps.plan.json"), JSON.stringify(TRAP_PLAN));
      writeFileSync(path.join(dir, "snare_traps.py"), "# Snare traps runtime\n");
      writeFileSync(path.join(dir, "snare.traps.toml"), "# plan\n");
    }
    if (args[0] === "verify") opts.collect(verify);
    return codes[args[0]] ?? 0;
  };
  return { attack, calls };
}

function fakeHttp({ trips = true } = {}) {
  const evs = [];
  return { events: async () => [...evs], request: async ({ path: p }) => {
    if (trips) evs.push({ finding_info: { uid: `u${evs.length}` }, message: "decoy document fetched", unmapped: { snare: { level: "bait", trap_id: "doc-config" } },
      http_request: { url: { path: p } }, src_endpoint: { ip: "127.0.0.1" } });
    return { status: 200, body: "" };
  } };
}

test("try --traps: plans, installs and wires traps into a temporary sample copy, verifies them, trips one decoy and says what happened", async () => {
  const { attack, calls } = fakeTrapsEngine();
  const starts = [];
  const start = async (o) => { starts.push({ ...o, text: readFileSync(o.serverFile, "utf8") }); return sample(); };
  const lines = [];
  const secret = "s".repeat(64);
  const code = await runTry(["--traps"], { ...base, check: () => assert.fail("no browser engine for traps"), attack, start, http: fakeHttp(),
    makeSecret: () => secret, out: (t) => lines.push(t) });
  assert.equal(code, 0, lines.join("\n"));
  assert.deepEqual(calls.map((c) => c.verb), ["plan", "install", "verify"]);
  assert.ok(calls.every((c) => c.command === "traps"));
  assert.ok(calls[0].hasSpec, "the sample's routes are beside the plan");
  assert.deepEqual(calls[1].args.slice(0, 3), ["install", "--framework", "python-http"]);
  assert.ok(calls[2].args.includes("--no-attack") && calls[2].env.SNARE_REQUEST_WRITES === "yes", "writes on only for the temporary copy");
  assert.equal(starts.length, 1);
  assert.equal(starts[0].mode.SNARE_TRAPS_SINK, "memory");
  assert.equal(starts[0].mode.SNARE_TRAPS_SECRET, secret);
  assert.equal(calls[2].env.SNARE_TRAPS_EVENTS_TOKEN, eventsToken(secret), "verify gets only the token");
  assert.equal(calls[2].env.SNARE_TRAPS_SECRET, undefined, "verify never gets the secret");
  assert.match(starts[0].text, /_snare_gate/);
  assert.equal(existsSync(calls[0].cwd), false, "the temporary copy is gone");
  const said = lines.join("\n");
  assert.match(said, /ALERT  bait  decoy document fetched: \/api\/internal\/config/);
  assert.match(said, /PASS  doc-config/);
  assert.match(said, /What happened:/);
  assert.doesNotMatch(said, new RegExp(secret));
  assert.doesNotMatch(said, /[–—]|\bsafe\b|\bsecure\b|guarantee|100%|\blegal\b|canary/i);
});

test("try --traps: no alert from the decoy, or a failed check, exits 1 and says so", async () => {
  let lines = [];
  assert.equal(await runTry(["--traps"], { ...base, attack: fakeTrapsEngine().attack, start: async () => sample(), http: fakeHttp({ trips: false }),
    out: (t) => lines.push(t) }), 1);
  assert.match(lines.join("\n"), /no alert from the decoy/);
  lines = [];
  assert.equal(await runTry(["--traps"], { ...base, attack: fakeTrapsEngine({ verify: "FAIL  doc-config  (answered 404)\n", codes: { verify: 1 } }).attack,
    start: async () => sample(), http: fakeHttp(), out: (t) => lines.push(t) }), 1);
  assert.match(lines.join("\n"), /1 failed/);
});

test("try --traps: a plan that fails stops with exit 2 before the sample starts, and leaves no temporary folder", async () => {
  const { attack, calls } = fakeTrapsEngine({ codes: { plan: 2 } });
  const lines = [];
  assert.equal(await runTry(["--traps"], { ...base, attack, start: () => assert.fail("never started"), http: fakeHttp(), out: (t) => lines.push(t) }), 2);
  assert.match(lines.join("\n"), /snare traps plan did not finish \(exit 2\)/);
  assert.equal(existsSync(calls[0].cwd), false);
});

test("try --traps --keep: copies the wired sample and its traps after the yes, runs it with the stdout sink shown, and says how to verify", async () => {
  const cwd = mkdtempSync(path.join(tmpdir(), "snare-keep-traps-"));
  const { attack } = fakeTrapsEngine();
  const starts = [];
  const lines = [];
  const secret = "k".repeat(64);
  const code = await runTry(["--traps", "--keep", "--yes"], { ...base, cwd, attack, http: fakeHttp(), makeSecret: () => secret, start: async (o) => { starts.push(o); return sample(); },
    watch: () => () => {}, waitForStop: Promise.resolve(), out: (t) => lines.push(t) });
  assert.equal(code, 0, lines.join("\n"));
  const target = path.join(cwd, "snare-sample");
  for (const f of ["server.py", "snare_traps.py", "snare-traps.plan.json", "snare.traps.toml"]) assert.ok(existsSync(path.join(target, f)), f);
  assert.match(readFileSync(path.join(target, "server.py"), "utf8"), /_snare_gate/);
  assert.equal(starts[0].show, true);
  assert.equal(starts[0].mode.SNARE_TRAPS_SINK, "memory");
  assert.match(lines.join("\n"), /snare traps verify --no-attack/);
  assert.ok(lines.join("\n").includes(`export SNARE_TRAPS_EVENTS_TOKEN=${eventsToken(secret)}`), "the token is printed");
  assert.ok(!lines.join("\n").includes(secret) && !/export SNARE_TRAPS_SECRET/.test(lines.join("\n")), "the secret never is");
  assert.doesNotMatch(lines.join("\n"), /[–—]|\bsafe\b|\bsecure\b|guarantee|100%|\blegal\b|canary/i);
  assert.match(lines.join("\n"), /curl --noproxy '\*' --max-redirs 0 http:\/\/127\.0\.0\.1:\d+\/api\/internal\/config/);
  assert.doesNotMatch(readFileSync(path.join(target, ".snare", "local.env"), "utf8"), /SNARE_TRAPS_SECRET|SNARE_REQUEST_WRITES/);
});

test("try --traps: a signal during sample start stops the process and removes the temporary folder", async () => {
  const { attack, calls } = fakeTrapsEngine();
  let fire, stopped = 0, release;
  const signals = { on: (fn) => { fire = fn; return () => {}; } };
  const start = (o) => new Promise((res) => { o.track({ stop: async () => { stopped++; } }); release = () => res(null); });
  const run = runTry(["--traps"], { ...base, attack, start, signals, http: fakeHttp() });
  while (!release) await new Promise((r) => setTimeout(r, 5));
  await fire();
  assert.equal(stopped, 1);
  assert.equal(existsSync(calls[0].cwd), false);
  release();
  await run;
});

test("try --traps: a missing uv is offered in a Changes list, and nothing is fetched on a no", async () => {
  const spawnSync = (cmd) => (cmd === "uv" ? { error: Object.assign(new Error("x"), { code: "ENOENT" }) } : { status: 0 });
  const item = { name: "uv", version: "1", line: "Download uv 1 (checksum checked)" };
  const lines = [];
  const fetched = [];
  const tools = { plan: () => [item], fetch: async (t) => { fetched.push(t.name); } };
  const { attack } = fakeTrapsEngine();
  assert.equal(await runTry(["--traps"], { ...base, spawnSync, tools, attack, start: async () => sample(), http: fakeHttp(), ask: { confirm: async () => false }, out: (t) => lines.push(t) }), 0);
  assert.match(lines.join("\n"), /Changes:\n  - Download uv 1/);
  assert.deepEqual(fetched, []);
  lines.length = 0;
  assert.equal(await runTry(["--traps", "--yes"], { ...base, spawnSync: (c) => (c === "uv" && !fetched.length ? spawnSync(c) : { status: 0 }), tools, attack, start: async () => sample(), http: fakeHttp(), out: (t) => lines.push(t) }), 0, lines.join("\n"));
  assert.deepEqual(fetched, ["uv"]);
});
