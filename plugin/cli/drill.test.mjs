import assert from "node:assert/strict";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { runAttack } from "./attack.mjs";
import { NOT_WIRED, runDrill, runtimeLine, sinkResults, verifyResults } from "./drill.mjs";
import * as realSandbox from "./sandbox.mjs";
import { wireSample } from "./try-traps.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const SAMPLE = path.resolve(here, "..", "..", "examples", "invoices-app");

const PLAN = { schema: "snare-traps-plan-2", traps: [
  { id: "route-env-bak", type: "decoy_route", path: "/.env.bak" },
  { id: "cred-key", type: "honey_credential", kind: "api_key" },
  { id: "admin-legacy", type: "decoy_admin", path: "/admin/legacy" },
  { id: "crumb-config", type: "breadcrumb", target: "doc-config" },
] };

function fakeRepo() {
  const dir = mkdtempSync(path.join(tmpdir(), "snare-drill-"));
  const copy = path.join(dir, ".snare", "sandbox", "x");
  mkdirSync(path.join(copy, "snare-traps"), { recursive: true });
  writeFileSync(path.join(copy, "snare-traps", "snare-traps.plan.json"), JSON.stringify(PLAN));
  return { dir, copyPath: copy };
}

function fakeSandbox(copyPath, { output = '{"snare_traps": "on", "traps": 3, "sinks": ["stdout", "memory", "log"]}', url = "http://127.0.0.1:5555", seen = {} } = {}) {
  return {
    makeCopy: (dir) => ({ path: copyPath, root: dir, run: "x", method: "copy", snapshot: "s".repeat(64) }),
    startCopy: async (copy, o) => { seen.start = o; return url ? { url, stop: async () => { seen.stopped = true; }, output: () => output } : { url: null, error: "the app exited before it answered", tail: "boom", stop: async () => {} }; },
    removeCopy: () => { seen.removed = true; },
  };
}

const VERIFY_ALL = "PASS  route-env-bak\nPASS  cred-key\nPASS  admin-legacy\n";

function writeLog(copyPath, ids) {
  mkdirSync(path.join(copyPath, ".snare"), { recursive: true });
  writeFileSync(path.join(copyPath, ".snare", "alerts.jsonl"), ids.map((id) => JSON.stringify({ unmapped: { snare: { trap_id: id, level: "probe" } }, http_request: { url: { path: "/x" } } })).join("\n") + "\n");
}

test("every trap passes: exit 0, the JSON is written, the copy is stopped and removed", async () => {
  const { dir, copyPath } = fakeRepo();
  writeLog(copyPath, ["route-env-bak", "cred-key", "admin-legacy"]);
  const seen = {};
  const calls = [];
  const r = await runDrill([], { dir, env: {}, sandbox: fakeSandbox(copyPath, { seen }), secret: () => "a".repeat(64),
    runAttack: async (argv, o) => { calls.push([argv, o.command, o.env.SNARE_TRAPS_EVENTS_TOKEN]); o.collect(VERIFY_ALL); return 0; } });
  assert.equal(r.code, 0, r.text);
  assert.deepEqual(calls[0][0], ["verify", "--url", "http://127.0.0.1:5555", "--no-attack", "--dir", copyPath]);
  assert.equal(calls[0][1], "traps");
  assert.match(calls[0][2], /^[0-9a-f]{32}$/);
  const j = JSON.parse(readFileSync(path.join(dir, ".snare", "drill.json"), "utf8"));
  assert.equal(j.schema, "snare-drill-1");
  assert.equal(j.snapshot, "s".repeat(64));
  assert.deepEqual(j.traps.map((t) => [t.id, t.result]), [["route-env-bak", "PASS"], ["cred-key", "PASS"], ["admin-legacy", "PASS"]]);
  assert.deepEqual(j.channels, { memory: "PASS", log: "PASS", webhook: "NOT SET", splunk: "NOT SET" });
  assert.equal(seen.stopped, true);
  assert.equal(seen.removed, true);
  assert.equal(seen.start.env.SNARE_TRAPS_SINK, "memory");
  assert.equal(seen.start.env.SNARE_TRAPS_LOG, path.join(copyPath, ".snare", "alerts.jsonl"));
  assert.equal(seen.start.env.SNARE_TRAPS_SECRET, "a".repeat(64));
  assert.deepEqual(j.events[0], { unmapped: { snare: { trap_id: "route-env-bak", level: "probe" } }, http_request: { url: { path: "/x" } } });
});

test("drill events keep the alert-log line shape with visitor text cleaned", async () => {
  const { scrubEvent } = await import("./drill.mjs");
  const e = scrubEvent({ class_uid: 2004, time: 1, message: "hi\u001b[31m\nthere", src_endpoint: { ip: null }, unmapped: { snare: { tags: ["a\u0000b"] } } });
  assert.deepEqual(e, { class_uid: 2004, time: 1, message: "hi[31mthere", src_endpoint: { ip: null }, unmapped: { snare: { tags: ["ab"] } } });
});

test("one FAIL gives exit 2; a kind verify cannot check yet is NOT CHECKED", async () => {
  const { dir, copyPath } = fakeRepo();
  const r = await runDrill([], { dir, env: {}, sandbox: fakeSandbox(copyPath, { output: '{"snare_traps":"on","sinks":["stdout","memory"]}' }),
    runAttack: async (argv, o) => { o.collect("PASS  route-env-bak\nFAIL  cred-key  (no alert)\n"); return 1; } });
  assert.equal(r.code, 2);
  assert.deepEqual(r.result.traps.map((t) => [t.id, t.result]), [["route-env-bak", "PASS"], ["cred-key", "FAIL"], ["admin-legacy", "NOT CHECKED"]]);
  assert.match(r.result.traps[2].reason, /no check for a decoy_admin yet/);
  assert.equal(r.result.channels.log, "NOT CHECKED: this runtime has no alert log");
});

test("no runtime line: every trap NOT CHECKED with the wiring reason, exit 2, nothing sent", async () => {
  const { dir, copyPath } = fakeRepo();
  let sent = false;
  const r = await runDrill([], { dir, env: {}, sandbox: fakeSandbox(copyPath, { output: "Listening on 5555\n" }), runAttack: async () => { sent = true; return 0; } });
  assert.equal(r.code, 2);
  assert.equal(sent, false);
  assert.ok(r.result.traps.every((t) => t.result === "NOT CHECKED" && t.reason === NOT_WIRED));
  assert.match(r.text, /apply the wiring/);
});

test("--sinks with no terminal and no --yes refuses before anything starts", async () => {
  const { dir, copyPath } = fakeRepo();
  const seen = {};
  const r = await runDrill(["--sinks"], { dir, env: {}, isTTY: false, sandbox: fakeSandbox(copyPath, { seen }), runAttack: async () => 0 });
  assert.equal(r.code, 2);
  assert.match(r.text, /--yes/);
  assert.equal(seen.start, undefined);
});

test("--sinks --yes runs test-alert in the person's env; set sinks without --sinks are NOT SENT", async () => {
  const { dir, copyPath } = fakeRepo();
  writeLog(copyPath, ["route-env-bak", "cred-key", "admin-legacy"]);
  const env = { SNARE_TRAPS_WEBHOOK: "https://hooks.example.com/x" };
  const quiet = await runDrill([], { dir, env, sandbox: fakeSandbox(copyPath), runAttack: async (a, o) => { o.collect(VERIFY_ALL); return 0; } });
  assert.equal(quiet.result.channels.webhook, "NOT SENT (add --sinks)");
  assert.equal(quiet.result.channels.splunk, "NOT SET");
  writeLog(copyPath, ["route-env-bak", "cred-key", "admin-legacy"]);
  const calls = [];
  const loud = await runDrill(["--sinks", "--yes"], { dir, env, sandbox: fakeSandbox(copyPath),
    runAttack: async (a, o) => { calls.push([a[0], o.env]); o.collect(a[0] === "verify" ? VERIFY_ALL : '{"snare_traps":"test_alert"}\n'); return 0; } });
  assert.equal(calls[1][0], "test-alert");
  assert.equal(calls[1][1], env);
  assert.equal(loud.result.channels.webhook, "PASS");
  assert.deepEqual(sinkResults('{"snare_traps":"sink_failed","sink":"webhook"}', 0, env), { webhook: "FAIL", splunk: "NOT SET" });
});

test("outbound sink variables never reach the copy", async () => {
  const { dir, copyPath } = fakeRepo();
  const seen = {};
  await runDrill([], { dir, env: { SNARE_TRAPS_WEBHOOK: "https://hooks.example.com/x" }, sandbox: fakeSandbox(copyPath, { seen }), runAttack: async (a, o) => { o.collect(VERIFY_ALL); return 0; } });
  for (const k of ["SNARE_TRAPS_WEBHOOK", "SNARE_TRAPS_SPLUNK_URL", "SNARE_TRAPS_SPLUNK_TOKEN"]) assert.ok(seen.start.drop.includes(k), k);
  assert.equal(seen.start.env.SNARE_TRAPS_WEBHOOK, undefined);
  const env = realSandbox.copyEnv({ PATH: "/bin" }, { SNARE_TRAPS_WEBHOOK: "https://x" }, seen.start.env, 1, seen.start.drop);
  assert.equal(env.SNARE_TRAPS_WEBHOOK, undefined);
});

test("a copy that does not start is exit 1 with its masked tail", async () => {
  const { dir, copyPath } = fakeRepo();
  const r = await runDrill([], { dir, env: {}, sandbox: fakeSandbox(copyPath, { url: null }), runAttack: async () => 0 });
  assert.equal(r.code, 1);
  assert.match(r.text, /did not start: the app exited before it answered/);
  assert.match(r.text, /boom/);
});

test("parsers: the runtime line and verify lines", () => {
  assert.deepEqual(runtimeLine('noise\n{"snare_traps": "on", "sinks": ["memory"]}\n'), { snare_traps: "on", sinks: ["memory"] });
  assert.equal(runtimeLine('{"snare_traps":"warning"}'), null);
  assert.deepEqual(verifyResults("PASS  a\nNOT CHECKED  b  (writes off)\nother\n"), { a: { result: "PASS", reason: "" }, b: { result: "NOT CHECKED", reason: "writes off" } });
});

test("a real drill on Snare's own sample, wired the way snare try --traps wires it: every planned trap passes (the honey login aside: the sample has no sign-in route)", { timeout: 300_000 }, async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "snare-drill-real-"));
  copyFileSync(path.join(SAMPLE, "server.py"), path.join(dir, "server.py"));
  copyFileSync(path.join(SAMPLE, "openapi.json"), path.join(dir, "openapi.json"));
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith("SNARE_")));
  for (const verb of [["plan"], ["install", "--framework", "python-http"]]) {
    let text = "";
    const code = await runAttack([...verb, "--dir", dir], { cwd: dir, env, command: "traps", collect: (t) => { text += t; } });
    assert.equal(code, 0, text);
  }
  writeFileSync(path.join(dir, "server.py"), wireSample(readFileSync(path.join(dir, "server.py"), "utf8")));
  const r = await runDrill([], { dir, env, sandbox: realSandbox, startTimeoutMs: 60_000,
    runAttack: (args, o) => runAttack(args, { ...o, errWrite: () => {} }) });
  assert.equal(r.code, 0, r.text);
  // The sample's routes come from its openapi.json, which has no sign-in POST, so the honey login has nowhere to be presented.
  const notPass = r.result.traps.filter((t) => t.result !== "PASS" && !(t.id === "cred-login" && /no sign-in route/.test(t.reason)));
  assert.deepEqual(notPass, [], r.text);
  assert.ok(r.result.traps.length >= 10);
  assert.equal(r.result.channels.memory, "PASS");
  assert.equal(existsSync(path.join(dir, ".snare", "sandbox")) && realSandbox.listCopies(dir).length, 0);
});
