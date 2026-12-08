import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { NO_APP, NO_DEEP, runScan } from "./scan.mjs";

function repo() {
  const dir = mkdtempSync(path.join(tmpdir(), "snare-scan-"));
  mkdirSync(path.join(dir, ".snare"));
  const map = { schema: "snare-map-1", app: "x", framework: null, routes: [], areas: { admin: [], internal: [], exports: [], sign_in: null },
    files: { env: [".env"], config: [], keys: [] }, ci: [], agents: [], running: null };
  writeFileSync(path.join(dir, ".snare", "map.json"), JSON.stringify(map));
  return { dir, map };
}
const noEnv = {};

test("the app checks run Snare's no-model lanes with the exact argv", async () => {
  const { dir } = repo();
  const calls = [];
  const r = await runScan(["--url", "http://localhost:3000"], { dir, env: noEnv, runAttack: async (argv, o) => { calls.push([argv, o.command]); return 0; } });
  assert.deepEqual(calls, [[["weak points", "--yes", "--max-model-calls", "0", "--no-attacker", "--url", "http://localhost:3000"], "check"]]);
  assert.equal(r.code, 2); // the tracked .env
  assert.match(r.text, /App checks against http:\/\/localhost:3000: clear/);
});

test("SNARE_APP_URL or a running drill sandbox gives the address too", async () => {
  const { dir } = repo();
  const seen = [];
  const fake = async (argv) => { seen.push(argv.at(-1)); return 0; };
  await runScan([], { dir, env: { SNARE_APP_URL: "http://127.0.0.1:4000" }, runAttack: fake });
  await runScan([], { dir, env: noEnv, sandboxUrl: "http://127.0.0.1:5555", runAttack: fake });
  assert.deepEqual(seen, ["http://127.0.0.1:4000", "http://127.0.0.1:5555"]);
});

test("no address: the app checks are NOT CHECKED and nothing is sent", async () => {
  const { dir } = repo();
  let called = false;
  const r = await runScan([], { dir, env: noEnv, runAttack: async () => { called = true; return 0; } });
  assert.equal(called, false);
  assert.ok(r.text.includes(NO_APP));
  const md = readFileSync(path.join(dir, ".snare", "weak-points.md"), "utf8");
  assert.match(md, /# Weak points/);
  assert.ok(md.includes(NO_APP));
});

test("an item open last run and gone now is marked fixed; exit 0 when nothing is open", async () => {
  const { dir, map } = repo();
  const first = await runScan([], { dir, env: noEnv, runAttack: async () => 0 });
  assert.equal(first.code, 2);
  writeFileSync(path.join(dir, ".snare", "map.json"), JSON.stringify({ ...map, files: { env: [], config: [], keys: [] } }));
  const second = await runScan(["--json"], { dir, env: noEnv, runAttack: async () => 0 });
  assert.equal(second.code, 0);
  const j = JSON.parse(readFileSync(path.join(dir, ".snare", "weak-points.json"), "utf8"));
  assert.equal(j.schema, "snare-weak-points-1");
  assert.deepEqual(j.items.map((i) => [i.check, i.status]), [["tracked-env-file", "fixed"]]);
  assert.equal(JSON.parse(second.text).items[0].status, "fixed");
  const third = await runScan([], { dir, env: noEnv, runAttack: async () => 0 });
  assert.equal(third.result.items.length, 0, "a fixed item is reported once");
});

test("a HOLD from the app checks counts as open", async () => {
  const { dir, map } = repo();
  writeFileSync(path.join(dir, ".snare", "map.json"), JSON.stringify({ ...map, files: { env: [], config: [], keys: [] } }));
  assert.equal((await runScan(["--url", "http://localhost:3000"], { dir, env: noEnv, runAttack: async () => 1 })).code, 2);
  assert.equal((await runScan(["--url", "http://localhost:3000"], { dir, env: noEnv, runAttack: async () => 2 })).code, 1);
});

test("--deep hands over to the deep-scan command; an engine without it gives exit 3 and one line", async () => {
  const { dir } = repo();
  const calls = [];
  const r = await runScan(["--deep", "--mode", "quick", "--url", "http://localhost:3000"], { dir, env: noEnv, errWrite: () => {},
    runAttack: async (argv, o) => { calls.push([argv, o.command]); o.collect("usage: local.py [-h] {attack,check}\nlocal.py: error: argument command: invalid choice: 'deep-scan' (choose from 'attack', 'check')\n"); return 2; } });
  assert.deepEqual(calls, [[["--mode", "quick", "--url", "http://localhost:3000"], "deep-scan"]]);
  assert.equal(r.code, 3);
  assert.equal(r.text, NO_DEEP);
  const passed = await runScan(["--deep"], { dir, env: noEnv, errWrite: () => {}, runAttack: async (argv) => { calls.push(argv); return 0; } });
  assert.equal(passed.code, 0);
  assert.deepEqual(calls.at(-1), ["--mode", "quick"]);
  rmSync(dir, { recursive: true, force: true });
});

test("bad options are refused", async () => {
  const { dir } = repo();
  assert.equal((await runScan(["--nope"], { dir, env: noEnv, runAttack: async () => 0 })).code, 2);
  assert.equal((await runScan(["--deep", "--mode", "wild"], { dir, env: noEnv, runAttack: async () => 0 })).code, 2);
  assert.equal((await runScan(["--help"], { dir, env: noEnv, runAttack: async () => 0 })).code, 0);
});
