import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { ASK, HAND_OFF, LOG_HINT, isWired, originProblem, parseProtect, runProtect, yesCommand } from "./protect.mjs";

const ROUTES = [{ method: "GET", path: "/api/invoices/:id", file: "server.js", line: 1 }];

function deps(over = {}) {
  const dir = over.dir ?? mkdtempSync(path.join(tmpdir(), "snare-protect-"));
  const calls = [];
  const order = [];
  return {
    calls, order, dir,
    d: {
      dir, env: {}, isTTY: false,
      inventory: async () => { order.push("map"); return { routes: ROUTES }; },
      detect: async () => ({ found: [] }),
      wired: () => false,
      runAttack: async (argv, o) => {
        calls.push([argv, o.command]);
        order.push(o.command === "traps" ? `traps ${argv[0]}` : o.command);
        if (o.command === "traps" && argv[0] === "plan") o.collect("route-env-bak  decoy_route  probe  /.env.bak\ncb-internal: left out, needs your public address (snare protect --origin https://...)\nWrote snare.traps.toml (16 traps).\n");
        if (o.command === "traps" && argv[0] === "install") o.collect("Wrote: snare-traps/snare-traps.mjs\n\nFramework: express. app.use(traps.express());\n");
        return 0;
      },
      drill: async (args) => { order.push("drill"); calls.push([args, "drill"]); return { code: 0, text: "PASS  route-env-bak" }; },
      ...over,
    },
  };
}

test("no terminal and no --yes: map and weak points run, nothing is planned, the command with --yes is printed", async () => {
  const { d, calls, dir } = deps();
  const r = await runProtect(["--origin", "https://app.example.com"], d);
  assert.equal(r.code, 0);
  assert.ok(existsSync(path.join(dir, ".snare", "map.json")));
  assert.ok(existsSync(path.join(dir, ".snare", "weak-points.md")));
  assert.deepEqual(calls.filter(([, c]) => c === "traps"), []);
  assert.equal(existsSync(path.join(dir, "snare.traps.toml")), false);
  assert.ok(r.text.includes(ASK));
  assert.ok(r.text.includes("snare protect --origin https://app.example.com --yes"));
});

test("with --yes the steps run in order and the plan and install argv are exact", async () => {
  const { d, calls, order, dir } = deps();
  const r = await runProtect(["--yes", "--origin", "https://app.example.com", "--near", "billing", "--add", "ci_canary,decoy_admin"], d);
  assert.equal(r.code, 0);
  assert.deepEqual(order, ["map", "traps plan", "traps install"]);
  const traps = calls.filter(([, c]) => c === "traps").map(([a]) => a);
  assert.deepEqual(traps, [["plan", "--dir", dir, "--origin", "https://app.example.com", "--near", "billing", "--add", "ci_canary,decoy_admin"], ["install", "--dir", dir]]);
  assert.match(r.text, /app\.use\(traps\.express\(\)\);/);
  assert.ok(r.text.includes(HAND_OFF));
  assert.ok(r.text.includes(LOG_HINT));
  assert.match(r.text, /Left out or kept as it was:\n\s+cb-internal: left out, needs your public address/);
  assert.match(r.text, /4 {2}Drill\n {3}Not yet: the traps runtime is not wired/);
});

test("the drill runs only when the app already loads the runtime, and not with --no-drill", async () => {
  const a = deps({ wired: () => true });
  const r = await runProtect(["--yes", "--start", "npm run dev"], a.d);
  assert.deepEqual(a.order.at(-1), "drill");
  assert.deepEqual(a.calls.at(-1), [["--start", "npm run dev", "--dir", a.dir], "drill"]);
  assert.match(r.text, /PASS {2}route-env-bak/);
  const b = deps({ wired: () => true });
  await runProtect(["--yes", "--no-drill"], b.d);
  assert.ok(!b.order.includes("drill"));
  const c = deps({ wired: () => true, drill: async () => ({ code: 2, text: "FAIL  x" }) });
  assert.equal((await runProtect(["--yes"], c.d)).code, 2);
});

test("in a terminal the person is asked, and a no writes nothing", async () => {
  const { d, calls } = deps({ isTTY: true, ask: { confirm: async (m) => { assert.equal(m, ASK); return false; } } });
  const r = await runProtect([], d);
  assert.equal(r.code, 0);
  assert.deepEqual(calls.filter(([, c]) => c === "traps"), []);
  assert.match(r.text, /Not planned; nothing was written/);
});

test("options are checked before anything runs", async () => {
  assert.match(parseProtect(["--origin", "http://app.example.com"]).error, /https/);
  assert.match(parseProtect(["--add", "honeypot"]).error, /not a kind/);
  assert.match(parseProtect(["--near", "$(rm -rf /)"]).error, /plain words/);
  assert.match(parseProtect(["--bogus"]).error, /Unknown option/);
  const { d, calls } = deps();
  assert.equal((await runProtect(["--origin", "https://127.0.0.1"], d)).code, 2);
  assert.deepEqual(calls, []);
});

test("the origin rule mirrors the engine's", () => {
  const vectors = [["https://app.example.com", true], ["https://app.example.com/", true], ["http://app.example.com", false], ["https://127.0.0.1", false],
    ["https://localhost", false], ["https://[::1]", false], ["https://a.example.com/x", false], ["https://u:p@a.example.com", false],
    ["https://a.example.com:8443", false], ["https://a.example.com?x=1", false], ["https://a.example.com:443", true]];
  for (const [url, ok] of vectors) assert.equal(originProblem(url) === null, ok, url);
});

test("isWired finds the runtime loaded by an app file, not Snare's own files", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "snare-wired-"));
  writeFileSync(path.join(dir, "snare-traps.mjs"), "createTraps");
  writeFileSync(path.join(dir, "server.js"), "app.get('/', h)\n");
  assert.equal(isWired(dir, { files: ["snare-traps.mjs", "server.js"] }), false);
  writeFileSync(path.join(dir, "server.js"), 'import { loadTraps } from "./snare-traps/snare-traps.mjs";\n');
  assert.equal(isWired(dir, { files: ["snare-traps.mjs", "server.js"] }), true);
  assert.equal(readFileSync(path.join(dir, "server.js"), "utf8").includes("loadTraps"), true);
  assert.equal(yesCommand(["--near", "billing api"]), 'snare protect --near "billing api" --yes');
});
