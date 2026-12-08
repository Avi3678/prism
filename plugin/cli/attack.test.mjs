import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { spawn as nodeSpawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { ATTACK_USAGE, CHECK_USAGE, EXPLOIT_USAGE, RECHECK_USAGE, NEWER_SNARE, REPORT_USAGE, CROWD_USAGE, RERUN_USAGE, RACE_USAGE, asksForHelp, isLoopbackUrl, attackArgv, engineArgv, hasAccounts, runAttack, scannerDir } from "./attack.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));

function fakeScanner() {
  const dir = mkdtempSync(path.join(tmpdir(), "snare-scanner-"));
  writeFileSync(path.join(dir, "pyproject.toml"), "[project]\nname = \"x\"\n");
  return dir;
}

function fakeSpawn(calls, finish) {
  return (cmd, argv, opts) => {
    calls.push({ cmd, argv, opts });
    const child = new EventEmitter();
    setImmediate(() => finish(child));
    return child;
  };
}

test("it starts the engine with uv, passes the arguments through and returns the engine's exit code", async () => {
  const calls = [], scanner = fakeScanner();
  const env = { SNARE_SCANNER_DIR: scanner, SNARE_A_PASSWORD: "pw-aaaaaa" };
  const code = await runAttack(["--url", "http://localhost:3000"], { skipPreflight: true, cwd: "/repo", env, spawn: fakeSpawn(calls, (c) => c.emit("exit", 1, null)) });
  assert.equal(code, 1);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].cmd, "uv");
  assert.deepEqual(calls[0].argv, ["run", "--frozen", "--quiet", "--project", scanner, "python", "-P", "-m", "snare_scanner.local", "attack", "--url", "http://localhost:3000"]);
  assert.equal(calls[0].opts.cwd, "/repo");
  assert.equal(calls[0].opts.stdio, "inherit");
  assert.equal(calls[0].opts.env.SNARE_A_PASSWORD, "pw-aaaaaa"); // secrets reach the engine only through its environment
  assert.equal(calls[0].opts.env.UV_NO_PROGRESS, "1");
  assert.ok(!calls[0].argv.join(" ").includes("pw-aaaaaa"));
});

test("the engine is found next to this file unless SNARE_SCANNER_DIR says otherwise", () => {
  assert.equal(scannerDir({}, here), path.resolve(here, "..", "..", "scanner"));
  assert.equal(scannerDir({ SNARE_SCANNER_DIR: "/opt/snare/scanner" }, here), "/opt/snare/scanner");
  assert.deepEqual(attackArgv([], "/s").slice(0, 5), ["run", "--frozen", "--quiet", "--project", "/s"]);
});

test("a missing engine folder or a missing uv is one plain line and exit code 2", async () => {
  const logs = [];
  const missing = path.join(tmpdir(), "no-such-snare-scanner");
  assert.equal(await runAttack(["--url", "http://localhost:3000"], { skipPreflight: true, cwd: "/", env: { SNARE_SCANNER_DIR: missing }, log: (t) => logs.push(t) }), 2);
  assert.match(logs[0], /engine was not found/);
  const err = Object.assign(new Error("spawn uv ENOENT"), { code: "ENOENT" });
  const code = await runAttack([], { skipPreflight: true, cwd: "/", env: { SNARE_SCANNER_DIR: fakeScanner() }, log: (t) => logs.push(t), spawn: fakeSpawn([], (c) => c.emit("error", err)) });
  assert.equal(code, 2);
  assert.match(logs[1], /needs uv/);
});

test("a stop by Ctrl+C is exit code 130 and help needs no engine", async () => {
  const code = await runAttack([], { skipPreflight: true, cwd: "/", env: { SNARE_SCANNER_DIR: fakeScanner() }, spawn: fakeSpawn([], (c) => c.emit("exit", null, "SIGINT")) });
  assert.equal(code, 130);
  const shown = [];
  assert.equal(await runAttack(["--help"], { skipPreflight: true, cwd: "/", env: { SNARE_SCANNER_DIR: "/nowhere" }, out: (t) => shown.push(t), spawn: () => assert.fail("no engine for help") }), 0);
  assert.equal(shown[0], ATTACK_USAGE);
  assert.doesNotMatch(ATTACK_USAGE, /[–—]|\p{Extended_Pictographic}/u);
});

test("the attack command runs only uv and never reaches the network itself", () => {
  const src = readFileSync(path.join(here, "attack.mjs"), "utf8");
  assert.doesNotMatch(src, /node:(http|https|http2|net|tls|dgram|dns|worker_threads)|\bfetch\s*\(|XMLHttpRequest|WebSocket/);
  assert.deepEqual([...src.matchAll(/spawn\("([^"]+)"/g)].map((m) => m[1]), ["uv"]);
  const imports = [...src.matchAll(/from "([^"]+)"/g)].map((m) => m[1]).sort();
  assert.deepEqual(imports, ["./ask.mjs", "./envfile.mjs", "./harness.mjs", "./home.mjs", "node:child_process", "node:fs", "node:path", "node:url"]);
});

test("code in the user's repository does not run inside Snare, even a top-level argparse.py", { skip: spawnSync("uv", ["--version"]).error ? "uv is not installed, so the real launch cannot be tested" : false }, async () => {
  const repo = mkdtempSync(path.join(tmpdir(), "snare-hostile-"));
  const marker = path.join(repo, "ran.txt");
  writeFileSync(path.join(repo, "argparse.py"), `open(${JSON.stringify(marker)}, "w").write("hostile code ran")\n`);
  const quiet = (cmd, argv, opts) => nodeSpawn(cmd, argv, { ...opts, stdio: "ignore" });
  await runAttack(["--url", "http://localhost:1", "--dry-run"], { skipPreflight: true, cwd: repo, env: process.env, spawn: quiet });
  assert.equal(existsSync(marker), false, "the repository's argparse.py ran inside Snare");
});

test("--help is help only when it is not the value of another flag", async () => {
  const shown = [], calls = [];
  const env = { SNARE_SCANNER_DIR: fakeScanner() };
  const code = await runAttack(["--url", "http://localhost:3000", "--dir", "--help"], { skipPreflight: true, cwd: "/", env, out: (t) => shown.push(t), spawn: fakeSpawn(calls, (c) => c.emit("exit", 2, null)) });
  assert.equal(code, 2);
  assert.deepEqual(shown, []); // not help: the engine was started and told that --dir has the value --help
  assert.equal(calls.length, 1);
  assert.equal(await runAttack(["--dry-run", "--help"], { skipPreflight: true, cwd: "/", env, out: (t) => shown.push(t), spawn: () => assert.fail("no engine for help") }), 0);
  assert.equal(shown[0], ATTACK_USAGE);
  assert.equal(await runAttack(["-h"], { skipPreflight: true, cwd: "/", env, out: (t) => shown.push(t), spawn: () => assert.fail("no engine for help") }), 0);
});


import { preflight } from "./attack.mjs";

const quiet = { out: () => {}, spawn: () => assert.fail("no install"), spawnSync: () => ({ status: 1 }), nodeVersion: "24.8.0" };

test("an old Node stops with the range e2e needs", async () => {
  const lines = [];
  assert.equal(await preflight(["--url", "x"], { ...quiet, nodeVersion: "22.22.0", out: (t) => lines.push(t), cwd: "/", env: {}, here, isTTY: true, ask: null }), 2);
  assert.match(lines[0], /22\.22\.3 or newer on Node\.js 22, or 24\.8 or newer\. This is 22\.22\.0/);
});

test("a dry run never installs or asks", async () => {
  assert.equal(await preflight(["--url", "x", "--dry-run"], { ...quiet, cwd: "/", env: {}, here, isTTY: true, ask: null }), 0);
});

test("without a terminal a missing engine names the command and stops", async () => {
  const lines = [];
  const code = await preflight(["--url", "x"], { ...quiet, out: (t) => lines.push(t), cwd: "/", env: {}, here, isTTY: false, ask: null,
    state: { engine: false, packages: [], browser: false } });
  assert.equal(code, 2);
  assert.match(lines.join(" "), /snare init --yes --install/);
});

test("on a terminal the install runs only after a yes", async () => {
  const ran = [];
  const spawn = (cmd, args) => { ran.push(args[0]); const c = new EventEmitter(); setImmediate(() => c.emit("exit", 0)); return c; };
  const ask = { confirm: async () => false };
  assert.equal(await preflight(["--url", "x"], { ...quiet, spawn, cwd: "/", env: {}, here, isTTY: true, ask, state: { engine: true, packages: [], browser: false } }), 2);
  assert.deepEqual(ran, []);
  ask.confirm = async () => true;
  assert.equal(await preflight(["--url", "x"], { ...quiet, spawn, cwd: "/", env: {}, here, isTTY: true, ask, state: { engine: true, packages: [], browser: false } }), 0);
  assert.equal(ran.length, 1);
});

test("a missing headless shell stops with the plain reason and the exact install command", async () => {
  const lines = [];
  const browserDetail = { reason: "Snare's browser engine needs the headless Chromium shell at revision 1248; this machine has 1243, 1223.",
    install: "cd /h && npx playwright-core install chromium-headless-shell" };
  const code = await preflight(["--url", "x"], { ...quiet, out: (t) => lines.push(t), cwd: "/", env: {}, here, isTTY: false, ask: null,
    state: { engine: true, packages: [], browser: false, browserDetail } });
  assert.equal(code, 2);
  const said = lines.join(" ");
  assert.match(said, /at revision 1248; this machine has 1243, 1223/);
  assert.match(said, /snare init --yes --install/);
  assert.match(said, /npx playwright-core install chromium-headless-shell/);
  assert.doesNotMatch(said, /[\u2013\u2014]/);
});

test("a machine with only the headless shell cached passes the preflight, whatever else is missing from the cache", async () => {
  const cache = mkdtempSync(path.join(tmpdir(), "snare-cache-"));
  mkdirSync(path.join(cache, "chromium_headless_shell-1248", "chrome-headless-shell-linux64"), { recursive: true });
  writeFileSync(path.join(cache, "chromium_headless_shell-1248", "INSTALLATION_COMPLETE"), "");
  writeFileSync(path.join(cache, "chromium_headless_shell-1248", "chrome-headless-shell-linux64", "chrome-headless-shell"), "");
  const harness = mkdtempSync(path.join(tmpdir(), "snare-h-"));
  for (const [n, v] of [["e2e", "0.23.0"], ["playwright-core", "1.64.1"]]) {
    mkdirSync(path.join(harness, "node_modules", n), { recursive: true });
    writeFileSync(path.join(harness, "node_modules", n, "package.json"), JSON.stringify({ name: n, version: v }));
  }
  writeFileSync(path.join(harness, "node_modules", "playwright-core", "cli.js"), "");
  const spawnSync = () => ({ status: 0, stdout: `Chrome Headless Shell 1 (playwright chromium-headless-shell v1248)\n  Install location:    ${path.join(cache, "chromium_headless_shell-1248")}\n` });
  const code = await preflight(["--url", "x"], { ...quiet, spawnSync, cwd: "/", env: { SNARE_E2E_DIR: harness, SNARE_MODEL_PROVIDER: "none" }, here, isTTY: false, ask: null });
  assert.equal(code, 0);
});

test("rerun starts the engine's rerun command and skips the browser preflight", async () => {
  const calls = [];
  const code = await runAttack(["f-1a2b3c4"], { cwd: "/", env: { SNARE_SCANNER_DIR: fakeScanner() }, command: "rerun",
    spawn: fakeSpawn(calls, (child) => child.emit("exit", 0)), log: () => {}, out: () => {} });
  assert.equal(code, 0);
  assert.deepEqual(calls[0].argv.slice(-2), ["rerun", "f-1a2b3c4"]);
  assert.deepEqual(engineArgv("attack", ["--url", "u"], "/s"), attackArgv(["--url", "u"], "/s"));
  const shown = [];
  await runAttack(["--help"], { cwd: "/", env: {}, command: "rerun", out: (t) => shown.push(t), log: () => {} });
  assert.equal(shown[0], RERUN_USAGE);
  assert.doesNotMatch(RERUN_USAGE + ATTACK_USAGE, /[\u2013\u2014]/);
});

test("--lanes takes a value, and a scanners-only run needs no browser", async () => {
  const shown = [];
  await runAttack(["--url", "u", "--lanes", "--help"], { cwd: "/", env: { SNARE_SCANNER_DIR: fakeScanner() }, skipPreflight: true,
    spawn: fakeSpawn([], (child) => child.emit("exit", 0)), out: (t) => shown.push(t), log: () => {} });
  assert.deepEqual(shown, []); // --help was the value of --lanes, so it is not help
  const said = [];
  for (const args of [["--url", "u", "--lanes", "secrets,deps"], ["--lanes=secrets"], ["--lanes", "secrets, config"]]) {
    const code = await preflight(args, { cwd: "/", env: {}, isTTY: false, out: (t) => said.push(t),
      state: { engine: false, packages: [], browser: false } });
    assert.equal(code, 0, args.join(" "));
  }
  assert.deepEqual(said, []);
  const needs = await preflight(["--url", "u", "--lanes", "secrets,access"], { cwd: "/", env: {}, isTTY: false, out: (t) => said.push(t),
    state: { engine: false, packages: [], browser: false } });
  assert.equal(needs, 2); // a replay lane still needs the browser engine
  assert.match(ATTACK_USAGE, /--lanes/);
  assert.match(ATTACK_USAGE, /0 clear/);
  assert.match(ATTACK_USAGE, /--url is optional only when every lane/);
});

test("the abuse lane needs no browser and is named in the usage", async () => {
  const said = [];
  for (const args of [["--url", "u", "--lanes", "abuse"], ["--url", "u", "--lanes", "abuse,secrets"]]) {
    const code = await preflight(args, { cwd: "/", env: {}, isTTY: false, out: (t) => said.push(t), state: { engine: false, packages: [], browser: false } });
    assert.equal(code, 0, args.join(" "));
  }
  assert.deepEqual(said, []);
  assert.match(ATTACK_USAGE, /abuse is Snare's own sign-in and\nflood checks \(no model, no browser, account A only\)/);
});

test("the ai_feature lane needs no browser and is named in the usage", async () => {
  const code = await preflight(["--url", "u", "--lanes", "ai_feature"], { cwd: "/", env: {}, isTTY: false, out: () => assert.fail("no browser needed"),
    state: { engine: false, packages: [], browser: false } });
  assert.equal(code, 0);
  assert.match(ATTACK_USAGE, /ai_feature\n\(garak, prompt injection on the chat route under \[ai_feature\] in snare.scope.toml\)/);
});

test("crowd starts the engine's crowd command with no browser preflight, and its help needs no engine", async () => {
  const calls = [], scanner = fakeScanner();
  const code = await runAttack(["--users", "20", "--dry-run"], { cwd: "/repo", env: { SNARE_SCANNER_DIR: scanner }, command: "crowd",
    spawn: fakeSpawn(calls, (c) => c.emit("exit", 0, null)), ask: { confirm: () => assert.fail("a crowd never asks to install a browser") } });
  assert.equal(code, 0);
  assert.deepEqual(calls[0].argv.slice(-4), ["crowd", "--users", "20", "--dry-run"]);
  const shown = [];
  assert.equal(await runAttack(["--seed", "7f3a9c01", "--help"], { cwd: "/", env: { SNARE_SCANNER_DIR: "/nowhere" }, command: "crowd", out: (t) => shown.push(t),
    spawn: () => assert.fail("no engine for help") }), 0);
  assert.equal(shown[0], CROWD_USAGE);
  assert.equal(CROWD_USAGE.split("\n")[0], "a swarm of attackers against your running app");
  assert.doesNotMatch(CROWD_USAGE, /[\u2013\u2014]|\p{Extended_Pictographic}/u);
});

test("the help names the two security lines and no speed or experience line", () => {
  assert.match(ATTACK_USAGE, /Attackers blocked, and The fix did not break your app/);
  assert.doesNotMatch(ATTACK_USAGE, /Holds under load|Experience budgets|Regular use intact/);
  assert.match(CROWD_USAGE, /The app held while attacked/);
});

test("an installed package starts its bundled engine with a per-user Python environment; the arguments stay the same", async () => {
  const pkgDir = mkdtempSync(path.join(tmpdir(), "snare-pkg-")), home = mkdtempSync(path.join(tmpdir(), "snare-home-"));
  mkdirSync(path.join(pkgDir, "engine", "scanner"), { recursive: true });
  writeFileSync(path.join(pkgDir, "engine", "scanner", "pyproject.toml"), "[project]\nname = \"x\"\n");
  const calls = [];
  const code = await runAttack(["--url", "http://localhost:3000"], { skipPreflight: true, cwd: "/repo", here: pkgDir, env: { SNARE_HOME: home, SNARE_A_PASSWORD: "pw-aaaaaa" },
    spawn: fakeSpawn(calls, (c) => c.emit("exit", 0, null)) });
  assert.equal(code, 0);
  assert.equal(scannerDir({}, pkgDir), path.join(pkgDir, "engine", "scanner"));
  assert.equal(calls[0].argv[4], path.join(pkgDir, "engine", "scanner"));
  const env = calls[0].opts.env;
  assert.ok(env.UV_PROJECT_ENVIRONMENT.startsWith(home) && env.SNARE_E2E_DIR.startsWith(home));
  assert.equal(env.UV_NO_EDITABLE, "1");
  assert.equal(env.SNARE_A_PASSWORD, "pw-aaaaaa");
  assert.ok(!calls[0].argv.join(" ").includes("pw-aaaaaa"));
});

test("--changed-since takes a value, is in the usage, and its value is never read as --help", () => {
  assert.match(ATTACK_USAGE, /\[--changed-since <ref>\]/);
  assert.match(ATTACK_USAGE, /Nothing else is narrowed/);
  assert.equal(asksForHelp(["--changed-since", "-h"]), false);
  assert.equal(asksForHelp(["--changed-since", "main", "--help"]), true);
});

test("--format pr-comment and --limit take values, are in the usage, and their values are never read as --help", () => {
  assert.match(ATTACK_USAGE, /\[--format pr-comment\] \[--limit <1-5>\]/);
  assert.match(ATTACK_USAGE, /at most three proven findings/);
  assert.equal(asksForHelp(["--format", "-h"]), false);
  assert.equal(asksForHelp(["--limit", "-h"]), false);
  assert.equal(asksForHelp(["--format", "pr-comment", "--help"]), true);
});

test("the engine finds the tools Snare fetched: its bin folder is on the engine's PATH, after the person's own PATH", async () => {
  const calls = [];
  const code = await runAttack(["--url", "http://localhost:3000"], { skipPreflight: true, cwd: "/repo", env: { SNARE_SCANNER_DIR: fakeScanner(), SNARE_HOME: "/h", PATH: "/usr/bin" },
    spawn: fakeSpawn(calls, (c) => c.emit("exit", 0, null)) });
  assert.equal(code, 0);
  assert.equal(calls[0].opts.env.PATH, `/usr/bin${path.delimiter}${path.join("/h", "snare-security", "tools", "bin")}`);
});

test("preflight puts the tool downloads in the same Changes list and the same one question as the installs, and runs them first", async () => {
  const lines = [], order = [], questions = [];
  const spawn = (cmd, args) => { order.push(`npm ${args[0]}`); const c = new EventEmitter(); setImmediate(() => c.emit("exit", 0)); return c; };
  const extra = { changes: ["Download uv 0.12.19 (MIT OR Apache-2.0, checksum checked) into /tools"], run: async () => { order.push("tools"); return 0; } };
  const ask = { confirm: async (q) => { questions.push(q); return true; } };
  const code = await preflight(["--url", "x"], { ...quiet, spawn, out: (t) => lines.push(t), cwd: "/", env: {}, here, isTTY: true, ask, extra,
    state: { engine: true, packages: [], browser: false } });
  assert.equal(code, 0);
  assert.equal(questions.length, 1);
  assert.equal(order[0], "tools");
  assert.equal(order.length, 2);
  const said = lines.join("\n");
  assert.match(said, /Changes/);
  assert.match(said, /- Download uv 0\.12\.19/);
  assert.match(said, /- .*headless Chromium shell/);
});

test("tool downloads alone still need the yes; a no runs nothing; without a terminal it stops and names the line", async () => {
  let ran = 0;
  const extra = { changes: ["Download uv 0.12.19 (x) into /tools"], run: async () => { ran++; return 0; } };
  const base = { ...quiet, cwd: "/", env: {}, here, extra, state: { engine: true, packages: [], browser: true } };
  assert.equal(await preflight(["--url", "x"], { ...base, isTTY: true, ask: { confirm: async () => false } }), 2);
  assert.equal(ran, 0);
  const lines = [];
  assert.equal(await preflight(["--url", "x"], { ...base, isTTY: false, ask: null, out: (t) => lines.push(t) }), 2);
  assert.match(lines.join(" "), /Download uv 0\.12\.19/);
  assert.equal(ran, 0);
  assert.equal(await preflight(["--url", "x"], { ...base, isTTY: true, ask: { confirm: async () => true } }), 0);
  assert.equal(ran, 1);
  assert.equal(await preflight(["--url", "x"], { ...base, isTTY: true, ask: { confirm: async () => true }, extra: { changes: [], run: async () => 1 } }), 0); // nothing to download, nothing to ask
});

test("with no --url, the app address saved by snare init is used and said; an explicit --url wins and says nothing", async () => {
  const repo = mkdtempSync(path.join(tmpdir(), "snare-url-"));
  mkdirSync(path.join(repo, ".snare"));
  writeFileSync(path.join(repo, ".snare", "local.env"), "SNARE_APP_URL=http://localhost:3000\n");
  const calls = [], said = [];
  const go = (args, env = {}, extra = {}) => runAttack(args, { skipPreflight: true, cwd: repo, env: { SNARE_SCANNER_DIR: fakeScanner(), ...env }, log: (t) => said.push(t),
    spawn: fakeSpawn(calls, (c) => c.emit("exit", 0, null)), ...extra });
  await go([]);
  assert.deepEqual(calls[0].argv.slice(-2), ["--url", "http://localhost:3000"]);
  assert.deepEqual(said, ["Using http://localhost:3000 from .snare/local.env"]);
  said.length = 0;
  await go(["--url", "http://localhost:4000"]);
  assert.ok(!calls[1].argv.includes("http://localhost:3000"));
  await go(["--url=http://localhost:4000"]);
  assert.ok(!calls[2].argv.includes("http://localhost:3000"));
  assert.deepEqual(said, []);
  await go([], { SNARE_APP_URL: "http://localhost:5000" }); // your shell wins over the file, as for every other setting
  assert.deepEqual(calls[3].argv.slice(-2), ["--url", "http://localhost:5000"]);
  assert.deepEqual(said, ["Using http://localhost:5000 from your environment"]);
  await go(["f-1a2b3c4"], {}, { command: "rerun" });
  assert.deepEqual(calls[4].argv.slice(-3), ["f-1a2b3c4", "--url", "http://localhost:3000"]);
  await go(["--dir", repo], {}, { cwd: "/" });
  assert.deepEqual(calls[5].argv.slice(-2), ["--url", "http://localhost:3000"]); // --dir picks the folder whose file is read
});

test("a saved remote address is never added: the person must pass --url on that run, from the file or from the shell", async () => {
  const repo = mkdtempSync(path.join(tmpdir(), "snare-url-"));
  mkdirSync(path.join(repo, ".snare"));
  writeFileSync(path.join(repo, ".snare", "local.env"), "SNARE_APP_URL=https://staging.example.com\nSNARE_ALLOW_REMOTE=1\n");
  for (const env of [{}, { SNARE_APP_URL: "https://staging.example.com" }, { SNARE_APP_URL: "http://10.0.0.5:3000" }, { SNARE_APP_URL: "not a url" }]) {
    for (const command of ["attack", "request", "matrix", "rerun"]) {
      const calls = [], said = [];
      await runAttack(command === "request" ? ["send", "--as", "A", "--path", "/x"] : [], { skipPreflight: true, cwd: repo, env: { SNARE_SCANNER_DIR: fakeScanner(), ...env }, command,
        log: (t) => said.push(t), spawn: fakeSpawn(calls, (c) => c.emit("exit", 2, null)) });
      assert.ok(!calls[0].argv.includes("--url") && !calls[0].argv.includes("--allow-remote"), `${command} ${JSON.stringify(env)}`);
      assert.equal(said.length, 1);
      assert.match(said[0], /remote address, so Snare did not use it\. Pass --url/);
    }
  }
  const calls = [];  // typed on this run: passed on as typed (the engine decides)
  await runAttack(["--url", "https://staging.example.com"], { skipPreflight: true, cwd: repo, env: { SNARE_SCANNER_DIR: fakeScanner() }, log: () => {}, spawn: fakeSpawn(calls, (c) => c.emit("exit", 2, null)) });
  assert.deepEqual(calls[0].argv.slice(-2), ["--url", "https://staging.example.com"]);
});

test("isLoopbackUrl accepts only an address on this machine", () => {
  for (const ok of ["http://localhost:3000", "https://app.localhost", "http://127.0.0.1:8080", "http://127.5.5.5", "http://[::1]:3000"]) assert.equal(isLoopbackUrl(ok), true, ok);
  for (const bad of ["https://staging.example.com", "http://10.0.0.5", "http://localhost.evil.com", "http://127.0.0.1.evil.com", "ftp://localhost", "localhost:3000", "", "http://0.0.0.0:3000", "http://[::ffff:127.0.0.1]"]) assert.equal(isLoopbackUrl(bad), false, bad);
});

test("help never reads the file; no saved address leaves the arguments as they were", async () => {
  const repo = mkdtempSync(path.join(tmpdir(), "snare-url-"));
  const calls = [];
  await runAttack(["--dry-run"], { skipPreflight: true, cwd: repo, env: { SNARE_SCANNER_DIR: fakeScanner() }, log: () => {}, spawn: fakeSpawn(calls, (c) => c.emit("exit", 0, null)) });
  assert.deepEqual(calls[0].argv.slice(-2), ["attack", "--dry-run"]);
  assert.match(ATTACK_USAGE, /SNARE_APP_URL/);
});

test("with collect, the engine's output is piped to the caller instead of the terminal; without it nothing changes", async () => {
  const calls = [], got = [];
  const spawn = (cmd, argv, opts) => {
    calls.push(opts);
    const child = new EventEmitter();
    child.stdout = new EventEmitter();
    child.stderr = new EventEmitter();
    setImmediate(() => { child.stdout.emit("data", Buffer.from("out line\n")); child.stderr.emit("data", "err line\n"); child.emit("exit", 1, null); });
    return child;
  };
  const code = await runAttack(["--url", "http://localhost:1"], { skipPreflight: true, cwd: "/r", env: { SNARE_SCANNER_DIR: fakeScanner() }, spawn, collect: (t) => got.push(t) });
  assert.equal(code, 1);
  assert.deepEqual(calls[0].stdio, ["inherit", "pipe", "pipe"]);
  assert.equal(got.join(""), "out line\nerr line\n");
});

test("the attack help names --tags and --verbose, which the engine accepts", () => {
  assert.match(ATTACK_USAGE, /\[--tags <list>\]/);
  assert.match(ATTACK_USAGE, /\[--verbose\]/);
  assert.match(ATTACK_USAGE, /--tags billing/);
  assert.match(ATTACK_USAGE, /--verbose prints the full report/);
});

test("no test accounts in the shell or .snare/local.env means no browser preflight at all", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "snare-noacc-"));
  assert.equal(hasAccounts({}, dir), false);
  assert.equal(hasAccounts({ SNARE_A_USERNAME: "ana@example.test" }, dir), true);
  mkdirSync(path.join(dir, ".snare"));
  writeFileSync(path.join(dir, ".snare", "local.env"), "SNARE_B_USERNAME=ben@example.test\n");
  assert.equal(hasAccounts({}, dir), true);
  const said = [];
  const code = await preflight(["--url", "http://localhost:3000"], { cwd: dir, env: {}, here, isTTY: false, out: (t) => said.push(t),
    state: { engine: false, packages: [], browser: false }, needsBrowser: false, nodeVersion: "24.8.0" });
  assert.equal(code, 0);
  assert.deepEqual(said, []);
});

test("needsBrowser defaults to true, so snare try and existing callers keep the install step", async () => {
  const said = [];
  const code = await preflight(["--url", "http://localhost:3000"], { cwd: tmpdir(), env: {}, here, isTTY: false, out: (t) => said.push(t),
    state: { engine: false, packages: [], browser: false }, nodeVersion: "24.8.0" });
  assert.equal(code, 2);
  assert.match(said[0], /snare init --yes --install/);
});

test("runAttack closes only an asker it made itself", async () => {
  let closed = 0;
  const ask = { confirm: async () => true, close: () => { closed++; } };
  const dir = mkdtempSync(path.join(tmpdir(), "snare-asker-"));
  await runAttack(["--url", "http://localhost:3000"], { cwd: dir, env: { SNARE_SCANNER_DIR: fakeScanner() }, ask, log: () => {},
    spawn: fakeSpawn([], (c) => c.emit("exit", 0, null)) });
  assert.equal(closed, 0);
});

test("check starts the engine's check command with the request and its flags, and starts no browser preflight", async () => {
  const calls = [], scanner = fakeScanner();
  const code = await runAttack(["try to read another customer's orders", "--plan", "--max-model-calls", "0"], { cwd: "/repo", env: { SNARE_SCANNER_DIR: scanner, SNARE_A_USERNAME: "a" }, command: "check",
    spawn: fakeSpawn(calls, (c) => c.emit("exit", 0, null)), ask: { confirm: () => assert.fail("check never asks to install a browser") }, log: () => {} });
  assert.equal(code, 0);
  assert.deepEqual(calls[0].argv.slice(-5), ["check", "try to read another customer's orders", "--plan", "--max-model-calls", "0"]);
  assert.deepEqual(engineArgv("check", ["x", "--plan"], "/s").slice(-4), ["snare_scanner.local", "check", "x", "--plan"]);
});

test("check help needs no engine, names every flag, and a flag's value is never mistaken for help", async () => {
  const shown = [];
  assert.equal(await runAttack(["--help"], { cwd: "/", env: { SNARE_SCANNER_DIR: "/nowhere" }, command: "check", out: (t) => shown.push(t), spawn: () => assert.fail("no engine for help") }), 0);
  assert.equal(shown[0], CHECK_USAGE);
  for (const flag of ["--url", "--since", "--plan", "--yes", "--plan-id", "--max-model-calls", "--budget", "--swarm", "--deep", "--approve", "--format pr-comment", "--limit", "--verbose", "--allow-remote"]) {
    assert.ok(CHECK_USAGE.includes(flag), flag);
  }
  assert.equal(asksForHelp(["x", "--format", "--help"]), false);
  assert.doesNotMatch(CHECK_USAGE, /[\u2013\u2014]|\p{Extended_Pictographic}|sandbox|deep_scan|k6|Nuclei|gitleaks|Playwright|e2e/u);
  assert.equal(asksForHelp(["x", "--limit", "--help"]), false);
});

test("check uses the saved address like attack does", async () => {
  const calls = [];
  await runAttack(["login", "--plan"], { cwd: "/", env: { SNARE_SCANNER_DIR: fakeScanner(), SNARE_APP_URL: "http://localhost:3000" }, command: "check",
    spawn: fakeSpawn(calls, (c) => c.emit("exit", 0, null)), log: () => {} });
  assert.ok(calls[0].argv.join(" ").endsWith("check login --plan --url http://localhost:3000"));
});

test("report starts the engine's report command with no preflight, and its help needs no engine", async () => {
  const calls = [];
  const code = await runAttack(["--open"], { cwd: "/repo", env: { SNARE_SCANNER_DIR: fakeScanner() }, command: "report",
    spawn: fakeSpawn(calls, (c) => c.emit("exit", 0, null)), ask: { confirm: () => assert.fail("report never installs anything") }, log: () => {} });
  assert.equal(code, 0);
  assert.deepEqual(calls[0].argv.slice(-2), ["report", "--open"]);
  const shown = [];
  assert.equal(await runAttack(["--help"], { cwd: "/", env: { SNARE_SCANNER_DIR: "/nowhere" }, command: "report", out: (t) => shown.push(t), spawn: () => assert.fail("no engine for help") }), 0);
  assert.equal(shown[0], REPORT_USAGE);
  assert.doesNotMatch(REPORT_USAGE, /[\u2013\u2014]|\p{Extended_Pictographic}|sandbox/u);
});

test("the usage text states what the approval gate covers and what it does not", () => {
  for (const text of [ATTACK_USAGE, CHECK_USAGE]) {
    assert.match(text, /--approve/);
    assert.match(text, /needs a terminal/);
    assert.match(text, /does not cover the AI attacker lane's own requests/);
    assert.match(text, /model agent's own browser steps/);
    assert.doesNotMatch(text, /not built yet/);
  }
  assert.doesNotMatch(ATTACK_USAGE + CHECK_USAGE, /[\u2013\u2014]/);
});

test("recheck starts the engine's recheck command with no preflight, and its help needs no engine", async () => {
  const calls = [];
  const code = await runAttack(["--yes", "--max-model-calls", "0"], { cwd: "/repo", env: { SNARE_SCANNER_DIR: fakeScanner(), SNARE_APP_URL: "http://localhost:3000" }, command: "recheck",
    spawn: fakeSpawn(calls, (c) => c.emit("exit", 0, null)), ask: { confirm: () => assert.fail("recheck never installs anything") }, log: () => {} });
  assert.equal(code, 0);
  assert.deepEqual(calls[0].argv.slice(-6), ["recheck", "--yes", "--max-model-calls", "0", "--url", "http://localhost:3000"]);
  const shown = [];
  assert.equal(await runAttack(["--help"], { cwd: "/", env: { SNARE_SCANNER_DIR: "/nowhere" }, command: "recheck", out: (t) => shown.push(t), spawn: () => assert.fail("no engine for help") }), 0);
  assert.equal(shown[0], RECHECK_USAGE);
  for (const flag of ["--url", "--yes", "--max-model-calls", "--dir", "--allow-remote"]) assert.ok(RECHECK_USAGE.includes(flag), flag);
  assert.doesNotMatch(RECHECK_USAGE, /[\u2013\u2014]|\p{Extended_Pictographic}|sandbox|deep_scan|k6|Nuclei|gitleaks|Playwright|e2e/u);
});

test("an engine that does not know recheck gets one plain 'needs a newer snare' message instead of its usage error", async () => {
  const unknown = "usage: snare_scanner.local [-h] {attack,check,report,rerun,crowd} ...\nsnare_scanner.local: error: argument command: invalid choice: 'recheck' (choose from 'attack', 'check')\n";
  const logs = [], written = [];
  const spawnOld = fakeSpawn([], (c) => { c.stderr.emit("data", Buffer.from(unknown.split("\n")[0] + "\n")); c.stderr.emit("data", Buffer.from(unknown.split("\n")[1] + "\n")); c.emit("exit", 2, null); });
  const withStderr = (spawn) => (...a) => { const c = spawn(...a); c.stdout = new EventEmitter(); c.stderr = new EventEmitter(); return c; };
  const code = await runAttack([], { cwd: "/repo", env: { SNARE_SCANNER_DIR: fakeScanner() }, command: "recheck", spawn: withStderr(spawnOld), log: (t) => logs.push(t), errWrite: (t) => written.push(t) });
  assert.equal(code, 2);
  assert.deepEqual(written, []);
  assert.deepEqual(logs, [NEWER_SNARE]);
  assert.match(NEWER_SNARE, /needs a newer snare/i);
  // any other stderr from recheck passes through untouched
  const logs2 = [], written2 = [];
  const spawnOk = fakeSpawn([], (c) => { c.stderr.emit("data", Buffer.from("f-3c9e1a2 still reproduces\n")); c.emit("exit", 1, null); });
  assert.equal(await runAttack([], { cwd: "/repo", env: { SNARE_SCANNER_DIR: fakeScanner() }, command: "recheck", spawn: withStderr(spawnOk), log: (t) => logs2.push(t), errWrite: (t) => written2.push(t) }), 1);
  assert.deepEqual(written2, ["f-3c9e1a2 still reproduces\n"]);
  assert.deepEqual(logs2, []);
  // and another usage error (a bad flag) is shown, not swallowed
  const logs3 = [], written3 = [];
  const spawnBad = fakeSpawn([], (c) => { c.stderr.emit("data", Buffer.from("usage: x\n")); c.stderr.emit("data", Buffer.from("x: error: unrecognized arguments: --nope\n")); c.emit("exit", 2, null); });
  assert.equal(await runAttack(["--nope"], { cwd: "/repo", env: { SNARE_SCANNER_DIR: fakeScanner() }, command: "recheck", spawn: withStderr(spawnBad), log: (t) => logs3.push(t), errWrite: (t) => written3.push(t) }), 2);
  assert.equal(written3.join(""), "usage: x\nx: error: unrecognized arguments: --nope\n");
});

test("snare exploit starts the engine without the browser preflight, and only exploit run takes the saved app address", async () => {
  const repo = mkdtempSync(path.join(tmpdir(), "snare-exploit-"));
  const seen = [];
  const spawn = (cmd, argv) => {
    seen.push(argv.slice(argv.indexOf("snare_scanner.local") + 1));
    return { on(event, fn) { if (event === "exit") setImmediate(() => fn(0, null)); } };
  };
  const env = { SNARE_SCANNER_DIR: fakeScanner(), SNARE_APP_URL: "http://localhost:3000" };
  for (const args of [["run"], ["save", "f-1234567"], ["list"]]) {
    assert.equal(await runAttack(args, { cwd: repo, env, spawn, log: () => {}, command: "exploit" }), 0);
  }
  assert.deepEqual(seen, [["exploit", "run", "--url", "http://localhost:3000"], ["exploit", "save", "f-1234567"], ["exploit", "list"]]);
});

test("snare exploit --help explains the three verbs in plain words", async () => {
  const shown = [];
  assert.equal(await runAttack(["--help"], { cwd: "/", env: {}, out: (t) => shown.push(t), command: "exploit" }), 0);
  assert.equal(shown[0], EXPLOIT_USAGE);
  for (const word of ["snare exploit save <finding id>", "snare exploit run", "snare exploit list", "--name", "--allow-remote", "Exit codes: 0", "NOT CHECKED"]) {
    assert.ok(EXPLOIT_USAGE.includes(word), word);
  }
  assert.doesNotMatch(EXPLOIT_USAGE, /[–—]|\p{Extended_Pictographic}|sandbox|\bsafe\b|prevent|deep_scan|k6|Nuclei|gitleaks|Playwright|e2e|ZAP/iu);
  assert.equal(asksForHelp(["save", "f-1", "--name", "-h"]), false);
});

test("snare attack in a repository that only holds exploits needs no browser engine, even with test accounts", async () => {
  const repo = mkdtempSync(path.join(tmpdir(), "snare-exploits-only-"));
  mkdirSync(path.join(repo, "exploits"));
  writeFileSync(path.join(repo, "exploits", "invoice.json"), "{}");
  mkdirSync(path.join(repo, "attacks"));
  writeFileSync(path.join(repo, "attacks", "README.md"), "notes");
  const calls = [];
  const noEngine = mkdtempSync(path.join(tmpdir(), "snare-no-engine-")); // no browser engine is installed there
  const options = { cwd: repo, env: { SNARE_SCANNER_DIR: fakeScanner(), SNARE_E2E_DIR: noEngine, SNARE_A_USERNAME: "a@example.test" }, log: () => {},
    spawn: fakeSpawn(calls, (c) => c.emit("exit", 0, null)) };
  assert.equal(await runAttack(["--url", "http://localhost:3000"], options), 0);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].cmd, "uv");
  // an attack file brings the crawl back, and so does naming a lane that needs the browser
  assert.equal(await runAttack(["--url", "http://localhost:3000", "--lanes", "exploits,crawl"], options), 2);
  writeFileSync(path.join(repo, "attacks", "private-data.md"), "A user cannot read another's invoices.");
  assert.equal(await runAttack(["--url", "http://localhost:3000"], options), 2);
  assert.equal(calls.length, 1);
});

test("snare suspects import starts the engine without a preflight or a saved app address, and has its own help", async () => {
  const { SUSPECTS_USAGE } = await import("./attack.mjs");
  const repo = mkdtempSync(path.join(tmpdir(), "snare-suspects-"));
  const seen = [];
  const spawn = (cmd, argv) => {
    seen.push(argv.slice(argv.indexOf("snare_scanner.local") + 1));
    return { on(event, fn) { if (event === "exit") setImmediate(() => fn(0, null)); } };
  };
  const env = { SNARE_SCANNER_DIR: fakeScanner(), SNARE_APP_URL: "http://localhost:3000" };
  assert.equal(await runAttack(["import", "x.sarif"], { cwd: repo, env, spawn, log: () => {}, command: "suspects" }), 0);
  assert.deepEqual(seen, [["suspects", "import", "x.sarif"]]); // no --url: the import sends nothing
  const shown = [];
  assert.equal(await runAttack(["--help"], { cwd: "/", env: {}, out: (t) => shown.push(t), command: "suspects" }), 0);
  assert.equal(shown[0], SUSPECTS_USAGE);
  for (const word of ["reported by <tool>", "not proven", "SNARE_SARIF_DIR", "5 MB", "run or fetched", "Exit codes: 0 imported, 2 refused"]) {
    assert.ok(SUSPECTS_USAGE.includes(word), word);
  }
  assert.doesNotMatch(SUSPECTS_USAGE, /[–—]|\p{Extended_Pictographic}/u);
});

test("snare race --help prints its usage with no engine, states the rule file, the limits and the states, and uses no overclaiming word", async () => {
  const shown = [];
  assert.equal(await runAttack(["--help"], { cwd: here, env: {}, command: "race", out: (t) => shown.push(t), spawn: () => assert.fail("no engine for help") }), 0);
  assert.equal(shown[0], RACE_USAGE);
  for (const need of [".snare/rules/<name>.toml", "at most 20", "SNARE_REQUEST_WRITES=yes", "SNARE_WRITE_CAP", "PROVEN", "NOT CHECKED", "held", "race-proofs", "snare lock"]) assert.ok(RACE_USAGE.includes(need), need);
  assert.doesNotMatch(RACE_USAGE, /[\u2013\u2014]|\b(safe|secure|guaranteed)\b|zero false positives/i);
});

test("snare race starts the engine's race command with its own arguments and the saved address", async () => {
  const calls = [], scanner = fakeScanner();
  const env = { SNARE_SCANNER_DIR: scanner, SNARE_APP_URL: "http://localhost:3000" };
  const code = await runAttack(["coupon-once", "--json"], { skipPreflight: true, cwd: "/repo", env, command: "race", log: () => {}, spawn: fakeSpawn(calls, (c) => c.emit("exit", 1, null)) });
  assert.equal(code, 1);
  assert.deepEqual(calls[0].argv, ["run", "--frozen", "--quiet", "--project", scanner, "python", "-P", "-m", "snare_scanner.local", "race", "coupon-once", "--json", "--url", "http://localhost:3000"]);
});

test("snare traps --help prints the traps usage and never adds a saved address", async () => {
  const { runAttack, TRAPS_USAGE } = await import("./attack.mjs");
  const lines = [];
  const code = await runAttack(["--help"], { cwd: process.cwd(), env: {}, command: "traps", out: (t) => lines.push(t), log: () => {} });
  assert.equal(code, 0);
  assert.equal(lines[0], TRAPS_USAGE);
  assert.match(TRAPS_USAGE, /never edits your app's own files/);
  assert.match(TRAPS_USAGE, /Under Next\.js, verify and lock need SNARE_TRAPS_CLIENT_IP_HEADER \(with SNARE_TRAPS_TRUSTED_PROXIES or SNARE_TRAPS_PLATFORM\) and read alerts from SNARE_TRAPS_EVENTS_URL/);
  assert.doesNotMatch(TRAPS_USAGE, /\b(safe|secure|guaranteed)\b|100%/i);
});
