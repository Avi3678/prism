import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { agentBinary, checkArgs, e2eBin, runAgentLogin, runE2e, verifyAgent, verifyLogin } from "./login.mjs";

function harness() {
  const h = mkdtempSync(path.join(tmpdir(), "prism-login-"));
  mkdirSync(path.dirname(e2eBin(h)), { recursive: true });
  writeFileSync(e2eBin(h), "");
  return h;
}

test("only e2e's providers and login flags are accepted", () => {
  assert.equal(checkArgs("login", ["openai", "--device"]), null);
  assert.equal(checkArgs("login", ["github-copilot", "--client-id", "abc", "--enterprise-url", "ghe.example.test"]), null);
  assert.equal(checkArgs("login", []), null);
  assert.match(checkArgs("login", ["claude"]), /Unknown provider claude/);
  assert.match(checkArgs("login", ["openai", "--client-id"]), /needs a value/);
  assert.match(checkArgs("logout", ["openai", "--device"]), /Unknown option/);
  assert.match(checkArgs("models", ["--x"]), /Unknown option/);
});

test("login runs the pinned e2e from the engine folder with the terminal attached", async () => {
  const h = harness();
  const calls = [];
  const spawn = (cmd, argv, opts) => {
    calls.push({ cmd, argv, opts });
    const c = new EventEmitter();
    setImmediate(() => c.emit("exit", 0));
    return c;
  };
  assert.equal(await runE2e("login", ["openai"], { harness: h, env: { HOME: "/home/x" }, spawn, log: () => {} }), 0);
  assert.equal(calls[0].cmd, process.execPath);
  assert.deepEqual(calls[0].argv, [e2eBin(h), "login", "openai"]);
  assert.equal(calls[0].opts.cwd, h);
  assert.equal(calls[0].opts.stdio, "inherit");
});

test("a missing engine or a bad provider exits 2 without starting anything", async () => {
  const logs = [];
  const spawn = () => assert.fail("must not start");
  assert.equal(await runE2e("login", ["openai"], { harness: "/nowhere", env: {}, spawn, log: (t) => logs.push(t) }), 2);
  assert.match(logs[0], /prism init --yes --install/);
  assert.equal(await runE2e("login", ["nope"], { harness: harness(), env: {}, spawn, log: (t) => logs.push(t) }), 2);
});

test("a login is verified with e2e models, and its output is never shown", () => {
  const h = harness();
  const seen = [];
  const spawnSync = (cmd, argv) => {
    seen.push(argv.slice(1));
    return { status: 0, stdout: "gpt-6-luna  GPT 6 Luna\ngpt-6-luna-fast  GPT 6 Luna Fast\n" };
  };
  assert.deepEqual(verifyLogin("openai", { harness: h, env: {}, spawnSync }), { ok: true, models: 2 });
  assert.deepEqual(seen[0], ["models", "openai"]);
  assert.deepEqual(verifyLogin("openai", { harness: h, env: {}, spawnSync: () => ({ status: 1, stdout: "" }) }), { ok: false, models: 0 });
  assert.deepEqual(verifyLogin("openai", { harness: "/nowhere", env: {}, spawnSync }), { ok: false, models: 0 });
});

test("e2e runs with its telemetry and update checks switched off", async () => {
  const h = harness();
  const envs = [];
  const spawn = (cmd, argv, opts) => {
    envs.push(opts.env);
    const c = new EventEmitter();
    setImmediate(() => c.emit("exit", 0));
    return c;
  };
  await runE2e("login", ["openai"], { harness: h, env: { HOME: "/home/x" }, spawn, log: () => {} });
  verifyLogin("openai", { harness: h, env: { HOME: "/home/x" }, spawnSync: (cmd, argv, opts) => { envs.push(opts.env); return { status: 0, stdout: "" }; } });
  assert.equal(envs.length, 2);
  for (const e of envs) assert.deepEqual([e.E2E_TELEMETRY_DISABLED, e.DO_NOT_TRACK, e.HOME], ["1", "1", "/home/x"]);
});

const CLAUDE = { binary: "claude", login_command: "claude auth login", status_args: ["auth", "status"] };
const CODEX = { binary: "codex", login_command: "codex login", status_args: ["login", "status"] };

test("the tool's own copy in the engine folder is found first, then the one on PATH, and a missing one is undefined", () => {
  const h = mkdtempSync(path.join(tmpdir(), "prism-agent-"));
  mkdirSync(path.join(h, "node_modules", ".bin"), { recursive: true });
  assert.equal(agentBinary(h, "codex", { PATH: "/nowhere" }), undefined);
  const onPath = mkdtempSync(path.join(tmpdir(), "prism-path-"));
  writeFileSync(path.join(onPath, "codex"), "");
  assert.equal(agentBinary(h, "codex", { PATH: onPath }), path.join(onPath, "codex"));
  writeFileSync(path.join(h, "node_modules", ".bin", "codex"), "");
  assert.equal(agentBinary(h, "codex", { PATH: onPath }), path.join(h, "node_modules", ".bin", "codex"));
});

test("Claude Code and Codex are asked for their own status, with only PATH and HOME, and their output is never shown", () => {
  const h = mkdtempSync(path.join(tmpdir(), "prism-agent-"));
  const seen = [];
  const spawnSync = (cmd, argv, opts) => { seen.push({ cmd, argv, opts }); return { status: 0, stdout: "token-sentinel-1234567" }; };
  const env = { PATH: "/bin", HOME: "/home/x", ANTHROPIC_API_KEY: "sk-x", PRISM_A_PASSWORD: "pw-aaaaaaaa", E2E_OAUTH_CREDENTIALS: "{}" };
  const which = (tool) => `/bin/${tool}`;
  assert.deepEqual(verifyAgent(CLAUDE, { harness: h, env, spawnSync, which }), { ok: true });
  assert.deepEqual(verifyAgent(CODEX, { harness: h, env, spawnSync, which }), { ok: true });
  assert.deepEqual(seen.map((c) => [c.cmd, c.argv]), [["/bin/claude", ["auth", "status"]], ["/bin/codex", ["login", "status"]]]);
  for (const c of seen) assert.deepEqual(Object.keys(c.opts.env).sort(), ["HOME", "PATH"]);
  assert.deepEqual(verifyAgent(CLAUDE, { harness: h, env, spawnSync: () => ({ status: 1, stdout: "" }), which }), { ok: false });
  assert.deepEqual(verifyAgent(CLAUDE, { harness: h, env, spawnSync, which: () => undefined }), { ok: false, missing: true });
  assert.deepEqual(verifyAgent(CLAUDE, { harness: h, env, spawnSync: () => { throw new Error("x"); }, which }), { ok: false });
});

test("the tool's own login runs in this terminal with only PATH and HOME, and nothing of Prism's is passed to it", async () => {
  const h = mkdtempSync(path.join(tmpdir(), "prism-agent-"));
  const calls = [];
  const spawn = (cmd, argv, opts) => {
    calls.push({ cmd, argv, opts });
    const c = new EventEmitter();
    setImmediate(() => c.emit("exit", 0));
    return c;
  };
  const env = { PATH: "/bin", HOME: "/home/x", PRISM_A_PASSWORD: "pw-aaaaaaaa", ANTHROPIC_API_KEY: "sk-x" };
  assert.equal(await runAgentLogin(CLAUDE, { harness: h, env, spawn, which: (t) => `/bin/${t}`, log: () => {} }), 0);
  assert.equal(await runAgentLogin(CODEX, { harness: h, env, spawn, which: (t) => `/bin/${t}`, log: () => {} }), 0);
  assert.deepEqual(calls.map((c) => [c.cmd, c.argv]), [["/bin/claude", ["auth", "login"]], ["/bin/codex", ["login"]]]);
  for (const c of calls) {
    assert.equal(c.opts.stdio, "inherit");
    assert.deepEqual(Object.keys(c.opts.env).sort(), ["HOME", "PATH"]);
  }
  const logs = [];
  assert.equal(await runAgentLogin(CODEX, { harness: h, env, spawn: () => assert.fail("no spawn"), which: () => undefined, log: (t) => logs.push(t) }), 2);
  assert.match(logs[0], /codex is not installed/);
});
