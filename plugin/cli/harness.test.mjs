import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { existsSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { browserInstalled, browserStatus, engineInstalled, harnessDir, installSteps, missingPackages, nodeSupported, readProviders, runSteps } from "./harness.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const fresh = () => mkdtempSync(path.join(tmpdir(), "prism-harness-"));
function pkg(dir, name, version) {
  const d = path.join(dir, "node_modules", ...name.split("/"));
  mkdirSync(d, { recursive: true });
  writeFileSync(path.join(d, "package.json"), JSON.stringify({ name, version }));
}

test("Node versions follow e2e's range", () => {
  for (const v of ["22.22.3", "22.23.0", "24.8.0", "25.1.0"]) assert.equal(nodeSupported(v), true, v);
  for (const v of ["22.22.0", "20.19.0", "23.9.0", "24.7.9", "x"]) assert.equal(nodeSupported(v), false, v);
});

test("the engine folder is runner/e2e in the same copy, or PRISM_E2E_DIR", () => {
  assert.equal(harnessDir({}, here), path.resolve(here, "..", "..", "runner", "e2e"));
  assert.equal(harnessDir({ PRISM_E2E_DIR: "/x/e2e" }, here), "/x/e2e");
});

test("the provider table is read from the scanner and lists every choice", () => {
  const t = readProviders(path.resolve(here, "..", "..", "scanner"));
  assert.deepEqual(t.order, ["chatgpt", "copilot", "opencode-console", "grok", "claude-code", "codex", "anthropic", "openrouter", "local", "none"]);
});

test("only packages missing at the exact version are listed", () => {
  const h = fresh();
  assert.equal(engineInstalled(h), false);
  pkg(h, "e2e", "0.23.0");
  pkg(h, "@ai-sdk/openai", "4.0.100");
  assert.equal(engineInstalled(h), true);
  assert.deepEqual(missingPackages(h, { packages: { "@ai-sdk/openai": "4.0.114", "@ai-sdk/openai-compatible": "3.0.90" } }),
    ["@ai-sdk/openai@4.0.114", "@ai-sdk/openai-compatible@3.0.90"]);
  pkg(h, "@ai-sdk/openai", "4.0.114");
  assert.deepEqual(missingPackages(h, { packages: { "@ai-sdk/openai": "4.0.114" } }), []);
  assert.deepEqual(missingPackages(h, undefined), []);
});

// A fake Playwright cache: only the build the runner launches in headless mode (the headless shell) counts.
function fakeCache(shells, { complete = true } = {}) {
  const cache = fresh();
  for (const rev of shells) {
    const root = path.join(cache, `chromium_headless_shell-${rev}`);
    mkdirSync(path.join(root, "chrome-headless-shell-linux64"), { recursive: true });
    writeFileSync(path.join(root, "chrome-headless-shell-linux64", "chrome-headless-shell"), "");
    if (complete) writeFileSync(path.join(root, "INSTALLATION_COMPLETE"), "");
  }
  return cache;
}
function dryRun(cache, rev = "1248") {
  return () => ({ status: 0, stdout: [
    `Chrome Headless Shell 156.0.8078.4 (playwright chromium-headless-shell v${rev})`,
    `  Install location:    ${path.join(cache, `chromium_headless_shell-${rev}`)}`,
    "  Download url:        https://example.invalid/x.zip", "",
    "FFmpeg (playwright ffmpeg v1013)", `  Install location:    ${path.join(cache, "ffmpeg-1013")}`, ""].join("\n") });
}
function engineWithCli() {
  const h = fresh();
  pkg(h, "playwright-core", "1.64.1");
  writeFileSync(path.join(h, "node_modules", "playwright-core", "cli.js"), "");
  return h;
}

test("only the headless shell the runner launches is needed: a cache with just the shell passes", () => {
  const h = engineWithCli();
  const cache = fakeCache(["1248"]); // no full chromium-1248 folder at all
  const r = browserStatus(h, dryRun(cache));
  assert.equal(r.ok, true);
  assert.equal(browserInstalled(h, dryRun(cache)), true);
});

test("with neither browser the check fails and names the exact install command", () => {
  const h = engineWithCli();
  const r = browserStatus(h, dryRun(fakeCache([])));
  assert.equal(r.ok, false);
  assert.equal(r.revision, "1248");
  assert.deepEqual(r.found, []);
  assert.match(r.install, /npx playwright-core install chromium-headless-shell$/);
  assert.match(r.reason, /headless Chromium shell \(revision 1248\) and it is not installed/);
});

test("a revision mismatch is reported plainly with both revision numbers", () => {
  const h = engineWithCli();
  const cache = fakeCache(["1243", "1223"]);
  const r = browserStatus(h, dryRun(cache, "1248"));
  assert.equal(r.ok, false);
  assert.deepEqual(r.found, ["1223", "1243"]);
  assert.match(r.reason, /at revision 1248; this machine has 1223, 1243/);
});

test("a half-finished install (no INSTALLATION_COMPLETE) does not count", () => {
  const h = engineWithCli();
  assert.equal(browserStatus(h, dryRun(fakeCache(["1248"], { complete: false }))).ok, false);
});

test("no Playwright, or a failing dry run, is a plain miss and never throws", () => {
  assert.equal(browserStatus(fresh(), () => assert.fail("no cli, no call")).ok, false);
  const h = engineWithCli();
  assert.equal(browserStatus(h, () => ({ status: 1, stdout: "" })).ok, false);
  assert.equal(browserStatus(h, () => { throw new Error("boom"); }).ok, false);
});

test("the dry run asks for the shell only and inherits the environment (PLAYWRIGHT_BROWSERS_PATH)", () => {
  const h = engineWithCli();
  let seen;
  browserStatus(h, (cmd, args, opts) => { seen = { args, opts }; return { status: 1, stdout: "" }; });
  assert.deepEqual(seen.args.slice(1), ["install", "--dry-run", "chromium-headless-shell"]);
  assert.equal(seen.opts.env, undefined);
});

test("installs run in the engine folder, exact versions, no save, no scripts, in order, and stop on a failure", async () => {
  const h = "/h";
  const steps = installSteps({ harness: h, engine: true, packages: ["@ai-sdk/xai@5.0.43"], browser: true });
  assert.deepEqual(steps.map((s) => s.args[0]), ["ci", "install", path.join(h, "node_modules", "playwright-core", "cli.js")]);
  assert.deepEqual(steps[2].args.slice(1), ["install", "chromium-headless-shell"]);
  assert.ok(steps.every((s) => s.cwd === h));
  assert.deepEqual(steps[1].args, ["install", "--no-save", "--loglevel=error", "--no-audit", "--no-fund", "--ignore-scripts", "@ai-sdk/xai@5.0.43"]);
  // a first run on a security tool must not open with npm's deprecation chatter
  assert.deepEqual(steps[0].args, ["ci", "--loglevel=error", "--no-audit", "--no-fund"]);
  assert.deepEqual(installSteps({ harness: h, engine: false, packages: [], browser: false }), []);
  const ran = [];
  const spawn = (cmd, args, opts) => {
    ran.push(args[0]);
    assert.equal(opts.stdio, "inherit");
    const c = new EventEmitter();
    setImmediate(() => c.emit("exit", args[0] === "install" ? 1 : 0));
    return c;
  };
  assert.equal(await runSteps(steps, { spawn, out: () => {} }), 1);
  assert.deepEqual(ran, ["ci", "install"]);
});

test("an installed package installs the browser engine in the per-user home, copying its package files there first", async () => {
  const pkgDir = fresh(), home = fresh();
  mkdirSync(path.join(pkgDir, "engine", "scanner"), { recursive: true });
  writeFileSync(path.join(pkgDir, "engine", "scanner", "pyproject.toml"), "");
  mkdirSync(path.join(pkgDir, "engine", "e2e"), { recursive: true });
  writeFileSync(path.join(pkgDir, "engine", "e2e", "package.json"), "{}");
  writeFileSync(path.join(pkgDir, "engine", "e2e", "package-lock.json"), "{}");
  const harness = harnessDir({ PRISM_HOME: home }, pkgDir);
  assert.ok(harness.startsWith(home) && harness.endsWith(path.join("", "e2e")), harness);
  const steps = installSteps({ harness, source: path.join(pkgDir, "engine", "e2e"), engine: true, packages: [], browser: false });
  const seen = [];
  const spawn = (cmd, args, opts) => { seen.push(existsSync(path.join(opts.cwd, "package-lock.json"))); const c = new EventEmitter(); setImmediate(() => c.emit("exit", 0)); return c; };
  assert.equal(await runSteps(steps, { spawn, out: () => {} }), 0);
  assert.deepEqual(seen, [true]); // npm ci found the lock in the per-user folder
});
