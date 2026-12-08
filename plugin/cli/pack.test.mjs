import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, readdirSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { bundled } from "./home.mjs";
import { stage } from "./pack.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const npm = process.platform === "win32" ? "npm.cmd" : "npm";
// Unpacked bytes. A jump means something new got in (the engine is no longer in the package, so the budget is far below its old 5.7 MB).
const PACKAGE_BUDGET = 3_000_000;

test("the staged package carries the engine and passes npm pack's own file list, offline, with nothing forbidden", () => {
  const out = stage(path.join(mkdtempSync(path.join(tmpdir(), "snare-stage-")), "pkg"));
  assert.equal(bundled(out), true);
  const pkg = JSON.parse(readFileSync(path.join(out, "package.json"), "utf8"));
  assert.equal(pkg.private, undefined);
  assert.equal(pkg.license, "Apache-2.0");
  assert.equal(pkg.engines.node, "^22.22.3 || >=24.8.0");
  const r = spawnSync(npm, ["pack", "--dry-run", "--json", "--ignore-scripts"], { cwd: out, encoding: "utf8",
    env: { ...process.env, npm_config_offline: "true", npm_config_update_notifier: "false" } });
  assert.equal(r.status, 0, r.stderr);
  const files = JSON.parse(r.stdout)[0].files.map((f) => f.path);
  for (const need of ["snare.mjs", "names.mjs", "home.mjs", "tools.mjs", "tools.lock.json", "doctor.mjs", "try.mjs", "try-traps.mjs", "guide.mjs", "guide/pages.json", "guide/quick-start.md", "LICENSE", "NOTICE", "README.md", "starters/snare.config.json", "skills/snare/SKILL.md", "skills/snare-attack-files/SKILL.md",
    "engine/scanner/pyproject.toml", "engine/scanner/uv.lock", "engine/scanner/src/snare_scanner/local.py",
    "engine/scanner/src/snare_scanner/engines/providers.json", "engine/e2e/package.json", "engine/e2e/package-lock.json",
    "engine/sample/server.py", "engine/sample/openapi.json", "engine/mcp/server.mjs", "engine/mcp/flow.mjs", "engine/mcp/matrix-tools.mjs", "engine/mcp/race-tools.mjs", "engine/mcp/lock-tools.mjs", "engine/mcp/request-tools.mjs",
    "engine/mcp/routes.mjs", "engine/mcp/routes-cli.mjs", "engine/mcp/protect-tools.mjs", "skills/snare-alerts/SKILL.md", "skills/snare-after-change/SKILL.md", "examples/github-actions/snare-pr.yml", "examples/github-actions/snare-fix.yml",
    "engine/scanner/src/snare_scanner/race.py", "engine/scanner/src/snare_scanner/matrix.py", "engine/scanner/src/snare_scanner/signin.py", "engine/scanner/src/snare_scanner/fix_brief.py",
    "engine/scanner/src/snare_scanner/fix_guard.py", "engine/scanner/src/snare_scanner/sarif_import.py", "engine/scanner/src/snare_scanner/lock_support/snare-lock.ts", "engine/loop/index.mjs", "hook.mjs", "engine/claude-code/hooks/stop.mjs", "engine/sample/attacks/private-data.md"]) assert.ok(files.includes(need), `missing ${need}`);
  const forbidden = files.filter((f) => /\.test\.mjs$|(^|\/)tests\/|Dockerfile|fly\.toml|\.snare\/|__pycache__|\.pyc$|node_modules|\.venv|(^|\/)\.env/.test(f));
  assert.deepEqual(forbidden, []);
});

test("staging refuses a folder that holds anything but an earlier staged package", () => {
  assert.throws(() => stage(here), /not empty and is not a staged package/);
  const out = stage(path.join(mkdtempSync(path.join(tmpdir(), "snare-stage-")), "pkg"));
  assert.equal(stage(out), out); // staging again into the same folder is fine
});

test("the package is public on npm and ships no engine (the deep scan installs on demand)", () => {
  const pkg = JSON.parse(readFileSync(path.join(here, "package.json"), "utf8"));
  assert.notEqual(pkg.private, true);
  assert.equal(pkg.license, "Apache-2.0");
});

/** Every file under a folder, as paths from it with forward slashes. */
const walk = (folder, base = folder) => readdirSync(folder, { withFileTypes: true }).flatMap((e) =>
  e.isDirectory() ? walk(path.join(folder, e.name), base) : [path.relative(base, path.join(folder, e.name)).split(path.sep).join("/")]);
const staged = () => stage(path.join(mkdtempSync(path.join(tmpdir(), "snare-stage-")), "pkg"));

test("the package carries no vendored engine file and none from deep-scan/, only the deep scan's pin", () => {
  const out = staged();
  const files = walk(out);
  assert.deepEqual(files.filter((f) => /^engine\/vendor\/|(^|\/)deep-scan\/|SNARE-UPSTREAM|SNARE-CHANGES|(^|\/)deep_scan\/(agents|interface|runtime|tools)\//.test(f)), []);
  assert.equal(existsSync(path.join(out, "engine", "vendor")), false);
  assert.ok(files.includes("engine/scanner/src/snare_scanner/deep_scan/pin.json"));
});

test("the package leaves out tests, Go and web sources, and keeps within its size budget", () => {
  const out = staged();
  // snare lock's own shared checks are TypeScript on purpose (e2e runs them): the one .ts file that must ship.
  assert.ok(existsSync(path.join(out, "engine", "scanner", "src", "snare_scanner", "lock_support", "snare-lock.ts")));
  assert.deepEqual(walk(out).filter((f) => !f.endsWith("lock_support/snare-lock.ts")).filter((f) => /\.go$|\.tsx?$|(^|\/)go\.(mod|sum)$|(^|\/)\.npmrc$|(^|\/)\.gitignore$|osv-scanner\.toml$/.test(f)), []);
  const all = walk(out).reduce((n, f) => n + statSync(path.join(out, f)).size, 0);
  assert.ok(all < PACKAGE_BUDGET, `the package is ${all} bytes`);
});

test("every non-test file of plugin/mcp ships under engine/mcp, and no test file does", () => {
  const out = staged();
  const source = path.resolve(here, "..", "mcp");
  for (const f of readdirSync(source).filter((f) => f.endsWith(".mjs") && !f.endsWith(".test.mjs"))) assert.ok(existsSync(path.join(out, "engine", "mcp", f)), f);
  assert.deepEqual(walk(path.join(out, "engine", "mcp")).filter((f) => /\.test\.mjs$/.test(f)), []);
});

test("npm pack drops nothing that was staged, so the package arrives whole", () => {
  const out = staged();
  const r = spawnSync(npm, ["pack", "--dry-run", "--json", "--ignore-scripts"], { cwd: out, encoding: "utf8",
    env: { ...process.env, npm_config_offline: "true", npm_config_update_notifier: "false" } });
  assert.equal(r.status, 0, r.stderr);
  const packed = new Set(JSON.parse(r.stdout)[0].files.map((f) => f.path));
  assert.deepEqual(walk(out).filter((f) => !packed.has(f)), []);
});

test("the NOTICE that ships is Snare's own and says the deep scan is installed separately, with its own NOTICE", () => {
  const notice = readFileSync(path.join(staged(), "NOTICE"), "utf8").replace(/\s+/g, " ");
  assert.match(notice, /Apache License, Version 2\.0/);
  assert.match(notice, /deep scan lives in its own repository \(snare-deep-scan\), with its own LICENSE, NOTICE/);
  assert.match(notice, /This package does not carry it/);
  assert.doesNotMatch(notice, /engine\/vendor|OmniSecure/);
});

test("every file the staged MCP server, loop and hook import is in the package, and the matrix lane finds its route reader", () => {
  const out = staged();
  const missing = [];
  for (const dir of ["engine/mcp", "engine/loop", "engine/claude-code/hooks"]) {
    for (const f of walk(path.join(out, dir)).filter((f) => f.endsWith(".mjs"))) {
      const file = path.join(out, dir, f);
      for (const m of readFileSync(file, "utf8").matchAll(/(?:from|import\()\s*["'](\.{1,2}\/[^"']+)["']/g)) {
        if (!existsSync(path.resolve(path.dirname(file), m[1]))) missing.push(`${dir}/${f} imports ${m[1]}`);
      }
    }
  }
  assert.deepEqual(missing, []);
  // matrix.py looks for engine/mcp/routes-cli.mjs next to the installed engine.
  assert.match(readFileSync(path.join(out, "engine", "scanner", "src", "snare_scanner", "matrix.py"), "utf8"), /"mcp" \/ "routes-cli\.mjs"/);
  assert.ok(existsSync(path.join(out, "engine", "mcp", "routes-cli.mjs")));
});

test("the workflows the docs tell people to copy ship with the package, and every example workflow is carried", () => {
  const out = staged();
  const source = path.resolve(here, "..", "..", "examples", "github-actions");
  assert.deepEqual(walk(path.join(out, "examples", "github-actions")).sort(), walk(source).sort());
});

test("the package ships the two traps runtime files and none of their tests, vectors or helpers", () => {
  const out = stage(path.join(mkdtempSync(path.join(tmpdir(), "snare-stage-")), "pkg"));
  const walk = (d, p = "") => readdirSync(path.join(d, p), { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(d, `${p}${e.name}/`) : [`${p}${e.name}`]));
  const runtime = walk(path.join(out, "engine", "runtime")).sort();
  assert.deepEqual(runtime, ["node/snare-traps.mjs", "python/snare_traps.py"]);
  assert.deepEqual(runtime.filter((f) => /(^|\/)test_|\.test\.mjs$|conftest\.py$|make-vectors\.mjs$/.test(f)), []);
});
