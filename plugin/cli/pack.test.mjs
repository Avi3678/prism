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
// Unpacked bytes. The attacker was about 3.1 MB and the whole package about 4.6 MB when it was added; a jump means something new got in.
const VENDOR_BUDGET = 3_500_000;
const PACKAGE_BUDGET = 5_700_000; // was 5_500_000: the traps runtime (two files, about 87 KB) and the traps scanner modules arrived

test("the staged package carries the engine and passes npm pack's own file list, offline, with nothing forbidden", () => {
  const out = stage(path.join(mkdtempSync(path.join(tmpdir(), "prism-stage-")), "pkg"));
  assert.equal(bundled(out), true);
  const pkg = JSON.parse(readFileSync(path.join(out, "package.json"), "utf8"));
  assert.equal(pkg.private, undefined);
  assert.equal(pkg.license, "Apache-2.0");
  assert.equal(pkg.engines.node, "^22.22.3 || >=24.8.0");
  const r = spawnSync(npm, ["pack", "--dry-run", "--json", "--ignore-scripts"], { cwd: out, encoding: "utf8",
    env: { ...process.env, npm_config_offline: "true", npm_config_update_notifier: "false" } });
  assert.equal(r.status, 0, r.stderr);
  const files = JSON.parse(r.stdout)[0].files.map((f) => f.path);
  for (const need of ["prism.mjs", "names.mjs", "home.mjs", "tools.mjs", "tools.lock.json", "doctor.mjs", "try.mjs", "try-traps.mjs", "guide.mjs", "guide/pages.json", "guide/quick-start.md", "LICENSE", "NOTICE", "README.md", "starters/prism.config.json", "skills/prism/SKILL.md", "skills/prism-attack-files/SKILL.md",
    "engine/scanner/pyproject.toml", "engine/scanner/uv.lock", "engine/scanner/src/prism_scanner/local.py",
    "engine/scanner/src/prism_scanner/engines/providers.json", "engine/e2e/package.json", "engine/e2e/package-lock.json",
    "engine/sample/server.py", "engine/sample/openapi.json", "engine/mcp/server.mjs", "engine/mcp/flow.mjs", "engine/mcp/matrix-tools.mjs", "engine/mcp/race-tools.mjs", "engine/mcp/lock-tools.mjs", "engine/mcp/request-tools.mjs",
    "engine/mcp/routes.mjs", "engine/mcp/routes-cli.mjs", "skills/prism-after-change/SKILL.md", "examples/github-actions/prism-pr.yml", "examples/github-actions/prism-fix.yml",
    "engine/scanner/src/prism_scanner/race.py", "engine/scanner/src/prism_scanner/matrix.py", "engine/scanner/src/prism_scanner/signin.py", "engine/scanner/src/prism_scanner/fix_brief.py",
    "engine/scanner/src/prism_scanner/fix_guard.py", "engine/scanner/src/prism_scanner/sarif_import.py", "engine/scanner/src/prism_scanner/lock_support/prism-lock.ts", "engine/loop/index.mjs", "hook.mjs", "engine/claude-code/hooks/stop.mjs", "engine/sample/attacks/private-data.md"]) assert.ok(files.includes(need), `missing ${need}`);
  const forbidden = files.filter((f) => /\.test\.mjs$|(^|\/)tests\/|Dockerfile|fly\.toml|\.prism\/|__pycache__|\.pyc$|node_modules|\.venv|(^|\/)\.env/.test(f));
  assert.deepEqual(forbidden, []);
});

test("staging refuses a folder that holds anything but an earlier staged package", () => {
  assert.throws(() => stage(here), /not empty and is not a staged package/);
  const out = stage(path.join(mkdtempSync(path.join(tmpdir(), "prism-stage-")), "pkg"));
  assert.equal(stage(out), out); // staging again into the same folder is fine
});

test("the source package stays private, so it is never published without its engine", () => {
  const pkg = JSON.parse(readFileSync(path.join(here, "package.json"), "utf8"));
  assert.equal(pkg.private, true);
  assert.equal(pkg.license, "Apache-2.0");
});

/** Every file under a folder, as paths from it with forward slashes. */
const walk = (folder, base = folder) => readdirSync(folder, { withFileTypes: true }).flatMap((e) =>
  e.isDirectory() ? walk(path.join(folder, e.name), base) : [path.relative(base, path.join(folder, e.name)).split(path.sep).join("/")]);
const staged = () => stage(path.join(mkdtempSync(path.join(tmpdir(), "prism-stage-")), "pkg"));

test("the package carries what the AI attacker needs to be installed and run, with its licence and Prism's change notices", () => {
  const strix = path.join(staged(), "engine", "vendor", "strix");
  const files = walk(strix);
  for (const need of ["pyproject.toml", "uv.lock", "LICENSE", "README.md", "PRISM-CHANGES.md", "PRISM-UPSTREAM.md", "scripts/tui_sidecar_hook.py",
    "strix/__init__.py", "strix/interface/main.py", "strix/interface/cli.py", "strix/interface/tui/live_view.py", "strix/report/prism_evidence.py",
    "strix/tools/reporting/tool.py", "strix/agents/prompts/system_prompt.jinja", "strix/skills/__init__.py"]) assert.ok(files.includes(need), `missing ${need}`);
  // What the build backend reads when `uv sync` installs this folder: the readme, the build hook and the packaged folder.
  const toml = readFileSync(path.join(strix, "pyproject.toml"), "utf8");
  assert.ok(files.includes(/^readme = "([^"]+)"/m.exec(toml)[1]));
  assert.ok(files.includes(/\[tool\.hatch\.build\.targets\.wheel\.hooks\.custom\]\npath = "([^"]+)"/.exec(toml)[1]));
  assert.match(toml, /^packages = \["strix"\]$/m);
});

test("every file of the vendored strix/ folder is carried unchanged, except the terminal UI's Go source and the viewer's web files", () => {
  const strix = path.join(staged(), "engine", "vendor", "strix");
  const source = path.resolve(here, "..", "..", "vendor", "strix");
  const left = /^strix\/interface\/(tui\/(cmd\/|internal\/|go\.mod$|go\.sum$|osv-scanner\.toml$)|viewer\/(frontend|static)\/)|__pycache__|\.pyc$|(^|\/)\.DS_Store$/;
  const want = walk(path.join(source, "strix")).map((f) => `strix/${f}`).filter((f) => !left.test(f)).sort();
  assert.deepEqual(walk(strix).filter((f) => f.startsWith("strix/")).sort(), want);
  for (const f of walk(strix)) assert.ok(readFileSync(path.join(strix, f)).equals(readFileSync(path.join(source, f))), `changed: ${f}`);
});

test("the package leaves out the attacker's tests, docs, benchmarks, containers, Go and web sources, and keeps within its size budget", () => {
  const out = staged();
  const strix = path.join(out, "engine", "vendor", "strix");
  for (const gone of ["tests", "docs", "benchmarks", "containers", "skills", "Makefile", "strix.spec", "osv-scanner.toml",
    "strix/interface/tui/cmd", "strix/interface/tui/internal", "strix/interface/viewer/frontend", "strix/interface/viewer/static"]) {
    assert.equal(existsSync(path.join(strix, gone)), false, gone);
  }
  // prism lock's own shared checks are TypeScript on purpose (e2e runs them): the one .ts file that must ship.
  assert.ok(existsSync(path.join(out, "engine", "scanner", "src", "prism_scanner", "lock_support", "prism-lock.ts")));
  assert.deepEqual(walk(out).filter((f) => !f.endsWith("lock_support/prism-lock.ts")).filter((f) => /\.go$|\.tsx?$|(^|\/)go\.(mod|sum)$|(^|\/)\.npmrc$|(^|\/)\.gitignore$|osv-scanner\.toml$/.test(f)), []);
  const size = (files, base) => files.reduce((n, f) => n + statSync(path.join(base, f)).size, 0);
  const vendor = size(walk(strix), strix), all = size(walk(out), out);
  assert.ok(vendor < VENDOR_BUDGET, `the attacker is ${vendor} bytes`);
  assert.ok(all < PACKAGE_BUDGET, `the package is ${all} bytes`);
});

test("npm pack drops nothing that was staged, so the attacker arrives whole", () => {
  const out = staged();
  const r = spawnSync(npm, ["pack", "--dry-run", "--json", "--ignore-scripts"], { cwd: out, encoding: "utf8",
    env: { ...process.env, npm_config_offline: "true", npm_config_update_notifier: "false" } });
  assert.equal(r.status, 0, r.stderr);
  const packed = new Set(JSON.parse(r.stdout)[0].files.map((f) => f.path));
  assert.deepEqual(walk(out).filter((f) => !packed.has(f)), []);
});

test("the NOTICE that ships says the package carries the attacker and what it leaves out", () => {
  const notice = readFileSync(path.join(staged(), "NOTICE"), "utf8").replace(/\s+/g, " ");
  assert.match(notice, /engine\/vendor\/strix/);
  assert.match(notice, /Apache License, Version 2\.0/);
  assert.match(notice, /leaves out .*tests.*Go source.*viewer/);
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
  assert.match(readFileSync(path.join(out, "engine", "scanner", "src", "prism_scanner", "matrix.py"), "utf8"), /"mcp" \/ "routes-cli\.mjs"/);
  assert.ok(existsSync(path.join(out, "engine", "mcp", "routes-cli.mjs")));
});

test("the workflows the docs tell people to copy ship with the package, and every example workflow is carried", () => {
  const out = staged();
  const source = path.resolve(here, "..", "..", "examples", "github-actions");
  assert.deepEqual(walk(path.join(out, "examples", "github-actions")).sort(), walk(source).sort());
});

test("the package ships the two traps runtime files and none of their tests, vectors or helpers", () => {
  const out = stage(path.join(mkdtempSync(path.join(tmpdir(), "prism-stage-")), "pkg"));
  const walk = (d, p = "") => readdirSync(path.join(d, p), { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(d, `${p}${e.name}/`) : [`${p}${e.name}`]));
  const runtime = walk(path.join(out, "engine", "runtime")).sort();
  assert.deepEqual(runtime, ["node/prism-traps.mjs", "python/prism_traps.py"]);
  assert.deepEqual(runtime.filter((f) => /(^|\/)test_|\.test\.mjs$|conftest\.py$|make-vectors\.mjs$/.test(f)), []);
});
