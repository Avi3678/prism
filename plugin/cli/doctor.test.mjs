import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { DOCTOR_USAGE, parseDoctorArgs, runDoctor } from "./doctor.mjs";
import { engineHome } from "./home.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const fresh = () => mkdtempSync(path.join(tmpdir(), "prism-doctor-"));

/** A fake machine: a PATH folder holding the named fake programs, an engine folder, a Playwright cache and a repository folder. */
function machine({ tools = [], venv = true, shell = true, localEnv, tracked = false, scope } = {}) {
  const root = fresh();
  const bin = path.join(root, "bin");
  mkdirSync(bin);
  for (const t of tools) {
    writeFileSync(path.join(bin, t), "#!/bin/sh\nexit 0\n");
    chmodSync(path.join(bin, t), 0o755);
  }
  const scanner = path.join(root, "scanner");
  mkdirSync(path.join(scanner, "src", "prism_scanner", "engines"), { recursive: true });
  writeFileSync(path.join(scanner, "pyproject.toml"), "[project]\nname = 'prism-scanner'\n");
  writeFileSync(path.join(scanner, "src", "prism_scanner", "engines", "providers.json"),
    JSON.stringify({ order: ["anthropic", "local", "none"], providers: {
      anthropic: { label: "Anthropic API key", kind: "key", key_env: "ANTHROPIC_API_KEY" },
      local: { label: "Local model", kind: "endpoint" }, none: { label: "None", kind: "none" } } }));
  if (venv) {
    const site = path.join(scanner, ".venv", "lib", "python3.12", "site-packages");
    mkdirSync(site, { recursive: true });
    writeFileSync(path.join(scanner, ".venv", "pyvenv.cfg"), "version_info = 3.12\n");
    writeFileSync(path.join(site, "_editable_impl_prism_scanner.pth"), path.join(scanner, "src"));
  }
  const repo = path.join(root, "repo");
  mkdirSync(path.join(repo, ".prism"), { recursive: true });
  if (localEnv !== undefined) writeFileSync(path.join(repo, ".prism", "local.env"), localEnv);
  if (scope) writeFileSync(path.join(repo, "prism.scope.toml"), scope);
  const harness = path.join(root, "e2e");
  mkdirSync(harness);
  const env = { PATH: bin, PRISM_SCANNER_DIR: scanner, PRISM_E2E_DIR: harness };
  // Playwright is asked where its browser goes (a dry run). The fake answers with a folder that holds the shell, or not.
  const cache = path.join(root, "cache");
  const location = path.join(cache, "chromium_headless_shell-1248");
  if (shell) {
    mkdirSync(location, { recursive: true });
    writeFileSync(path.join(location, "INSTALLATION_COMPLETE"), "");
    mkdirSync(path.join(location, "chrome-headless-shell-mac"));
    writeFileSync(path.join(location, "chrome-headless-shell-mac", process.platform === "win32" ? "chrome-headless-shell.exe" : "chrome-headless-shell"), "");
  }
  mkdirSync(path.join(harness, "node_modules", "playwright-core"), { recursive: true });
  writeFileSync(path.join(harness, "node_modules", "playwright-core", "cli.js"), "");
  const calls = [];
  const spawnSync = (cmd, args) => {
    calls.push([cmd, ...args]);
    if (cmd === "git") return { status: tracked ? 0 : 1 };
    return { status: 0, stdout: `browser: chromium-headless-shell 1248\n  playwright chromium-headless-shell v1248\n  Install location:    ${location}\n  Download url: https://example.test/x\n` };
  };
  return { env, repo, spawnSync, calls, root };
}

const GOOD = ["uv", "gitleaks", "osv-scanner", "trivy", "nuclei", "docker", "k6"];
const run = (m, over = {}) => runDoctor({ cwd: m.repo, env: m.env, here, spawnSync: m.spawnSync, nodeVersion: "24.13.1", ...over });
const row = (result, id) => result.checks.find((c) => c.id === id);

test("a machine with everything reads OK in one table and exits 0", () => {
  const m = machine({ tools: GOOD, localEnv: "PRISM_MODEL_PROVIDER=none\nPRISM_A_USERNAME=ana@example.test\nPRISM_A_PASSWORD=ana-secret-pass\nPRISM_B_USERNAME=ben@example.test\nPRISM_B_PASSWORD=ben-secret-pass\n" });
  const r = run(m);
  assert.equal(r.code, 0);
  for (const c of r.checks) assert.notEqual(c.status === "MISSING" && c.required, true, c.id);
  assert.deepEqual(r.checks.filter((c) => c.required).map((c) => c.id), ["node", "uv", "engine", "browser"]);
  assert.match(r.text, /^Prism doctor/);
  assert.match(r.text, /Node\.js +required +OK +v24\.13\.1/);
  assert.match(r.text, /Test accounts A and B +optional +OK +PRISM_A_USERNAME, PRISM_A_PASSWORD, PRISM_B_USERNAME, PRISM_B_PASSWORD are set/);
  assert.match(r.text, /Every required check is OK\. Exit code 0\.\nNext step: /);
});

test("a missing required check exits 2 and each row carries its plain fix", () => {
  const m = machine({ tools: [], venv: false, shell: false });
  const r = run(m, { nodeVersion: "22.22.0" });
  assert.equal(r.code, 2);
  assert.equal(row(r, "node").status, "MISSING");
  assert.match(row(r, "node").fix, /Node\.js 24/);
  assert.match(row(r, "node").detail, /\^22\.22\.3 \|\| >=24\.8\.0/);
  assert.equal(row(r, "uv").status, "MISSING");
  assert.match(row(r, "uv").fix, /https:\/\/docs\.astral\.sh\/uv\//);
  assert.equal(row(r, "engine").status, "MISSING");
  assert.match(row(r, "engine").fix, /uv sync --frozen --project /);
  assert.equal(row(r, "browser").status, "MISSING");
  assert.match(row(r, "browser").fix, /playwright-core install chromium-headless-shell/);
  assert.match(r.text, /4 required checks are missing\. Exit code 2\.\nNext step: /);
});

test("optional scanners and k6 never change the exit code and show their install hints", () => {
  const m = machine({ tools: ["uv"] });
  const r = run(m);
  assert.equal(r.code, 0);
  for (const [id, hint] of [["gitleaks", /brew install gitleaks/], ["osv-scanner", /brew install osv-scanner/], ["trivy", /brew install trivy/],
    ["nuclei", /brew install nuclei.*nuclei -update-templates/], ["katana", /github\.com\/projectdiscovery\/katana\/releases/], ["schemathesis", /uv tool install schemathesis/], ["docker", /install Docker, then run docker pull ghcr\.io\/zaproxy\/zaproxy:stable/],
    ["k6", /brew install k6/]]) {
    const c = row(r, id);
    assert.equal(c.status, "MISSING", id);
    assert.equal(c.required, false, id);
    assert.match(c.fix, hint, id);
  }
  assert.match(r.text, /gitleaks +optional +MISSING +.*Fix: brew install gitleaks/);
});

test("the model choice: none or unset is fine, a key model needs its key, and no value is ever printed", () => {
  const unset = run(machine({ tools: ["uv"] }));
  assert.equal(row(unset, "model").status, "NOT NEEDED");
  const none = run(machine({ tools: ["uv"], localEnv: "PRISM_MODEL_PROVIDER=none\n" }));
  assert.equal(row(none, "model").status, "NOT NEEDED");
  assert.match(row(none, "model").detail, /none/);
  const noKey = run(machine({ tools: ["uv"], localEnv: "PRISM_MODEL_PROVIDER=anthropic\n" }));
  assert.equal(row(noKey, "model").status, "MISSING");
  assert.match(row(noKey, "model").fix, /ANTHROPIC_API_KEY/);
  const m = machine({ tools: ["uv"], localEnv: "PRISM_MODEL_PROVIDER=anthropic\nANTHROPIC_API_KEY=sk-ant-supersecretvalue\n" });
  const keyed = run(m);
  assert.equal(row(keyed, "model").status, "OK");
  assert.doesNotMatch(JSON.stringify(keyed), /supersecretvalue/);
  const unknown = run(machine({ tools: ["uv"], localEnv: "PRISM_MODEL_PROVIDER=gpt\n" }));
  assert.equal(row(unknown, "model").status, "MISSING");
});

test("test accounts are reported by variable name only, never by value", () => {
  const m = machine({ tools: ["uv"], localEnv: "PRISM_A_USERNAME=ana@example.test\nPRISM_A_PASSWORD=ana-secret-pass\nPRISM_B_USERNAME=ben@example.test\n" });
  const r = run(m);
  const c = row(r, "accounts");
  assert.equal(c.status, "MISSING");
  assert.match(c.detail, /PRISM_B_PASSWORD/);
  assert.match(c.fix, /prism init --accounts/);
  assert.doesNotMatch(JSON.stringify(r), /ana-secret-pass|ana@example\.test|ben@example\.test/);
  const shell = run(machine({ tools: ["uv"] }), { env: { ...m.env, PRISM_A_USERNAME: "x", PRISM_A_PASSWORD: "y", PRISM_B_USERNAME: "z", PRISM_B_PASSWORD: "w" } });
  assert.equal(row(shell, "accounts").status, "OK");
});

test("local.env must not be tracked by git; with no file it is not needed", () => {
  const tracked = run(machine({ tools: ["uv"], localEnv: "PRISM_MODEL_PROVIDER=none\n", tracked: true }));
  assert.equal(row(tracked, "env-untracked").status, "MISSING");
  assert.match(row(tracked, "env-untracked").fix, /git rm --cached \.prism\/local\.env/);
  assert.equal(tracked.code, 0); // optional
  assert.equal(row(run(machine({ tools: ["uv"], localEnv: "PRISM_MODEL_PROVIDER=none\n" })), "env-untracked").status, "OK");
  assert.equal(row(run(machine({ tools: ["uv"] })), "env-untracked").status, "NOT NEEDED");
});

test("--json prints the same result as JSON; help and bad flags are plain", () => {
  const m = machine({ tools: GOOD });
  const text = run(m);
  const json = run(m, { json: true });
  const parsed = JSON.parse(json.text);
  assert.equal(parsed.code, text.code);
  assert.equal(parsed.ok, true);
  assert.deepEqual(parsed.checks, text.checks);
  assert.deepEqual(parseDoctorArgs(["--json"]), { json: true });
  assert.deepEqual(parseDoctorArgs([]), { json: false });
  assert.match(parseDoctorArgs(["--fix"]).error, /Unknown option --fix/);
  assert.match(DOCTOR_USAGE, /prism doctor \[--json\]/);
  assert.doesNotMatch(DOCTOR_USAGE + text.text, /[–—]|\p{Extended_Pictographic}/u);
});

test("it sends nothing and installs nothing: only git ls-files and the browser dry run are spawned", () => {
  const m = machine({ tools: GOOD, localEnv: "PRISM_MODEL_PROVIDER=none\n" });
  run(m);
  for (const [cmd, ...args] of m.calls) {
    assert.ok(cmd === "git" ? args.includes("ls-files") : args.includes("--dry-run"), `${cmd} ${args.join(" ")}`);
  }
});

test("an installed package is checked in its per-user home: the bundled engine folder, the Python environment and the browser engine there", () => {
  const m = machine();
  const pkgDir = path.join(m.root, "pkg"), home = path.join(m.root, "home");
  mkdirSync(path.join(pkgDir, "engine", "scanner", "src", "prism_scanner", "engines"), { recursive: true });
  writeFileSync(path.join(pkgDir, "engine", "scanner", "pyproject.toml"), "[project]\nname = 'prism-scanner'\n");
  const env = { PATH: m.env.PATH, PRISM_HOME: home };
  const missing = run(m, { here: pkgDir, env });
  assert.equal(row(missing, "engine").status, "MISSING");
  assert.ok(row(missing, "engine").detail.includes(path.join(engineHome(env), "venv")), row(missing, "engine").detail);
  assert.ok(row(missing, "browser").detail.includes("not installed yet") || row(missing, "browser").status === "MISSING");
  const site = path.join(engineHome(env), "venv", "lib", "python3.12", "site-packages");
  mkdirSync(path.join(site, "prism_scanner"), { recursive: true });
  writeFileSync(path.join(engineHome(env), "venv", "pyvenv.cfg"), "version_info = 3.12\n");
  const found = run(m, { here: pkgDir, env });
  assert.equal(row(found, "engine").status, "OK");
  assert.ok(row(found, "engine").detail.includes(path.join(engineHome(env), "venv")));
});

test("a packaged install says prism try --yes for a missing browser; a copy of the repository keeps prism init", () => {
  const m = machine();
  const pkgDir = path.join(m.root, "pkg2"), home = path.join(m.root, "home2");
  mkdirSync(path.join(pkgDir, "engine", "scanner", "src", "prism_scanner", "engines"), { recursive: true });
  writeFileSync(path.join(pkgDir, "engine", "scanner", "pyproject.toml"), "[project]\nname = 'prism-scanner'\n");
  const r = run(m, { here: pkgDir, env: { PATH: m.env.PATH, PRISM_HOME: home } });
  assert.equal(row(r, "browser").status, "MISSING");
  assert.match(row(r, "browser").fix, /^prism try --yes \(the first run installs it in Prism's own folder, never in your repository\)$/);
  const repoCopy = run(machine({ tools: [], venv: false, shell: false }));
  assert.doesNotMatch(row(repoCopy, "browser").fix, /prism try/);
});

import { binDir } from "./home.mjs";

test("a tool Prism fetched into its own folder counts as found, and the row says where; the others say PATH", () => {
  const m = machine({ tools: ["uv"] });
  const env = { ...m.env, PRISM_HOME: path.join(m.root, "home") };
  const dir = binDir(engineHome(env));
  mkdirSync(dir, { recursive: true });
  for (const t of ["gitleaks", "katana"]) { writeFileSync(path.join(dir, t), "#!/bin/sh\n", { mode: 0o755 }); chmodSync(path.join(dir, t), 0o755); }
  const r = runDoctor({ cwd: m.repo, env, here, nodeVersion: "24.8.0", spawnSync: m.spawnSync });
  const row = (id) => r.checks.find((c) => c.id === id);
  assert.equal(row("gitleaks").status, "OK");
  assert.match(row("gitleaks").detail, /found in Prism's folder/);
  assert.equal(row("katana").status, "OK");
  assert.match(row("uv").detail, /found on PATH/);
  assert.equal(row("trivy").status, "MISSING");
});

test("a missing pinned tool also names the checksum-checked fetch; uv names prism try", () => {
  const m = machine({ tools: [] });
  const r = runDoctor({ cwd: m.repo, env: m.env, here, nodeVersion: "24.8.0", spawnSync: m.spawnSync });
  const row = (id) => r.checks.find((c) => c.id === id);
  assert.match(row("gitleaks").fix, /brew install gitleaks/);
  assert.match(row("gitleaks").fix, /prism init --tools gitleaks \(a pinned download, checksum checked, into Prism's own folder\)/);
  assert.match(row("uv").fix, /docs\.astral\.sh\/uv\//);
  assert.match(row("uv").fix, /prism try, which offers a pinned download/);
  assert.doesNotMatch(row("docker").fix, /--tools/); // Docker, Strix, ZAP and garak stay yours to install
});
test("strix and garak have rows with how to install them yourself, and the docker row names both users of Docker", () => {
  const m = machine({ tools: ["uv"] });
  const env = { ...m.env, PRISM_HOME: path.join(m.root, "home") };
  const r = runDoctor({ cwd: m.repo, env, here, nodeVersion: "24.8.0", spawnSync: m.spawnSync });
  const row = (id) => r.checks.find((c) => c.id === id);
  const python = readFileSync(path.resolve(here, "..", "..", "scanner", "src", "prism_scanner", "engines", "strix.py"), "utf8");
  const image = /^IMAGE = "([^"]+)"/m.exec(python)[1], commit = /^COMMIT = "([^"]+)"/m.exec(python)[1];
  const venv = path.join(m.root, "home", "prism-security", "strix", commit.slice(0, 12), "venv");
  const vendor = path.resolve(here, "..", "..", "vendor", "strix");
  assert.equal(row("strix").required, false);
  assert.match(row("strix").detail, /pentest lane/);
  assert.ok(row("strix").fix.includes(`env -u UV_NO_EDITABLE UV_PROJECT_ENVIRONMENT=${venv} uv sync --frozen --no-dev --project ${vendor}`), row("strix").fix);
  assert.ok(row("strix").fix.includes(`docker pull ${image}`) && row("strix").fix.includes("prism attacker setup"));
  assert.doesNotMatch(row("strix").fix, /pipx|1\.7\.0|1\.3\.0/);
  // installed from the vendored copy: found in its own environment, not on PATH
  mkdirSync(path.join(venv, "bin"), { recursive: true });
  writeFileSync(path.join(venv, "bin", "strix"), "#!/bin/sh\n", { mode: 0o755 });
  const there = runDoctor({ cwd: m.repo, env, here, nodeVersion: "24.8.0", spawnSync: m.spawnSync }).checks.find((c) => c.id === "strix");
  assert.equal(there.status, "OK");
  const spaced = runDoctor({ cwd: m.repo, env: { ...m.env, PRISM_HOME: path.join(m.root, "my home") }, here, nodeVersion: "24.8.0", spawnSync: m.spawnSync }).checks.find((c) => c.id === "strix");
  assert.ok(spaced.fix.includes(`UV_PROJECT_ENVIRONMENT='${path.join(m.root, "my home")}`), spaced.fix);
  assert.match(row("garak").detail, /ai_feature lane/);
  assert.match(row("garak").fix, /uv tool install garak.*PyTorch/);
  assert.match(row("docker").detail, /runs ZAP and the Strix sandbox/);
  assert.equal(r.code, 0);
});

test("in an installed package the AI attacker row finds the copy the package carries, with the install command for that folder", () => {
  const m = machine({ tools: ["uv"] });
  const env = { ...m.env, PRISM_HOME: path.join(m.root, "home") };
  const pkgDir = mkdtempSync(path.join(tmpdir(), "prism-installed-"));
  mkdirSync(path.join(pkgDir, "engine", "scanner"), { recursive: true });
  writeFileSync(path.join(pkgDir, "engine", "scanner", "pyproject.toml"), "");
  const strixRow = () => runDoctor({ cwd: m.repo, env: { ...env, PRISM_SCANNER_DIR: path.resolve(here, "..", "..", "scanner") }, here: pkgDir,
    nodeVersion: "24.8.0", spawnSync: m.spawnSync }).checks.find((c) => c.id === "strix");
  const gone = strixRow();
  assert.equal(gone.status, "MISSING");
  assert.match(gone.fix, /Reinstall Prism/);
  const copy = path.join(pkgDir, "engine", "vendor", "strix");
  mkdirSync(copy, { recursive: true });
  writeFileSync(path.join(copy, "pyproject.toml"), "");
  const there = strixRow();
  assert.match(there.detail, /not installed yet/);
  assert.ok(there.fix.includes(`uv sync --frozen --no-dev --project ${copy}`), there.fix);
});

// The after-change playbook rows: optional, they install nothing and print only a fix command.
function agents({ folders = [], skillAt = [], mcp = {}, home = false } = {}) {
  const m = machine({ tools: GOOD });
  const base = home ? mkdtempSync(path.join(tmpdir(), "prism-home-")) : m.repo;
  for (const f of folders) mkdirSync(path.join(base, f), { recursive: true });
  for (const s of skillAt) {
    mkdirSync(path.join(m.repo, s, "prism-after-change"), { recursive: true });
    writeFileSync(path.join(m.repo, s, "prism-after-change", "SKILL.md"), "x");
  }
  for (const [file, text] of Object.entries(mcp)) {
    mkdirSync(path.dirname(path.join(m.repo, file)), { recursive: true });
    writeFileSync(path.join(m.repo, file), text);
  }
  return { ...m, env: home ? { ...m.env, HOME: base } : m.env };
}

test("with no coding agent found the playbook rows are NOT NEEDED and say how to add it", () => {
  const r = run(agents());
  assert.equal(row(r, "playbook-skill").status, "NOT NEEDED");
  assert.match(row(r, "playbook-skill").fix, /prism init --yes --skills \.claude\/skills/);
  assert.equal(row(r, "e2e-mcp").status, "NOT NEEDED");
  assert.equal(r.code, 0);
});

test("a detected agent without the skill or e2e's MCP is MISSING with the one command, and nothing is installed", () => {
  const m = agents({ folders: [".claude", ".codex"] });
  const r = run(m);
  const skill = row(r, "playbook-skill"), mcp = row(r, "e2e-mcp");
  assert.equal(skill.status, "MISSING");
  assert.equal(skill.required, false);
  assert.match(skill.detail, /Claude Code: not installed; Codex: not installed/);
  assert.match(skill.fix, /^prism init --yes --skills \.claude\/skills,\.agents\/skills/);
  assert.equal(mcp.status, "MISSING");
  assert.match(mcp.fix, /Claude Code: claude mcp add e2e -- npx e2e mcp\. Codex: codex mcp add e2e -- npx e2e mcp/);
  assert.equal(r.code, 0);
  assert.equal(m.calls.some(([c]) => ["prism", "npx", "claude", "codex"].includes(path.basename(String(c)))), false, "doctor runs none of the fix commands");
  assert.match(r.text, /After-change playbook skill +optional +MISSING +.*Fix: prism init --yes --skills/);
});

test("the skill and e2e's MCP, once present, read OK for each detected agent", () => {
  const m = agents({ folders: [".claude", ".cursor"], skillAt: [".claude/skills", ".agents/skills"], mcp: {
    ".mcp.json": JSON.stringify({ mcpServers: { e2e: { command: "npx", args: ["e2e", "mcp"] }, prism: { command: "prism", args: ["mcp"] } } }),
    ".cursor/mcp.json": JSON.stringify({ mcpServers: { e2e: { command: "e2e", args: ["mcp"] } } }) } });
  const r = run(m);
  assert.equal(row(r, "playbook-skill").status, "OK");
  assert.match(row(r, "playbook-skill").detail, /Claude Code: installed; Cursor: installed/);
  assert.equal(row(r, "e2e-mcp").status, "OK");
  assert.match(row(r, "e2e-mcp").detail, /Claude Code: registered; Cursor: registered/);
});

test("an MCP server that is not e2e's mcp command does not count, and a Codex TOML entry does", () => {
  const other = run(agents({ folders: [".claude"], mcp: { ".mcp.json": JSON.stringify({ mcpServers: { e2e: { command: "npx", args: ["something-else"] }, mcp: { command: "mcp" } } }) } }));
  assert.equal(row(other, "e2e-mcp").status, "MISSING");
  const toml = run(agents({ folders: [".codex"], mcp: { ".codex/config.toml": '[mcp_servers.e2e]\ncommand = "npx"\nargs = ["e2e", "mcp"]\n' } }));
  assert.equal(row(toml, "e2e-mcp").status, "OK");
});

test("agents and the skill in the home folder count too, and no config value is ever printed", () => {
  const m = agents({ folders: [".claude"], home: true });
  mkdirSync(path.join(m.env.HOME, ".claude", "skills", "prism-after-change"), { recursive: true });
  writeFileSync(path.join(m.env.HOME, ".claude", "skills", "prism-after-change", "SKILL.md"), "x");
  writeFileSync(path.join(m.env.HOME, ".claude.json"), JSON.stringify({ projects: { "/x": { mcpServers: { e2e: { command: "npx", args: ["e2e", "mcp"], env: { TOKEN: "supersecret-token-value" } } } } } }));
  const r = run(m);
  assert.equal(row(r, "playbook-skill").status, "OK");
  assert.equal(row(r, "e2e-mcp").status, "OK");
  assert.doesNotMatch(JSON.stringify(r), /supersecret-token-value/);
});
