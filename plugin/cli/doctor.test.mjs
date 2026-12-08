import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { DOCTOR_USAGE, parseDoctorArgs, runDoctor } from "./doctor.mjs";
import { engineHome } from "./home.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const fresh = () => mkdtempSync(path.join(tmpdir(), "snare-doctor-"));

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
  mkdirSync(path.join(scanner, "src", "snare_scanner", "engines"), { recursive: true });
  writeFileSync(path.join(scanner, "pyproject.toml"), "[project]\nname = 'snare-scanner'\n");
  writeFileSync(path.join(scanner, "src", "snare_scanner", "engines", "providers.json"),
    JSON.stringify({ order: ["anthropic", "local", "none"], providers: {
      anthropic: { label: "Anthropic API key", kind: "key", key_env: "ANTHROPIC_API_KEY" },
      local: { label: "Local model", kind: "endpoint" }, none: { label: "None", kind: "none" } } }));
  if (venv) {
    const site = path.join(scanner, ".venv", "lib", "python3.12", "site-packages");
    mkdirSync(site, { recursive: true });
    writeFileSync(path.join(scanner, ".venv", "pyvenv.cfg"), "version_info = 3.12\n");
    writeFileSync(path.join(site, "_editable_impl_snare_scanner.pth"), path.join(scanner, "src"));
  }
  const repo = path.join(root, "repo");
  mkdirSync(path.join(repo, ".snare"), { recursive: true });
  if (localEnv !== undefined) writeFileSync(path.join(repo, ".snare", "local.env"), localEnv);
  if (scope) writeFileSync(path.join(repo, "snare.scope.toml"), scope);
  const harness = path.join(root, "e2e");
  mkdirSync(harness);
  const env = { PATH: bin, SNARE_SCANNER_DIR: scanner, SNARE_E2E_DIR: harness };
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
  const m = machine({ tools: GOOD, localEnv: "SNARE_MODEL_PROVIDER=none\nSNARE_A_USERNAME=ana@example.test\nSNARE_A_PASSWORD=ana-secret-pass\nSNARE_B_USERNAME=ben@example.test\nSNARE_B_PASSWORD=ben-secret-pass\n" });
  const r = run(m);
  assert.equal(r.code, 0);
  for (const c of r.checks) assert.notEqual(c.status === "MISSING" && c.required, true, c.id);
  assert.deepEqual(r.checks.filter((c) => c.required).map((c) => c.id), ["node", "uv", "engine", "browser"]);
  assert.match(r.text, /^Snare doctor/);
  assert.match(r.text, /Node\.js +required +OK +v24\.13\.1/);
  assert.match(r.text, /Test accounts A and B +optional +OK +SNARE_A_USERNAME, SNARE_A_PASSWORD, SNARE_B_USERNAME, SNARE_B_PASSWORD are set/);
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
  const none = run(machine({ tools: ["uv"], localEnv: "SNARE_MODEL_PROVIDER=none\n" }));
  assert.equal(row(none, "model").status, "NOT NEEDED");
  assert.match(row(none, "model").detail, /none/);
  const noKey = run(machine({ tools: ["uv"], localEnv: "SNARE_MODEL_PROVIDER=anthropic\n" }));
  assert.equal(row(noKey, "model").status, "MISSING");
  assert.match(row(noKey, "model").fix, /ANTHROPIC_API_KEY/);
  const m = machine({ tools: ["uv"], localEnv: "SNARE_MODEL_PROVIDER=anthropic\nANTHROPIC_API_KEY=sk-ant-supersecretvalue\n" });
  const keyed = run(m);
  assert.equal(row(keyed, "model").status, "OK");
  assert.doesNotMatch(JSON.stringify(keyed), /supersecretvalue/);
  const unknown = run(machine({ tools: ["uv"], localEnv: "SNARE_MODEL_PROVIDER=gpt\n" }));
  assert.equal(row(unknown, "model").status, "MISSING");
});

test("test accounts are reported by variable name only, never by value", () => {
  const m = machine({ tools: ["uv"], localEnv: "SNARE_A_USERNAME=ana@example.test\nSNARE_A_PASSWORD=ana-secret-pass\nSNARE_B_USERNAME=ben@example.test\n" });
  const r = run(m);
  const c = row(r, "accounts");
  assert.equal(c.status, "MISSING");
  assert.match(c.detail, /SNARE_B_PASSWORD/);
  assert.match(c.fix, /snare init --accounts/);
  assert.doesNotMatch(JSON.stringify(r), /ana-secret-pass|ana@example\.test|ben@example\.test/);
  const shell = run(machine({ tools: ["uv"] }), { env: { ...m.env, SNARE_A_USERNAME: "x", SNARE_A_PASSWORD: "y", SNARE_B_USERNAME: "z", SNARE_B_PASSWORD: "w" } });
  assert.equal(row(shell, "accounts").status, "OK");
});

test("local.env must not be tracked by git; with no file it is not needed", () => {
  const tracked = run(machine({ tools: ["uv"], localEnv: "SNARE_MODEL_PROVIDER=none\n", tracked: true }));
  assert.equal(row(tracked, "env-untracked").status, "MISSING");
  assert.match(row(tracked, "env-untracked").fix, /git rm --cached \.snare\/local\.env/);
  assert.equal(tracked.code, 0); // optional
  assert.equal(row(run(machine({ tools: ["uv"], localEnv: "SNARE_MODEL_PROVIDER=none\n" })), "env-untracked").status, "OK");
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
  assert.match(DOCTOR_USAGE, /snare doctor \[--json\]/);
  assert.doesNotMatch(DOCTOR_USAGE + text.text, /[–—]|\p{Extended_Pictographic}/u);
});

test("it sends nothing and installs nothing: only git ls-files and the browser dry run are spawned", () => {
  const m = machine({ tools: GOOD, localEnv: "SNARE_MODEL_PROVIDER=none\n" });
  run(m);
  for (const [cmd, ...args] of m.calls) {
    assert.ok(cmd === "git" ? args.includes("ls-files") : args.includes("--dry-run"), `${cmd} ${args.join(" ")}`);
  }
});

test("an installed package is checked in its per-user home: the bundled engine folder, the Python environment and the browser engine there", () => {
  const m = machine();
  const pkgDir = path.join(m.root, "pkg"), home = path.join(m.root, "home");
  mkdirSync(path.join(pkgDir, "engine", "scanner", "src", "snare_scanner", "engines"), { recursive: true });
  writeFileSync(path.join(pkgDir, "engine", "scanner", "pyproject.toml"), "[project]\nname = 'snare-scanner'\n");
  const env = { PATH: m.env.PATH, SNARE_HOME: home };
  const missing = run(m, { here: pkgDir, env });
  assert.equal(row(missing, "engine").status, "MISSING");
  assert.ok(row(missing, "engine").detail.includes(path.join(engineHome(env), "venv")), row(missing, "engine").detail);
  assert.ok(row(missing, "browser").detail.includes("not installed yet") || row(missing, "browser").status === "MISSING");
  const site = path.join(engineHome(env), "venv", "lib", "python3.12", "site-packages");
  mkdirSync(path.join(site, "snare_scanner"), { recursive: true });
  writeFileSync(path.join(engineHome(env), "venv", "pyvenv.cfg"), "version_info = 3.12\n");
  const found = run(m, { here: pkgDir, env });
  assert.equal(row(found, "engine").status, "OK");
  assert.ok(row(found, "engine").detail.includes(path.join(engineHome(env), "venv")));
});

test("a packaged install says snare try --yes for a missing browser; a copy of the repository keeps snare init", () => {
  const m = machine();
  const pkgDir = path.join(m.root, "pkg2"), home = path.join(m.root, "home2");
  mkdirSync(path.join(pkgDir, "engine", "scanner", "src", "snare_scanner", "engines"), { recursive: true });
  writeFileSync(path.join(pkgDir, "engine", "scanner", "pyproject.toml"), "[project]\nname = 'snare-scanner'\n");
  const r = run(m, { here: pkgDir, env: { PATH: m.env.PATH, SNARE_HOME: home } });
  assert.equal(row(r, "browser").status, "MISSING");
  assert.match(row(r, "browser").fix, /^snare try --yes \(the first run installs it in Snare's own folder, never in your repository\)$/);
  const repoCopy = run(machine({ tools: [], venv: false, shell: false }));
  assert.doesNotMatch(row(repoCopy, "browser").fix, /snare try/);
});

import { binDir } from "./home.mjs";

test("a tool Snare fetched into its own folder counts as found, and the row says where; the others say PATH", () => {
  const m = machine({ tools: ["uv"] });
  const env = { ...m.env, SNARE_HOME: path.join(m.root, "home") };
  const dir = binDir(engineHome(env));
  mkdirSync(dir, { recursive: true });
  for (const t of ["gitleaks", "katana"]) { writeFileSync(path.join(dir, t), "#!/bin/sh\n", { mode: 0o755 }); chmodSync(path.join(dir, t), 0o755); }
  const r = runDoctor({ cwd: m.repo, env, here, nodeVersion: "24.8.0", spawnSync: m.spawnSync });
  const row = (id) => r.checks.find((c) => c.id === id);
  assert.equal(row("gitleaks").status, "OK");
  assert.match(row("gitleaks").detail, /found in Snare's folder/);
  assert.equal(row("katana").status, "OK");
  assert.match(row("uv").detail, /found on PATH/);
  assert.equal(row("trivy").status, "MISSING");
});

test("a missing pinned tool also names the checksum-checked fetch; uv names snare try", () => {
  const m = machine({ tools: [] });
  const r = runDoctor({ cwd: m.repo, env: m.env, here, nodeVersion: "24.8.0", spawnSync: m.spawnSync });
  const row = (id) => r.checks.find((c) => c.id === id);
  assert.match(row("gitleaks").fix, /brew install gitleaks/);
  assert.match(row("gitleaks").fix, /snare init --tools gitleaks \(a pinned download, checksum checked, into Snare's own folder\)/);
  assert.match(row("uv").fix, /docs\.astral\.sh\/uv\//);
  assert.match(row("uv").fix, /snare try, which offers a pinned download/);
  assert.doesNotMatch(row("docker").fix, /--tools/); // Docker, the pentesting engine, ZAP and garak stay yours to install
});
test("the deep scan row is optional and OK when absent, garak has a row, and the docker row names both users of Docker", () => {
  const m = machine({ tools: ["uv"] });
  const env = { ...m.env, SNARE_HOME: path.join(m.root, "home") };
  const r = runDoctor({ cwd: m.repo, env, here, nodeVersion: "24.8.0", spawnSync: m.spawnSync });
  const row = (id) => r.checks.find((c) => c.id === id);
  assert.equal(row("deep-scan").required, false);
  assert.equal(row("deep-scan").status, "OK");
  assert.equal(row("deep-scan").name, "deep scan (optional)");
  assert.match(row("deep-scan").detail, /not installed \(optional; snare scan --deep installs it\)/);
  assert.match(row("garak").detail, /ai_feature lane/);
  assert.match(row("garak").fix, /uv tool install garak.*PyTorch/);
  assert.match(row("docker").detail, /runs ZAP and the pentesting engine's sandbox/);
  assert.doesNotMatch(DOCTOR_USAGE + r.checks.map((c) => `${c.name} ${c.detail} ${c.fix}`).join("\n"), /snare-deep-scan|deep_scan/i);
  assert.equal(r.code, 0);
});

test("a deep scan that is downloaded but not set up says how to finish; one that is set up reads installed", () => {
  const m = machine({ tools: ["uv"] });
  const home = path.join(m.root, "home");
  const folder = mkdtempSync(path.join(tmpdir(), "snare-deep-"));
  writeFileSync(path.join(folder, "pyproject.toml"), "");
  const env = { ...m.env, SNARE_HOME: home, SNARE_DEEP_SCAN_DIR: folder };
  const get = () => runDoctor({ cwd: m.repo, env, here, nodeVersion: "24.8.0", spawnSync: m.spawnSync }).checks.find((c) => c.id === "deep-scan");
  const python = readFileSync(path.resolve(here, "..", "..", "scanner", "src", "snare_scanner", "engines", "pentest_engine.py"), "utf8");
  const pin = JSON.parse(readFileSync(path.resolve(here, "..", "..", "scanner", "src", "snare_scanner", "deep_scan", "pin.json"), "utf8"));
  const half = get();
  assert.equal(half.status, "OK");
  assert.match(half.detail, /not set up yet/);
  assert.ok(half.fix.includes("snare scan --deep --install") && half.fix.includes("the pentesting engine's sandbox image") && !/snare-deep-scan|docker pull/i.test(half.fix), half.fix);
  const commit = pin.commit || /^COMMIT = .*"([0-9a-f]{40})"/m.exec(python)[1];
  const venv = path.join(home, "snare-security", "deep-scan", commit.slice(0, 12), "venv");
  mkdirSync(path.join(venv, "bin"), { recursive: true });
  writeFileSync(path.join(venv, "bin", "snare-deep-scan"), "#!/bin/sh\n", { mode: 0o755 });
  assert.match(get().detail, /^installed/);
  assert.equal(get().fix, "");
});

test("a deep scan install that is missing never makes the doctor fail", () => {
  const m = machine({ tools: GOOD });
  const r = run(m);
  assert.equal(row(r, "deep-scan").status, "OK");
  assert.equal(r.code, 0);
});

// The after-change playbook rows: optional, they install nothing and print only a fix command.
function agents({ folders = [], skillAt = [], mcp = {}, home = false } = {}) {
  const m = machine({ tools: GOOD });
  const base = home ? mkdtempSync(path.join(tmpdir(), "snare-home-")) : m.repo;
  for (const f of folders) mkdirSync(path.join(base, f), { recursive: true });
  for (const s of skillAt) {
    mkdirSync(path.join(m.repo, s, "snare-after-change"), { recursive: true });
    writeFileSync(path.join(m.repo, s, "snare-after-change", "SKILL.md"), "x");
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
  assert.match(row(r, "playbook-skill").fix, /snare init --yes --skills \.claude\/skills/);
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
  assert.match(skill.fix, /^snare init --yes --skills \.claude\/skills,\.agents\/skills/);
  assert.equal(mcp.status, "MISSING");
  assert.match(mcp.fix, /Claude Code: claude mcp add e2e -- npx e2e mcp\. Codex: codex mcp add e2e -- npx e2e mcp/);
  assert.equal(r.code, 0);
  assert.equal(m.calls.some(([c]) => ["snare", "npx", "claude", "codex"].includes(path.basename(String(c)))), false, "doctor runs none of the fix commands");
  assert.match(r.text, /After-change playbook skill +optional +MISSING +.*Fix: snare init --yes --skills/);
});

test("the skill and e2e's MCP, once present, read OK for each detected agent", () => {
  const m = agents({ folders: [".claude", ".cursor"], skillAt: [".claude/skills", ".agents/skills"], mcp: {
    ".mcp.json": JSON.stringify({ mcpServers: { e2e: { command: "npx", args: ["e2e", "mcp"] }, snare: { command: "snare", args: ["mcp"] } } }),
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
  mkdirSync(path.join(m.env.HOME, ".claude", "skills", "snare-after-change"), { recursive: true });
  writeFileSync(path.join(m.env.HOME, ".claude", "skills", "snare-after-change", "SKILL.md"), "x");
  writeFileSync(path.join(m.env.HOME, ".claude.json"), JSON.stringify({ projects: { "/x": { mcpServers: { e2e: { command: "npx", args: ["e2e", "mcp"], env: { TOKEN: "supersecret-token-value" } } } } } }));
  const r = run(m);
  assert.equal(row(r, "playbook-skill").status, "OK");
  assert.equal(row(r, "e2e-mcp").status, "OK");
  assert.doesNotMatch(JSON.stringify(r), /supersecret-token-value/);
});
