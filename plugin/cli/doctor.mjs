// prism doctor: one table of what this machine has and lacks for Prism, each row OK, MISSING or NOT NEEDED with its plain fix.
// It sends nothing over the network and installs nothing: it looks at your PATH, Prism's own folders, the settings file and git.
// Exit code 0 when every required check is OK, 2 when a required one is missing. Test account values and keys are never printed.
import { spawnSync as nodeSpawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { scannerDir } from "./attack.mjs";
import { ENV_FILE, readEnvValues } from "./envfile.mjs";
import { browserStatus, harnessDir, nodeSupported, readProviders } from "./harness.mjs";
import { binDir, bundled, engineHome, onPath } from "./home.mjs";
import { BIN_NAME } from "./names.mjs";
import { LOCK } from "./tools.mjs";
import { nextStep, setupChecks } from "./register.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const NODE_SPEC = "^22.22.3 || >=24.8.0";
const UV_FIX = "Install uv from https://docs.astral.sh/uv/ and run prism doctor again. Or run prism try, which offers a pinned download, checksum checked, into Prism's own folder.";
const FETCHABLE = new Set(Object.keys(LOCK.tools));
const ACCOUNT_KEYS = ["PRISM_A_USERNAME", "PRISM_A_PASSWORD", "PRISM_B_USERNAME", "PRISM_B_PASSWORD"];

export const DOCTOR_USAGE = `Usage: prism doctor [--json]

Checks this machine for what Prism needs and prints one table: each row is OK, MISSING or NOT NEEDED, with the fix on the same line.
Required: Node.js, uv, Prism's Python engine environment and the headless Chromium shell. Everything else is optional: the after-change playbook skill and e2e's MCP for the coding agents found here (it prints the one command to add each and never runs it), whether prism setup has registered Prism with each of them and whether that registration is current,, the scanners
(gitleaks, osv-scanner, trivy, nuclei, katana, schemathesis, garak, docker for ZAP and the Strix sandbox), Prism's own copy of the AI attacker, k6 for the swarm, your model choice, test accounts A and B, and keeping
.prism/local.env out of git. It sends nothing over the network and installs nothing. Exit code 0 when every required check is OK,
2 when a required one is missing. --json prints the same result as JSON, for an agent or a bug report (it holds names, never values).`;

export function parseDoctorArgs(args) {
  const flags = { json: false };
  for (const a of args) {
    if (a === "--json") flags.json = true;
    else return { error: `Unknown option ${a}.` };
  }
  return flags;
}

export { onPath };

/** Where a program is: "path" (your own PATH wins), "folder" (Prism's tool folder, fetched with your yes), or null. */
function locate(name, env) {
  if (onPath(name, env.PATH)) return "path";
  return onPath(name, binDir(engineHome(env))) ? "folder" : null;
}
const where = (w) => (w === "folder" ? "found in Prism's folder" : w === "path" ? "found on PATH" : "not found on PATH");
const fetchHint = (tool) => (FETCHABLE.has(tool) ? ` Or let Prism fetch it: prism init --tools ${tool} (a pinned download, checksum checked, into Prism's own folder).` : "");

/** Where the Python environment lives: the per-user folder in an installed package (as home.mjs:engineEnv sets it), else scanner/.venv. */
function venvDir(env, here, scanner) {
  return bundled(here) ? (env.UV_PROJECT_ENVIRONMENT || path.join(engineHome(env), "venv")) : path.join(scanner, ".venv");
}

function engineEnvironment(venv) {
  if (!existsSync(path.join(venv, "pyvenv.cfg"))) return false;
  const libs = [path.join(venv, "Lib", "site-packages"), ...(existsSync(path.join(venv, "lib")) ? readdirSync(path.join(venv, "lib")).map((d) => path.join(venv, "lib", d, "site-packages")) : [])];
  return libs.some((site) => {
    try {
      return readdirSync(site).some((n) => /^_?(editable_impl_)?prism_scanner/.test(n));
    } catch {
      return false;
    }
  });
}

const SCANNERS = [
  ["gitleaks", "secrets lane", "brew install gitleaks, or a release from https://github.com/gitleaks/gitleaks/releases"],
  ["osv-scanner", "deps lane", "brew install osv-scanner, or https://google.github.io/osv-scanner/installation/"],
  ["trivy", "config lane", "brew install trivy, or https://trivy.dev/latest/getting-started/installation/"],
  ["nuclei", "web lane", "brew install nuclei, or a release from https://github.com/projectdiscovery/nuclei/releases, then run nuclei -update-templates once yourself"],
  ["katana", "spider lane", "a release from https://github.com/projectdiscovery/katana/releases, or go install github.com/projectdiscovery/katana/cmd/katana@latest"],
  ["schemathesis", "api lane", "uv tool install schemathesis (or pipx install schemathesis)"],
  ["garak", "ai_feature lane", "uv tool install garak (large: it brings PyTorch)"],
  ["docker", "zap lane", "install Docker, then run docker pull ghcr.io/zaproxy/zaproxy:stable yourself"],
];

// The AI attacker (the pentest lane) runs Prism's own vendored copy, in an environment of its own. These three mirror
// scanner/src/prism_scanner/engines/strix.py (IMAGE, COMMIT, venv_dir and install_command); a test holds them to it.
const STRIX_IMAGE = "ghcr.io/usestrix/strix-sandbox:1.4.1";
const STRIX_COMMIT = "685bbc8138d35fc9fe378ac37ec0d9198b9c46a3";
const shq = (s) => (/^[A-Za-z0-9_@%+=:,./-]+$/.test(s) ? s : `'${s.replaceAll("'", `'"'"'`)}'`);

function attackerCheck(env, here) {
  const folder = env.PRISM_STRIX_DIR ? path.resolve(env.PRISM_STRIX_DIR)
    : bundled(here) ? path.join(here, "engine", "vendor", "strix") : path.resolve(here, "..", "..", "vendor", "strix");
  const venv = path.join(path.dirname(engineHome(env)), "strix", STRIX_COMMIT.slice(0, 12), "venv"); // one for each vendored commit
  const installed = existsSync(path.join(venv, ...(process.platform === "win32" ? ["Scripts", "strix.exe"] : ["bin", "strix"])));
  if (!existsSync(path.join(folder, "pyproject.toml"))) {
    return { found: false, detail: "Prism's copy of the AI attacker was not found beside this install (the pentest lane).",
      fix: "Reinstall Prism (its package carries it), or set PRISM_STRIX_DIR to the vendor/strix folder of a copy of the Prism repository." };
  }
  return { found: installed, detail: installed ? "installed from Prism's own copy (the pentest lane; prism attacker status checks the rest)." : "Prism's own copy is not installed yet (the pentest lane).",
    fix: `env -u UV_NO_EDITABLE UV_PROJECT_ENVIRONMENT=${shq(venv)} uv sync --frozen --no-dev --project ${shq(folder)}, a running Docker, then docker pull ${STRIX_IMAGE} yourself; then prism attacker setup turns it on.` };
}

// The coding agents the after-change playbook is for. An agent counts as detected when its folder is in this project or in your home folder
// (Claude Code also by CLAUDE.md). The skill goes where prism init puts it: .claude/skills for Claude Code, .agents/skills for the others.
const AGENTS = [
  { id: "claude-code", name: "Claude Code", dir: ".claude", extra: ["CLAUDE.md"], skills: ".claude/skills",
    mcp: [".mcp.json"], homeMcp: [".claude.json"], add: "claude mcp add e2e -- npx e2e mcp" },
  { id: "codex", name: "Codex", dir: ".codex", extra: [], skills: ".agents/skills",
    mcp: [".codex/config.toml"], homeMcp: [".codex/config.toml"], add: "codex mcp add e2e -- npx e2e mcp" },
  { id: "cursor", name: "Cursor", dir: ".cursor", extra: [], skills: ".agents/skills", homeSkills: ".cursor/skills",
    mcp: [".cursor/mcp.json"], homeMcp: [".cursor/mcp.json"], add: 'add {"mcpServers":{"e2e":{"command":"npx","args":["e2e","mcp"]}}} to .cursor/mcp.json' },
];
const PLAYBOOK = "prism-after-change";
const MAX_CONFIG = 5_000_000;
const isDir = (p) => { try { return statSync(p).isDirectory(); } catch { return false; } };

/** True when a config file lists an MCP server that runs e2e's mcp command. It reads server commands only and prints nothing from the file. */
function registersE2e(file) {
  let text = "";
  try {
    if (!statSync(file).isFile() || statSync(file).size > MAX_CONFIG) return false;
    text = readFileSync(file, "utf8");
  } catch {
    return false;
  }
  if (file.endsWith(".toml")) return /\be2e["',\s]+["']?mcp\b/.test(text);
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    return false;
  }
  const servers = [json?.mcpServers, ...Object.values(json?.projects ?? {}).map((p) => p?.mcpServers)];
  return servers.some((group) => group && typeof group === "object" && Object.values(group).some((srv) => {
    const words = [srv?.command, ...(Array.isArray(srv?.args) ? srv.args : [])].filter((x) => typeof x === "string");
    return words.some((w) => path.basename(w) === "e2e" || w === "e2e") && words.includes("mcp");
  }));
}

/** Two optional rows for the after-change playbook: is its skill installed for the agents found here, and is e2e's MCP registered. Installs nothing. */
export function playbookChecks({ cwd, env }) {
  const home = env.HOME || env.USERPROFILE || "";
  const found = AGENTS.filter((a) => isDir(path.join(cwd, a.dir)) || a.extra.some((f) => existsSync(path.join(cwd, f))) || (home && isDir(path.join(home, a.dir))));
  const out = [];
  const none = "No coding agent folder (.claude, .codex or .cursor) was found in this project or your home folder.";
  if (found.length === 0) {
    out.push({ id: "playbook-skill", name: "After-change playbook skill", required: false, status: "NOT NEEDED", detail: none, fix: "To add it for Claude Code: prism init --yes --skills .claude/skills (for Codex or Cursor: --skills .agents/skills)." });
    out.push({ id: "e2e-mcp", name: "e2e MCP for your agent", required: false, status: "NOT NEEDED", detail: none, fix: "Register it with your agent's own command, like claude mcp add e2e -- npx e2e mcp." });
    return out;
  }
  const hasSkill = (a) => [cwd, home].filter(Boolean).some((base) => existsSync(path.join(base, a.skills, PLAYBOOK, "SKILL.md"))) || (a.homeSkills && home && existsSync(path.join(home, a.homeSkills, PLAYBOOK, "SKILL.md")));
  const lacking = found.filter((a) => !hasSkill(a));
  const fixFolders = [...new Set(lacking.map((a) => a.skills))].join(",");
  out.push({ id: "playbook-skill", name: "After-change playbook skill", required: false, status: lacking.length === 0 ? "OK" : "MISSING",
    detail: found.map((a) => `${a.name}: ${hasSkill(a) ? "installed" : "not installed"}`).join("; ") + ` (${PLAYBOOK}, early).`,
    fix: lacking.length === 0 ? "" : `prism init --yes --skills ${fixFolders} (adds Prism's skills, and the other starter files prism init adds, as new files only; it never changes a file that exists).` });
  const registered = (a) => a.mcp.some((f) => registersE2e(path.join(cwd, f))) || (home && a.homeMcp.some((f) => registersE2e(path.join(home, f))));
  const unregistered = found.filter((a) => !registered(a));
  out.push({ id: "e2e-mcp", name: "e2e MCP for your agent", required: false, status: unregistered.length === 0 ? "OK" : "MISSING",
    detail: found.map((a) => `${a.name}: ${registered(a) ? "registered" : "not registered"}`).join("; ") + " (the playbook walks user paths with it).",
    fix: unregistered.length === 0 ? "" : unregistered.map((a) => `${a.name}: ${a.add}`).join(". ") });
  return out;
}

/** Every check, as plain objects: { id, name, required, status, detail, fix }. */
export function collectChecks({ cwd, env, here = HERE, nodeVersion = process.versions.node, spawnSync = nodeSpawnSync }) {
  const checks = [];
  const add = (id, name, required, status, detail, fix = "") => checks.push({ id, name, required, status, detail, fix });
  const scanner = scannerDir(env, here);
  const harness = harnessDir(env, here);
  const venv = venvDir(env, here, scanner);

  add("node", "Node.js", true, nodeSupported(nodeVersion) ? "OK" : "MISSING",
    nodeSupported(nodeVersion) ? `v${nodeVersion} (needs ${NODE_SPEC}).` : `This is v${nodeVersion}; Prism needs ${NODE_SPEC}.`,
    nodeSupported(nodeVersion) ? "" : "Install Node.js 24 LTS from https://nodejs.org/ and run prism doctor again.");
  const uv = locate("uv", env);
  add("uv", "uv", true, uv ? "OK" : "MISSING", uv ? `${where(uv)}.` : "uv was not found on PATH, and Prism runs its engine with it.", uv ? "" : UV_FIX);
  if (!existsSync(path.join(scanner, "pyproject.toml"))) {
    add("engine", "Python engine environment", true, "MISSING", `Prism's engine folder was not found at ${scanner}.`,
      "Run prism from a copy of the Prism repository, or set PRISM_SCANNER_DIR to its scanner folder.");
  } else if (engineEnvironment(venv)) {
    add("engine", "Python engine environment", true, "OK", `installed in ${venv}.`);
  } else {
    add("engine", "Python engine environment", true, "MISSING", `Prism's Python engine is not installed in ${venv}.`,
      bundled(here) ? `${BIN_NAME} try --yes (the first run creates it in Prism's own folder, never in your repository)` : `uv sync --frozen --project ${scanner}`);
  }
  const b = browserStatus(harness, spawnSync);
  // A packaged install sets itself up on its first prism try; a copy of the repository installs with prism init.
  const browserFix = bundled(here) ? `${BIN_NAME} try --yes (the first run installs it in Prism's own folder, never in your repository)`
    : /not installed yet/.test(b.reason) ? "prism init --yes --install (installs it in Prism's own folder, never in your repository)" : b.install;
  add("browser", "Chromium headless shell", true, b.ok ? "OK" : "MISSING", b.ok ? `revision ${b.revision} installed.` : b.reason, b.ok ? "" : browserFix);

  for (const [tool, lane, hint] of SCANNERS) {
    const name = tool;
    const found = locate(tool, env);
    const detail = tool === "docker" ? `${where(found)} (runs ZAP and the Strix sandbox).` : `${where(found)} (the ${lane}).`;
    add(tool, name, false, found ? "OK" : "MISSING", detail, found ? "" : `${hint}.${fetchHint(tool)}`.replace(/\.\.$/, "."));
  }
  const attacker = attackerCheck(env, here);
  add("strix", "AI attacker", false, attacker.found ? "OK" : "MISSING", attacker.detail, attacker.found ? "" : attacker.fix);
  const k6 = locate("k6", env);
  add("k6", "k6", false, k6 ? "OK" : "MISSING", `${where(k6)} (runs the swarm, prism crowd).`,
    k6 ? "" : "brew install k6 (other systems: https://grafana.com/docs/k6/latest/set-up/install-k6/)");

  // Settings come from .prism/local.env, then the shell, as the engine reads them. Only names are reported.
  const file = readEnvValues(cwd);
  const value = (k) => (env[k] !== undefined && env[k] !== "" ? env[k] : file[k]);
  const provider = value("PRISM_MODEL_PROVIDER");
  let table = {};
  try {
    table = readProviders(scanner).providers;
  } catch { /* the engine row already says the folder is missing */ }
  if (!provider || provider === "none") {
    add("model", "Model choice", false, "NOT NEEDED", provider ? "none (the crawl needs no model or key)." : "none chosen yet (the crawl needs no model or key).",
      "Choose one any time with prism init.");
  } else if (Object.keys(table).length > 0 && !table[provider]) {
    add("model", "Model choice", false, "MISSING", `PRISM_MODEL_PROVIDER names ${provider}, which Prism does not know.`, "Run prism init --help for the model ids, then prism init --model <id>.");
  } else {
    const p = table[provider] ?? {};
    if (p.kind === "key" && !value(p.key_env)) {
      add("model", "Model choice", false, "MISSING", `${provider} is chosen but ${p.key_env} is not set.`, `Set ${p.key_env} in your shell or in ${ENV_FILE}.`);
    } else if (p.kind === "endpoint" && !(value("PRISM_MODEL_ENDPOINT") && value("PRISM_MODEL"))) {
      add("model", "Model choice", false, "MISSING", "local is chosen but its endpoint or model id is not set.", "Run prism init --model local --endpoint <url> --model-id <id>.");
    } else {
      add("model", "Model choice", false, "OK", p.kind === "subscription" || p.kind === "agent"
        ? `${provider} (its sign-in is checked when prism attack starts, not here).` : `${provider}.`);
    }
  }
  const missing = ACCOUNT_KEYS.filter((k) => !value(k));
  add("accounts", "Test accounts A and B", false, missing.length === 0 ? "OK" : "MISSING",
    missing.length === 0 ? `${ACCOUNT_KEYS.join(", ")} are set.` : `Not set: ${missing.join(", ")}.`,
    missing.length === 0 ? "" : "Optional, for cross-account checks: prism init --accounts in your own terminal.");
  if (!existsSync(path.join(cwd, ENV_FILE))) {
    add("env-untracked", "local.env kept out of git", false, "NOT NEEDED", `${ENV_FILE} does not exist yet.`);
  } else {
    let tracked = false;
    try {
      tracked = spawnSync("git", ["-c", "core.fsmonitor=false", "-C", cwd, "ls-files", "--error-unmatch", "--", ENV_FILE], { stdio: "ignore", timeout: 10000 })?.status === 0;
    } catch { /* no git: nothing is tracked */ }
    add("env-untracked", "local.env kept out of git", false, tracked ? "MISSING" : "OK", tracked ? `git tracks ${ENV_FILE}, so a password in it would reach the history.` : `git does not track ${ENV_FILE}.`,
      tracked ? `Run git rm --cached ${ENV_FILE} and change the passwords stored there.` : "");
  }
  checks.push(...playbookChecks({ cwd, env }));
  checks.push(...setupChecks({ env, here }));
  return checks;
}

export function renderDoctor(checks) {
  const w = Math.max(...checks.map((c) => c.name.length)) + 2;
  const lines = ["Prism doctor", `  ${"Check".padEnd(w)}${"Needed".padEnd(10)}${"Status".padEnd(12)}Detail`];
  for (const c of checks) {
    const tail = c.status === "MISSING" ? `${c.detail} Fix: ${c.fix}` : c.status === "NOT NEEDED" && c.fix ? `${c.detail} ${c.fix}` : c.detail;
    lines.push(`  ${c.name.padEnd(w)}${(c.required ? "required" : "optional").padEnd(10)}${c.status.padEnd(12)}${tail}`);
  }
  return lines;
}

/** Runs every check. Returns { code, text, ok, checks }; text is the table, or JSON when json is true. */
export function runDoctor({ cwd, env, here = HERE, nodeVersion, spawnSync, json = false }) {
  const checks = collectChecks({ cwd, env, here, nodeVersion, spawnSync });
  const gone = checks.filter((c) => c.required && c.status === "MISSING").length;
  const code = gone === 0 ? 0 : 2;
  const verdict = gone === 0 ? "Every required check is OK." : `${gone} required check${gone === 1 ? " is" : "s are"} missing.`;
  const next = nextStep(checks);
  const text = json ? JSON.stringify({ ok: gone === 0, code, nextStep: next, checks }, null, 2) : [...renderDoctor(checks), "", `${verdict} Exit code ${code}.`, next].join("\n");
  return { code, text, ok: gone === 0, checks };
}
