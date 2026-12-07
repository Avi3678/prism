// The browser engine folder (runner/e2e in this copy of Prism): Node version, installed packages, the headless Chromium shell, and the installs.
// Everything is installed there, never in your repository. Model packages are pinned exactly in the scanner's providers.json.
import { spawn as nodeSpawn, spawnSync as nodeSpawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { bundled, engineHome, prepareHarness } from "./home.mjs";

export const NODE_RANGE = "22.22.3 or newer on Node.js 22, or 24.8 or newer";

/** e2e's own range: ^22.22.3 || >=24.8.0. */
export function nodeSupported(version) {
  const m = /^(\d+)\.(\d+)\.(\d+)$/.exec(String(version ?? ""));
  if (!m) return false;
  const [major, minor, patch] = m.slice(1).map(Number);
  if (major === 22) return minor > 22 || (minor === 22 && patch >= 3);
  if (major === 24) return minor >= 8;
  return major > 24;
}

/** PRISM_E2E_DIR; else, in an installed package, e2e/ in the per-user engine home; else runner/e2e in this copy of the repository. */
export function harnessDir(env, here) {
  if (env.PRISM_E2E_DIR) return path.resolve(env.PRISM_E2E_DIR);
  return bundled(here) ? path.join(engineHome(env), "e2e") : path.resolve(here, "..", "..", "runner", "e2e");
}

export function readProviders(scanner) {
  return JSON.parse(readFileSync(path.join(scanner, "src", "prism_scanner", "engines", "providers.json"), "utf8"));
}

function installedVersion(harness, name) {
  try {
    return JSON.parse(readFileSync(path.join(harness, "node_modules", ...name.split("/"), "package.json"), "utf8")).version;
  } catch {
    return undefined;
  }
}

export function engineInstalled(harness) {
  return installedVersion(harness, "e2e") !== undefined;
}

/** "name@version" for each package of the chosen provider that is not installed at exactly that version. */
export function missingPackages(harness, provider) {
  return Object.entries(provider?.packages ?? {})
    .filter(([name, version]) => installedVersion(harness, name) !== version)
    .map(([name, version]) => `${name}@${version}`);
}

const SHELL = "chromium-headless-shell";

/** Whether a `chromium_headless_shell-<revision>` folder finished installing and holds its executable (the check e2e itself makes). */
function shellComplete(root) {
  if (!existsSync(path.join(root, "INSTALLATION_COMPLETE"))) return false;
  const exe = process.platform === "win32" ? "chrome-headless-shell.exe" : "chrome-headless-shell";
  try {
    return readdirSync(root, { withFileTypes: true }).some((e) => e.isDirectory() && existsSync(path.join(root, e.name, exe)));
  } catch {
    return false;
  }
}

/**
 * The browser the runner launches: e2e starts Chromium headless, and Playwright then runs the headless shell
 * (chromium_headless_shell-<revision>), not the full chromium-<revision> build. Playwright itself says where that
 * build goes (a dry run: no network, nothing installed; it follows PLAYWRIGHT_BROWSERS_PATH and the OS default), and the
 * folder is checked for e2e's own completion marker and executable. Returns { ok, revision, location, found, reason, install }.
 */
export function browserStatus(harness, spawnSync = nodeSpawnSync) {
  const cli = path.join(harness, "node_modules", "playwright-core", "cli.js");
  const install = `cd ${harness} && npx playwright-core install ${SHELL}`;
  if (!existsSync(cli)) return { ok: false, found: [], install, reason: "Prism's browser engine is not installed yet." };
  let out = "";
  try {
    const r = spawnSync(process.execPath, [cli, "install", "--dry-run", SHELL], { encoding: "utf8", timeout: 30000 });
    if (r?.status !== 0) return { ok: false, found: [], install, reason: "Playwright could not say where its browser goes." };
    out = String(r.stdout ?? "");
  } catch {
    return { ok: false, found: [], install, reason: "Playwright could not say where its browser goes." };
  }
  const block = out.split(/\n\s*\n/).find((b) => /playwright chromium-headless-shell v\d+/.test(b));
  const revision = /playwright chromium-headless-shell v(\d+)/.exec(block ?? "")?.[1];
  const location = /Install location:\s+(.+)/.exec(block ?? "")?.[1]?.trim();
  if (!revision || !location) return { ok: false, found: [], install, reason: "Playwright did not name the headless Chromium shell it needs." };
  if (shellComplete(location)) return { ok: true, revision, location, found: [revision], install };
  let found = [];
  try {
    found = readdirSync(path.dirname(location)).map((n) => /^chromium_headless_shell-(\d+)$/.exec(n)?.[1])
      .filter((r) => r && shellComplete(path.join(path.dirname(location), `chromium_headless_shell-${r}`))).sort();
  } catch { /* an empty or missing cache folder is a plain miss */ }
  const reason = found.length > 0
    ? `Prism's browser engine needs the headless Chromium shell at revision ${revision}; this machine has ${found.join(", ")}.`
    : `Prism's browser engine needs the headless Chromium shell (revision ${revision}) and it is not installed (looked in ${path.dirname(location)}).`;
  return { ok: false, revision, location, found, install, reason };
}

export function browserInstalled(harness, spawnSync = nodeSpawnSync) {
  return browserStatus(harness, spawnSync).ok;
}

const npm = () => (process.platform === "win32" ? "npm.cmd" : "npm");

export function installSteps({ harness, source, engine, packages, browser }) {
  const steps = [];
  if (engine) steps.push({ what: "the browser engine (npm ci)", cmd: npm(), args: ["ci", "--loglevel=error", "--no-audit", "--no-fund"], cwd: harness,
    prepare: () => prepareHarness(source, harness) });
  if (packages.length > 0) {
    steps.push({ what: `the model package (${packages.join(", ")})`, cmd: npm(),
      args: ["install", "--no-save", "--loglevel=error", "--no-audit", "--no-fund", "--ignore-scripts", ...packages], cwd: harness });
  }
  if (browser) {
    steps.push({ what: "the headless Chromium shell for the browser engine", cmd: process.execPath,
      args: [path.join(harness, "node_modules", "playwright-core", "cli.js"), "install", SHELL], cwd: harness });
  }
  return steps;
}

/** Runs each step with the terminal attached, in order. Resolves 0, or the first failing step's exit code. */
export function runSteps(steps, { spawn = nodeSpawn, out = console.error } = {}) {
  return steps.reduce((previous, step) => previous.then((code) => code !== 0 ? code : new Promise((resolve) => {
    out(`Installing ${step.what} in ${step.cwd}`);
    let child;
    try {
      step.prepare?.();
      child = spawn(step.cmd, step.args, { cwd: step.cwd, stdio: "inherit" });
    } catch {
      resolve(2);
      return;
    }
    child.on("error", () => resolve(2));
    child.on("exit", (code) => resolve(code ?? 2));
  })), Promise.resolve(0));
}
