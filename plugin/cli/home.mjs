// Where Snare keeps its engine on this machine. An installed package (npm or npx) carries the engine's source in engine/ and
// installs the browser engine and the Python environment in a per-user, per-version folder, never next to the package (which
// may be read-only or a cache) and never in your repository. A copy of the Snare repository keeps today's folders.
import { accessSync, constants, copyFileSync, existsSync, mkdirSync, readFileSync, statSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { PACKAGE_NAME, VERSION } from "./names.mjs";

/** True when this file sits in an installed package that carries the engine (engine/scanner/pyproject.toml). */
export function bundled(here) {
  return existsSync(path.join(here, "engine", "scanner", "pyproject.toml"));
}

/** SNARE_HOME, else $XDG_CACHE_HOME, else the platform's cache folder; then <package name>/<version>. */
export function engineHome(env, { platform = process.platform, homedir = os.homedir(), version = VERSION } = {}) {
  const join = platform === "win32" ? path.win32.join : path.posix.join;
  const base = env.SNARE_HOME ? env.SNARE_HOME
    : env.XDG_CACHE_HOME ? env.XDG_CACHE_HOME
    : platform === "darwin" ? join(homedir, "Library", "Caches")
    : platform === "win32" ? (env.LOCALAPPDATA || join(homedir, "AppData", "Local"))
    : join(homedir, ".cache");
  return join(base, PACKAGE_NAME, version);
}

/** The folder whose package.json and package-lock.json the browser engine is installed from. */
export function harnessSource(here) {
  return bundled(here) ? path.join(here, "engine", "e2e") : path.resolve(here, "..", "..", "runner", "e2e");
}

/** Copies the browser engine's package.json and lock into an empty per-user folder, so npm ci can run there. No-op in a repository copy. */
export function prepareHarness(source, harness) {
  if (!source || path.resolve(source) === path.resolve(harness)) return;
  mkdirSync(harness, { recursive: true });
  for (const f of ["package.json", "package-lock.json"]) {
    const from = path.join(source, f), to = path.join(harness, f);
    if (!existsSync(to) || !readFileSync(to).equals(readFileSync(from))) copyFileSync(from, to);
  }
}

/** The engine's environment. In an installed package: the browser engine folder, and a Python environment in the per-user folder,
 *  installed without the development tools and not as an editable link into the package, plus the package's engine folder, which
 *  that installed engine cannot work out itself (it holds the AI attacker's copy). A repository copy gets env unchanged. */
export function engineEnv(env, here, harness) {
  if (!bundled(here)) return env;
  return { ...env, SNARE_E2E_DIR: harness, SNARE_ENGINE_DIR: path.join(here, "engine"), UV_PROJECT_ENVIRONMENT: env.UV_PROJECT_ENVIRONMENT || path.join(engineHome(env), "venv"),
    UV_NO_EDITABLE: "1", UV_NO_DEV: "1" };
}

/** Pinned tools that Snare fetched, with the person's yes, live beside the per-version folders so every version shares them. */
export const toolsDir = (home) => path.join(path.dirname(home), "tools");
export const binDir = (home) => path.join(toolsDir(home), "bin");

/** env with Snare's own tool folder at the end of PATH: a tool you installed yourself always wins over a fetched one. */
export function withTools(env) {
  const bin = binDir(engineHome(env));
  return { ...env, PATH: env.PATH ? `${env.PATH}${path.delimiter}${bin}` : bin };
}

/** Whether a program is an executable file on the given PATH string (this machine's own lookup; nothing is run). */
export function onPath(name, searchPath, platform = process.platform) {
  const exts = platform === "win32" ? ["", ".exe", ".cmd", ".bat"] : [""];
  for (const dir of String(searchPath ?? "").split(path.delimiter).filter(Boolean)) {
    for (const ext of exts) {
      const file = path.join(dir, name + ext);
      try {
        if (statSync(file).isFile()) {
          accessSync(file, constants.X_OK);
          return true;
        }
      } catch { /* not here */ }
    }
  }
  return false;
}
