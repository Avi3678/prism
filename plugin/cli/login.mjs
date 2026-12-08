// snare login, logout and models: e2e's own commands (npx e2e login, logout, models), run from Snare's engine folder so the
// pinned e2e runs and nothing is downloaded. A login is kept where e2e keeps it, $XDG_CONFIG_HOME/e2e/oauth.json (by default
// ~/.config/e2e/oauth.json), and is shared with any project that uses e2e. Snare never prints, copies or sends it.
import { spawn as nodeSpawn, spawnSync as nodeSpawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import path from "node:path";

export const LOGINS = ["openai", "github-copilot", "opencode-console", "spacexai"];
const LOGIN_FLAGS = { "--device": 0, "--from-gh": 0, "--client-id": 1, "--enterprise-url": 1 };

export const LOGIN_USAGE = `Usage: snare login [openai | github-copilot | opencode-console | spacexai] [--device] [--from-gh] [--client-id <id>] [--enterprise-url <host>]
       snare logout [provider]
       snare models [provider]

These run the browser engine's own sign-in commands. ChatGPT is openai, SuperGrok is spacexai. A login is kept in
$XDG_CONFIG_HOME/e2e/oauth.json (by default ~/.config/e2e/oauth.json) and is shared with any project that uses e2e.
Snare never prints, copies or sends it.`;

export function e2eBin(harness) {
  return path.join(harness, "node_modules", "e2e", "dist", "cli", "bin.js");
}

/** e2e sends anonymous usage telemetry and checks for updates unless told not to; Snare tells it not to. */
export function quiet(env) {
  return { ...env, E2E_TELEMETRY_DISABLED: "1", DO_NOT_TRACK: "1" };
}

export function checkArgs(command, args) {
  const rest = [...args];
  if (rest.length > 0 && !rest[0].startsWith("-")) {
    if (!LOGINS.includes(rest[0])) return `Unknown provider ${rest[0]}. Use one of ${LOGINS.join(", ")}.`;
    rest.shift();
  }
  for (let i = 0; i < rest.length; i++) {
    const flag = rest[i];
    if (command !== "login" || !(flag in LOGIN_FLAGS)) return `Unknown option ${flag}.`;
    if (LOGIN_FLAGS[flag] === 1) {
      if (i + 1 >= rest.length) return `${flag} needs a value.`;
      i++;
    }
  }
  return null;
}

export function runE2e(command, args, { harness, env, spawn = nodeSpawn, log = console.error }) {
  const bad = checkArgs(command, args);
  if (bad) {
    log(bad);
    return Promise.resolve(2);
  }
  if (!existsSync(e2eBin(harness))) {
    log("The browser engine is not installed yet. Run: snare init --yes --install");
    return Promise.resolve(2);
  }
  return new Promise((resolve) => {
    let child;
    try {
      child = spawn(process.execPath, [e2eBin(harness), command, ...args], { cwd: harness, env: quiet(env), stdio: "inherit" });
    } catch {
      log("Snare could not start e2e.");
      resolve(2);
      return;
    }
    child.on("error", () => {
      log("Snare could not start e2e.");
      resolve(2);
    });
    child.on("exit", (code, signal) => resolve(code ?? (signal === "SIGINT" ? 130 : 2)));
  });
}

/** True when e2e can list models with the stored login (exit 0). Its output is counted, never shown. */
export function verifyLogin(provider, { harness, env, spawnSync = nodeSpawnSync }) {
  if (!existsSync(e2eBin(harness))) return { ok: false, models: 0 };
  const r = spawnSync(process.execPath, [e2eBin(harness), "models", provider], { cwd: harness, env: quiet(env), encoding: "utf8", timeout: 60000 });
  const ok = r?.status === 0;
  return { ok, models: ok ? String(r.stdout ?? "").split("\n").filter((l) => l.trim()).length : 0 };
}

// Claude Code and Codex. Snare never signs in for you and never touches the tool's credential files: it runs the tool's own login
// in your terminal, and asks the tool's own status command whether you are signed in (exit code only; its output is never shown).
// The tool gets only PATH and HOME, so it finds its own sign-in as it normally does, and nothing of Snare's (no key, no password).
const toolEnv = (env) => Object.fromEntries(["PATH", "HOME"].filter((k) => env[k] !== undefined).map((k) => [k, env[k]]));

/** The copy npm put in Snare's engine folder (as published, unmodified), else the one on PATH. undefined when neither exists. */
export function agentBinary(harness, tool, env, exists = existsSync) {
  const own = path.join(harness, "node_modules", ".bin", tool);
  if (exists(own)) return own;
  for (const dir of String(env.PATH ?? "").split(path.delimiter).filter(Boolean)) {
    const candidate = path.join(dir, tool);
    if (exists(candidate)) return candidate;
  }
  return undefined;
}

export function verifyAgent(p, { harness, env, spawnSync = nodeSpawnSync, which = (tool) => agentBinary(harness, tool, env) }) {
  const bin = which(p.binary);
  if (!bin) return { ok: false, missing: true };
  try {
    const r = spawnSync(bin, p.status_args, { env: toolEnv(env), encoding: "utf8", timeout: 30000, shell: false });
    return { ok: r?.status === 0 };
  } catch {
    return { ok: false };
  }
}

export function runAgentLogin(p, { harness, env, spawn = nodeSpawn, which = (tool) => agentBinary(harness, tool, env), log = console.error }) {
  const bin = which(p.binary);
  if (!bin) {
    log(`${p.binary} is not installed yet. Run: snare init --yes --install`);
    return Promise.resolve(2);
  }
  const args = p.login_command.split(" ").slice(1);
  return new Promise((resolve) => {
    let child;
    try {
      child = spawn(bin, args, { env: toolEnv(env), stdio: "inherit", shell: false });
    } catch {
      log(`Snare could not start ${p.binary}.`);
      resolve(2);
      return;
    }
    child.on("error", () => { log(`Snare could not start ${p.binary}.`); resolve(2); });
    child.on("exit", (code, signal) => resolve(code ?? (signal === "SIGINT" ? 130 : 2)));
  });
}
