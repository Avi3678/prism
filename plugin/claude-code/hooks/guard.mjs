import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Guards a fixed, small list of risky actions before they run. Local only: no network, no logging of the command.
 * Returns { reason } to block, or null to let the action run.
 */
const LOCAL_HOST = /^(localhost|127\.0\.0\.1|\[::1\]|::1|0\.0\.0\.0|host\.docker\.internal|db|postgres)$/i;
const ENV_FILE = /^\.env(\.[\w.-]+)?$/;
const ENV_OK = /^\.env\.(example|sample|template|dist)$/i;
const MAIN = /^(main|master)$/;

const isEnvFile = (p) => {
  const base = path.basename(String(p ?? ""));
  return ENV_FILE.test(base) && !ENV_OK.test(base);
};

function remoteDatabase(cmd) {
  if (/--linked\b|--db-url\b/.test(cmd)) return true;
  for (const m of cmd.matchAll(/postgres(?:ql)?:\/\/(?:[^@\s/'"]+@)?([^:/\s'"?]+)/gi)) if (!LOCAL_HOST.test(m[1])) return true;
  const h = /(?:^|\s)(?:-h|--host)[=\s]+([^\s'"]+)/.exec(cmd);
  return Boolean(h && !LOCAL_HOST.test(h[1]));
}

function rmOutside(cmd, cwd) {
  for (const seg of cmd.split(/&&|\|\||;|\|/)) {
    const words = seg.trim().split(/\s+/);
    const i = words.findIndex((w) => w === "rm" || w.endsWith("/rm"));
    if (i < 0) continue;
    const args = words.slice(i + 1);
    const short = args.filter((a) => /^-[a-zA-Z]+$/.test(a)).join("");
    const long = args.filter((a) => a.startsWith("--"));
    const recursive = /[rR]/.test(short) || long.includes("--recursive");
    const forced = short.includes("f") || long.includes("--force");
    if (!recursive || !forced) continue;
    for (const t of args.filter((a) => !a.startsWith("-"))) {
      const clean = t.replace(/^['"]|['"]$/g, "");
      if (/^(~|\$HOME|\$\{HOME\})(\/|$)/.test(clean)) return clean;
      const abs = path.resolve(cwd, clean);
      if (abs === path.resolve(cwd) || !abs.startsWith(path.resolve(cwd) + path.sep)) return clean;
    }
  }
  return null;
}

function forcePushMain(cmd, branch) {
  for (const seg of cmd.split(/&&|\|\||;/)) {
    const words = seg.trim().split(/\s+/);
    const i = words.indexOf("push");
    if (i < 1 || words[i - 1] !== "git") continue;
    const args = words.slice(i + 1);
    const force = args.some((a) => a === "--force" || a === "-f" || /^-[a-z]*f[a-z]*$/.test(a) || a.startsWith("+"));
    if (!force) continue;
    const refs = args.filter((a) => !a.startsWith("-")).slice(1).map((r) => r.replace(/^\+/, "").split(":").pop());
    if (refs.length === 0 ? MAIN.test(branch) : refs.some((r) => MAIN.test(r))) return true;
  }
  return false;
}

function serviceRoleJwt(cmd) {
  for (const m of cmd.matchAll(/eyJ[\w-]+\.([\w-]+)\.[\w-]+/g)) {
    try {
      if (JSON.parse(Buffer.from(m[1], "base64url").toString("utf8"))?.role === "service_role") return true;
    } catch {
      // not a JWT
    }
  }
  return false;
}

export function check(tool, input, cwd, branch) {
  if (["Write", "Edit", "MultiEdit"].includes(tool)) {
    return isEnvFile(input?.file_path)
      ? { reason: "Prism blocked writing an environment file. Keys belong in your host's settings or a local file you create yourself; add the variable name to .env.example instead." }
      : null;
  }
  if (tool !== "Bash") return null;
  const cmd = String(input?.command ?? "");
  if (/\b(drop\s+(table|database|schema)|truncate)\b/i.test(cmd) && remoteDatabase(cmd)) {
    return { reason: "Prism blocked deleting tables on a database that is not local. Write a migration instead, so a person can review it." };
  }
  const target = rmOutside(cmd, cwd);
  if (target) return { reason: `Prism blocked deleting ${target}: it is outside this project or the whole project. Delete only folders inside the project.` };
  if (forcePushMain(cmd, branch)) return { reason: "Prism blocked a force push to the main branch. Push to a branch of your own and open a pull request." };
  if (/>{1,2}\s*['"]?([^\s'"|;&]+)/.test(cmd) || /\btee\b/.test(cmd)) {
    for (const m of cmd.matchAll(/(?:>{1,2}|\btee(?:\s+-a)?)\s*['"]?([^\s'"|;&]+)/g)) {
      if (isEnvFile(m[1])) return { reason: "Prism blocked writing an environment file. Add the variable name to .env.example and let a person set the value." };
    }
  }
  if (/sk_live_[0-9a-zA-Z]{10,}|AKIA[0-9A-Z]{16}/.test(cmd) || serviceRoleJwt(cmd)) {
    return { reason: "Prism blocked a command containing a live key. Read keys from environment variables instead of writing them into commands." };
  }
  return null;
}

export function denyOutput(reason) {
  return JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "deny", permissionDecisionReason: reason } });
}

function main() {
  let input;
  try {
    input = JSON.parse(readFileSync(0, "utf8"));
  } catch {
    return;
  }
  if (process.env.PRISM_GUARD === "off" || !input?.cwd) return;
  let top = input.cwd, branch = "";
  try {
    top = execFileSync("git", ["rev-parse", "--show-toplevel"], { cwd: input.cwd, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
    branch = execFileSync("git", ["rev-parse", "--abbrev-ref", "HEAD"], { cwd: top, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
  } catch {
    // not a git repository: guard against the working folder
  }
  try {
    if (JSON.parse(readFileSync(path.join(top, ".prism.json"), "utf8"))?.guard === false) return;
  } catch {
    // no settings file
  }
  const r = check(input.tool_name, input.tool_input, input.cwd, branch);
  if (r) process.stdout.write(denyOutput(r.reason));
}

if (process.argv[1] === fileURLToPath(import.meta.url)) main();
