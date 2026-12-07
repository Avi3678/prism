import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { repoName, serverUrl } from "./stop.mjs";

const WAIT_MS = 4_000, MAX_CONTEXT = 8_000;

export const briefingUrl = (base, repository) =>
  `${base}/api/agent/briefing?repository=${encodeURIComponent(repository)}&agent=claude-code`;

/** The agent sees this before its first message: house rules and its own past mistakes. Empty means say nothing. */
export function sessionOutput(text) {
  const t = String(text ?? "").trim();
  if (!t) return "";
  return JSON.stringify({ hookSpecificOutput: { hookEventName: "SessionStart", additionalContext: t.slice(0, MAX_CONTEXT) } });
}

function token(env) {
  if (env.PRISM_TOKEN?.trim()) return env.PRISM_TOKEN.trim();
  const p = path.join(homedir(), ".prism", "token");
  return existsSync(p) ? readFileSync(p, "utf8").trim() : "";
}

async function main() {
  let input;
  try {
    input = JSON.parse(readFileSync(0, "utf8"));
  } catch {
    return;
  }
  if (!input?.cwd || process.env.PRISM_LOOP === "off") return;
  let top;
  try {
    top = execFileSync("git", ["rev-parse", "--show-toplevel"], { cwd: input.cwd, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
  } catch {
    return;
  }
  try {
    if (JSON.parse(readFileSync(path.join(top, ".prism.json"), "utf8"))?.loop === false) return;
  } catch {
    // no settings file
  }
  const tok = token(process.env);
  const urlFile = path.join(homedir(), ".prism", "url");
  const base = serverUrl(process.env, () => (existsSync(urlFile) ? readFileSync(urlFile, "utf8") : null));
  if (!tok || !base) return; // the Stop hook tells the person how to set up; stay quiet at the start
  let repository = "";
  try {
    repository = repoName(execFileSync("git", ["config", "--get", "remote.origin.url"], { cwd: top, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }));
  } catch {
    repository = "";
  }
  try {
    const res = await fetch(briefingUrl(base, repository), { headers: { authorization: `Bearer ${tok}` }, signal: AbortSignal.timeout(WAIT_MS) });
    if (!res.ok) return;
    const out = sessionOutput((await res.json())?.text);
    if (out) process.stdout.write(out);
  } catch {
    // never hold up the session start
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) main().catch(() => {});
