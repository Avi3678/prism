import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const OWN = /^(\.prism|\.agent-trace)\//;
const MAX_FILES = 200, MAX_BYTES = 2_000_000, MAX_FILE = 200_000, MAX_ROUNDS = 3, WAIT_MS = 55_000;

export function collectChange(cwd, git, readFile) {
  let base = "HEAD";
  try {
    base = git(["merge-base", "HEAD", "origin/HEAD"]).trim() || "HEAD";
  } catch {
    base = "HEAD";
  }
  const status = git(["diff", "--name-status", base]).split("\n").filter(Boolean).map((l) => l.split("\t"));
  const changed = status.filter(([s]) => !s.startsWith("D")).map((p) => p[p.length - 1]);
  const deleted = status.filter(([s]) => s.startsWith("D")).map((p) => p[1]);
  const untracked = git(["ls-files", "--others", "--exclude-standard"]).split("\n").filter(Boolean);
  const files = [];
  let total = 0, skipped = 0;
  for (const rel of [...new Set([...changed, ...untracked])]) {
    if (OWN.test(rel)) continue;
    if (files.length >= MAX_FILES) { skipped += 1; continue; }
    const buf = readFile(path.join(cwd, rel));
    if (!buf || buf.length > MAX_FILE || buf.includes(0) || total + buf.length > MAX_BYTES) { skipped += 1; continue; }
    total += buf.length;
    files.push({ path: rel, content: buf.toString("utf8") });
  }
  const baseFiles = {};
  try {
    baseFiles["package.json"] = git(["show", `${base}:package.json`]);
  } catch {
    // no package.json at the branch point
  }
  return { files, deleted, baseFiles, skipped };
}

export function decide(result, round, env, settings, gaveUpOn = "") {
  if (env.PRISM_LOOP === "off" || settings.loop === false) return { block: false, reason: "" };
  if (result?.outcome === "unauthorized") return { block: false, reason: "This Prism token is not valid. Create a new one in Setup." };
  if (!result || result.outcome !== "blocked") {
    return { block: false, reason: result?.outcome === "error" || !result ? "Prism could not check this change; it will check it at the pull request." : "" };
  }
  const key = digest(result.instructions);
  if (gaveUpOn && gaveUpOn === key) return { block: false, reason: "Prism still sees the problems it reported earlier. This change needs a person to look at it." };
  if (round > MAX_ROUNDS) return { block: false, reason: "Prism still sees problems after 3 rounds. This change needs a person to look at it.", gaveUpOn: key };
  return { block: true, reason: result.instructions || "Prism found problems in your change. Fix them, then finish." };
}

/** The session's loop state after this round: a block counts, a pass resets, a check that could not run changes nothing. */
export function nextState(prev, d, round, result) {
  const base = { ...(prev ?? {}) };
  if (d.block) return { ...base, round };
  if (d.gaveUpOn) return { ...base, round: 0, gaveUpOn: d.gaveUpOn };
  if (result?.outcome === "passed") return { ...base, round: 0 };
  return { round: base.round ?? 0, ...base };
}

export function repoName(url) {
  const m = /^(?:git@github\.com:|(?:ssh|https?):\/\/(?:[^@/]+@)?github\.com\/)([\w.-]+\/[\w.-]+?)(?:\.git)?\/?$/.exec((url ?? "").trim());
  return m ? m[1] : "";
}

function digest(text) {
  return createHash("sha256").update(String(text ?? "")).digest("hex").slice(0, 32);
}

export function serverUrl(env, readUrlFile) {
  const raw = (env.PRISM_URL || readUrlFile() || "").trim().replace(/\/+$/, "");
  return /^https?:\/\/[^\s/]+(\/[^\s]*)?$/.test(raw) ? raw : "";
}

function token(env) {
  if (env.PRISM_TOKEN?.trim()) return env.PRISM_TOKEN.trim();
  const p = path.join(homedir(), ".prism", "token");
  return existsSync(p) ? readFileSync(p, "utf8").trim() : "";
}

/** Notes reach the person through systemMessage; plain stderr on exit 0 is hidden in Claude Code. */
function note(text) {
  process.stdout.write(JSON.stringify({ systemMessage: `Prism: ${text}` }));
}

async function main() {
  let input;
  try {
    input = JSON.parse(readFileSync(0, "utf8"));
  } catch {
    return;
  }
  const sessionId = String(input?.session_id ?? "");
  if (!input?.cwd || !/^[\w-]{1,100}$/.test(sessionId)) return;
  if (process.env.PRISM_LOOP === "off") return;
  let top;
  try {
    top = execFileSync("git", ["rev-parse", "--show-toplevel"], { cwd: input.cwd, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
  } catch {
    return; // not a git repository: nothing to check
  }
  let settings = {};
  try {
    settings = JSON.parse(readFileSync(path.join(top, ".prism.json"), "utf8"));
  } catch {
    settings = {};
  }
  if (settings.loop === false) return;
  const tok = token(process.env);
  if (!tok) return note("no token found. Run the Setup steps to turn on the check.");
  const urlFile = path.join(homedir(), ".prism", "url");
  const base = serverUrl(process.env, () => (existsSync(urlFile) ? readFileSync(urlFile, "utf8") : null));
  if (!base) return note("no Prism address found. Set PRISM_URL or run the Setup steps to turn on the check.");
  const dir = path.join(homedir(), ".prism", "loops");
  const file = path.join(dir, `${sessionId}.json`);
  let state = {};
  try {
    state = JSON.parse(readFileSync(file, "utf8")) ?? {};
  } catch {
    state = {};
  }
  const round = (Number(state.round) || 0) + 1;
  const git = (args) => execFileSync("git", args, { cwd: top, encoding: "utf8", maxBuffer: 20_000_000, stdio: ["ignore", "pipe", "ignore"] });
  let change;
  try {
    change = collectChange(top, git, (p) => (existsSync(p) ? readFileSync(p) : null));
  } catch {
    return; // no commits yet: nothing to compare with
  }
  if (change.files.length === 0 && change.deleted.length === 0) return;
  let repository = "";
  try {
    repository = repoName(git(["config", "--get", "remote.origin.url"]));
  } catch {
    repository = "";
  }
  let result = null;
  try {
    const res = await fetch(`${base}/api/agent/check`, {
      method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${tok}` }, signal: AbortSignal.timeout(WAIT_MS),
      body: JSON.stringify({ repository, sessionRef: sessionId, round: Math.min(round, 10), agent: "claude-code", model: null, ...change }),
    });
    result = res.status === 401 ? { outcome: "unauthorized" } : res.ok ? await res.json() : null;
  } catch {
    result = null;
  }
  const d = decide(result, round, process.env, settings, state.gaveUpOn ?? "");
  try {
    mkdirSync(dir, { recursive: true });
    writeFileSync(file, JSON.stringify(nextState(state, d, round, result)));
  } catch {
    // the counter is a convenience; never fail the hook over it
  }
  if (d.block) process.stdout.write(JSON.stringify({ decision: "block", reason: d.reason }));
  else if (d.reason) note(d.reason);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) main().catch(() => {});
