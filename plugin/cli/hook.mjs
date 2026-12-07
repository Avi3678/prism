// Claude Code Stop hook, run by `prism hook claude-code`: when the agent finishes and the app's address is known, check what changed (prism check, with no model unless PRISM_LOOP_MODEL_CALLS raises it)
// and show Prism's verdict. It blocks the agent only on HOLD (exit 1), at most 3 times per session, and never when Prism could not run
// (could not start, INCOMPLETE, stopped, out of time). All of it is local: no account, no server.
import { execFileSync, spawn } from "node:child_process";
import { existsSync, lstatSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { readEnvValues } from "./envfile.mjs";

export const MAX_ROUNDS = 3;
export const WAIT_MS = 55_000;
const HERE = path.dirname(fileURLToPath(import.meta.url));
const OWN = /^(\.prism|\.agent-trace)\//;
const SESSION = /^[\w-]{1,100}$/;

const SECRET_KEY = /\b(password|passwd|pwd|secret|token|api[_-]?key|authorization|cookie)(\s*[:=]\s*)(?:Bearer\s+)?[^\s,;"']+/gi;
const SECRET_SHAPE = /\b(?:sk|pk|rk|ghp|gho|ghs|xox[a-z])[-_][A-Za-z0-9_-]{16,}|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*|\bBearer\s+[A-Za-z0-9._~+/-]{12,}/g;

/** Masks anything that looks like a password, key or token before it reaches the agent or the terminal. */
export function scrub(text) {
  return String(text).replace(SECRET_KEY, (_, k, sep) => `${k}${sep}***`).replace(SECRET_SHAPE, "***");
}

function verdictText(rep) {
  const v = rep?.verdict;
  if (!v || !Array.isArray(v.lines)) return null;
  const lines = v.lines.map((l) => scrub(`${l.label}: ${l.state}. ${l.reason}`));
  return `Prism ${scrub(v.overall)}\n${lines.join("\n")}`;
}

/** The decision for one Stop event. Everything outside the decision is injected so it can be tested without a git repository or a run. */
export async function claudeStop(input, d) {
  if (d.env?.PRISM_LOOP === "off") return {};
  const session = String(input?.session_id ?? "");
  const url = d.appUrl();
  if (!url) return { systemMessage: "Prism: no app address yet, so nothing was attacked. Set PRISM_APP_URL in .prism/local.env (for example http://localhost:3000), or run prism attack --url <your app>." };
  if (d.changedFiles().length === 0) return {};
  const round = d.rounds.get(session);
  if (round >= MAX_ROUNDS) return { systemMessage: `Prism: still HOLD after ${MAX_ROUNDS} rounds, so it stopped asking the agent to fix it. A person needs to look: run prism attack.` };
  const r = await d.runAttack(url, d.baseRef());
  if (r.code === null || r.code === undefined) return { systemMessage: `Prism: stopped after ${WAIT_MS / 1000} s with nothing decided. Run prism attack yourself.` };
  if (r.code === 1) {
    d.rounds.set(session, round + 1);
    const text = verdictText(d.readReport()) ?? "Prism HOLD\nPrism found a problem. Run prism attack to see it.";
    return { decision: "block", reason: `${text}\nFix it, then finish again and Prism checks once more (round ${round + 1} of ${MAX_ROUNDS}).` };
  }
  if (r.code === 0) {
    d.rounds.set(session, 0);
    return { systemMessage: verdictText(d.readReport()) ?? "Prism CLEAR" };
  }
  const why = r.code === 130 ? "was stopped" : r.code === 3 ? "could not check everything (INCOMPLETE)" : "could not start";
  return { systemMessage: `Prism ${why}, so this change is not decided and the agent was not held. Run prism attack to see why.` };
}

const gitSync = (cwd, args) => execFileSync("git", args, { cwd, encoding: "utf8", maxBuffer: 20_000_000, stdio: ["ignore", "pipe", "ignore"] });

/** Runs prism as its own process group, and gives up at the time limit (Ctrl+C, then a kill 3 seconds later). */
export function runAttackProcess(args, { cwd, env, timeoutMs = WAIT_MS, cli = path.join(HERE, "prism.mjs"), killAfterMs = 3000 }) {
  return new Promise((resolve) => {
    let child, done = false, timedOut = false;
    const group = (sig) => { try { process.kill(-child.pid, sig); } catch { /* gone */ } };
    try {
      child = spawn(process.execPath, [cli, ...args], { cwd, env, stdio: ["ignore", "ignore", "ignore"], detached: true });
    } catch {
      resolve({ code: 2 });
      return;
    }
    const timer = setTimeout(() => { timedOut = true; group("SIGINT"); setTimeout(() => group("SIGKILL"), killAfterMs).unref(); }, timeoutMs);
    const finish = (code) => { if (done) return; done = true; clearTimeout(timer); resolve({ code: timedOut ? null : code }); };
    child.on("error", () => finish(2));
    child.on("close", (code, signal) => finish(code ?? (signal === "SIGINT" ? 130 : null)));
  });
}

function loopStore(session) {
  const file = path.join(homedir(), ".prism", "loops", `${session}.json`);
  return {
    get: () => { try { return Number(JSON.parse(readFileSync(file, "utf8")).round) || 0; } catch { return 0; } },
    set: (_, n) => { try { mkdirSync(path.dirname(file), { recursive: true }); writeFileSync(file, JSON.stringify({ round: n })); } catch { /* a convenience: never fail the hook over it */ } },
  };
}

/** PRISM_LOOP_MODEL_CALLS as a whole number from 0 to 200, as text; anything else is "0" (keyless). */
export function loopModelCalls(env) {
  const v = env?.PRISM_LOOP_MODEL_CALLS;
  return typeof v === "string" && /^(0|[1-9]\d{0,2})$/.test(v) && Number(v) <= 200 ? v : "0";
}

/** What the loop runs: prism check, keyless unless the person raised it. Never swarm, deep, approve, a remote address or the AI attacker (which
 *  spends the person's money, even when they turned it on): the hook has 55 seconds and no one to ask. */
export const checkArgs = (base, env) => ["check", "--since", base, "--yes", "--max-model-calls", loopModelCalls(env), "--no-attacker"];

/** The real dependencies for a repository folder. */
export function realDeps(top, session, env = process.env, run = runAttackProcess) {
  const started = Date.now();
  const store = loopStore(session);
  return {
    env,
    appUrl: () => (env.PRISM_APP_URL || readEnvValues(top).PRISM_APP_URL || "").trim(),
    baseRef: () => {
      try { return gitSync(top, ["merge-base", "HEAD", "origin/HEAD"]).trim() || "HEAD"; } catch { return "HEAD"; }
    },
    changedFiles: () => {
      let names = [];
      try {
        let base = "HEAD";
        try { base = gitSync(top, ["merge-base", "HEAD", "origin/HEAD"]).trim() || "HEAD"; } catch { /* no remote */ }
        names = [...gitSync(top, ["diff", "--name-only", base]).split("\n"), ...gitSync(top, ["ls-files", "--others", "--exclude-standard"]).split("\n")];
      } catch { return []; }
      return names.filter((n) => n && !OWN.test(n));
    },
    // The address comes from PRISM_APP_URL or .prism/local.env, which prism check reads itself, so it is not passed here.
    runAttack: (_url, base) => run(checkArgs(base, env), { cwd: top, env }),
    readReport: () => {
      const p = path.join(top, ".prism", "report", "report.json");
      try {
        const st = lstatSync(p);
        if (!st.isFile() || st.size > 5_000_000 || st.mtimeMs < started - 1000) return null; // only this run's report
        const data = JSON.parse(readFileSync(p, "utf8"));
        return data?.schemaVersion === "prism-report-1" ? data : null;
      } catch { return null; }
    },
    rounds: store,
  };
}

/** prism hook claude-code: reads the Stop event from stdin, prints the hook's JSON (or nothing), and the caller always exits 0. */
export async function runClaudeHook({ stdin, cwd = process.cwd(), env = process.env, write = (t) => process.stdout.write(t) }) {
  let input;
  try { input = JSON.parse(stdin); } catch { return; }
  const session = String(input?.session_id ?? "");
  if (!input?.cwd || !SESSION.test(session) || !existsSync(String(input.cwd))) return;
  let top;
  try { top = gitSync(input.cwd, ["rev-parse", "--show-toplevel"]).trim(); } catch { return; } // not a git repository: nothing to check
  try {
    const out = await claudeStop(input, realDeps(top, session, env));
    if (out && Object.keys(out).length > 0) write(JSON.stringify(out));
  } catch {
    // never fail, and never block, because Prism itself broke
  }
}
