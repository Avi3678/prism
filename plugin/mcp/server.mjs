#!/usr/bin/env node
/**
 * Snare for any agent that speaks MCP (Cursor, Windsurf, Codex, Claude Desktop...). Two hosted tools (what to know before building, and the
 * change check before finishing) and four local ones that run the snare CLI on this machine (attack, rerun, doctor, findings). Newline-delimited
 * JSON-RPC over stdio, no dependencies. The local ones also include snare_plan, snare_run and snare_recheck (say what to check in words, show the
 * plan, run exactly that plan with a stated model-call budget, then check the fixes again).
 */
import { spawn as nodeSpawn, execFileSync } from "node:child_process";
import { existsSync, lstatSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import path from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { LOOP_TOOLS, loopCall } from "./loop-tools.mjs";
import { collectChange, repoName, serverUrl } from "../claude-code/hooks/stop.mjs";
import { REMOTE_REFUSAL, loopbackUrl, mapChange, suspect } from "./flow.mjs";
import { REQUEST_TOOLS, requestCall } from "./request-tools.mjs";
import { MATRIX_TOOLS, matrixCall } from "./matrix-tools.mjs";
import { RACE_TOOLS, raceCall } from "./race-tools.mjs";
import { LOCK_TOOLS, lockCall } from "./lock-tools.mjs";
import { TRAPS_TOOLS, trapsCall } from "./traps-tools.mjs";
import { PROTECT_TOOLS, protectCall } from "./protect-tools.mjs";

const KNOWN = ["claude-code", "cursor", "copilot", "devin", "codex", "lovable", "bolt", "replit", "windsurf"];
export const agentId = (env) => (KNOWN.includes(env.SNARE_AGENT) ? env.SNARE_AGENT : "other-ai");

const TOOLS = [
  {
    name: "snare_briefing",
    description: "Call this before you start writing code. Returns this repository's house rules and your own past mistakes here, with the fix for each.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "snare_check",
    description: "Call this before you say you are done. Snare checks your uncommitted and branch changes for secrets, risky packages, house rules and missing protections. If it reports problems, fix them and call it again (at most 3 times).",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
];

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const LIMITS = { outputChars: 60_000, attackMs: 3 * 60 * 60 * 1000, quickMs: 5 * 60 * 1000, reportBytes: 5_000_000 };
const ID = /^f-[0-9a-f]{7}$/;
const LANES = /^[a-z][a-z0-9_]{1,23}(,[a-z][a-z0-9_]{1,23}){0,15}$/;
const REF = /^[A-Za-z0-9_][A-Za-z0-9._/@^~{}-]{0,99}$/; // the same rule as the CLI: never starts with "-", never a range
const ATTACK_MEANING = { 0: "CLEAR", 1: "HOLD", 2: "could not start", 3: "INCOMPLETE", 130: "stopped" };
// Every run an agent starts: the AI attacker spends the person's money for up to half an hour, so they start it themselves, in a terminal.
const AGENT = "--no-attacker";
const RERUN_MEANING = { 0: "no longer reproduces", 1: "still reproduces", 2: "could not start", 3: "could not be checked", 130: "stopped" };
const PLAN_ID = /^[0-9a-f]{8}$/;
const MAX_CALLS = 200;
const MAX_REQUEST = 300;
const NO_BUDGET = "max_model_calls is required: 0 runs keyless lanes only";
const URL_HINT = REMOTE_REFUSAL;

const LOCAL_TOOLS = [
  {
    name: "snare_attack",
    description: "Runs snare attack on this machine against the person's own running app and returns Snare's report. Exit code 0 CLEAR, 1 HOLD, 2 could not start, 3 INCOMPLETE. Snare attacks only this machine from here. Run with dry_run first. Needs no hosted server.",
    inputSchema: { type: "object", additionalProperties: false, required: ["url"], properties: {
      url: { type: "string", description: "The app's address on this machine, like http://localhost:3000. A remote address is refused." },
      lanes: { type: "string", description: "Optional comma list of lanes, like access,secrets" },
      changed_since: { type: "string", description: "Optional branch, tag or commit, like main: changed routes start the crawl and the pentest lane is told what changed. Nothing else is narrowed; the verdict is for the whole run" },
      dry_run: { type: "boolean", description: "Show what would run; sends nothing and calls no model" } } },
  },
  {
    name: "snare_rerun",
    description: "Checks one finding from the last snare attack again, by its id (like f-1a2b3c4). Exit code 0 no longer reproduces, 1 still reproduces, 3 could not be checked.",
    inputSchema: { type: "object", additionalProperties: false, required: ["id"], properties: {
      id: { type: "string", description: "The finding id printed under each finding" },
      url: { type: "string", description: "Optional: another address on this machine for the same app. A remote address is refused." } } },
  },
  {
    name: "snare_doctor",
    description: "Checks this machine for what Snare needs and returns snare doctor's JSON: each check OK, MISSING or NOT NEEDED with its fix. Sends nothing and installs nothing.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "snare_findings",
    description: "Reads the last snare attack's report (.snare/report/report.json): the verdict lines and each finding's id, lane, severity, title, where, how it was confirmed and its rerun command. Sends nothing.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
];
LOCAL_TOOLS.push(
  {
    name: "snare_plan",
    description: "Say in plain words what the person wants checked (like \"can another customer read my invoices\") and get Snare's plan: which checks are on and off and why, the most model calls it could use, the time, and a plan_id. Sends nothing to the app and calls no model. Show the plan to the person and agree a budget before snare_run.",
    inputSchema: { type: "object", additionalProperties: false, required: ["request", "url"], properties: {
      request: { type: "string", description: "The person's own words, at most 300 characters, not starting with a dash" },
      url: { type: "string", description: "The app's address on this machine, like http://localhost:3000. A remote address is refused." },
      since: { type: "string", description: "Optional branch, tag or commit to compare with, like main: the files changed since then are read too" } } },
  },
  {
    name: "snare_run",
    description: "Runs the plan from snare_plan (same request, address and since) with the plan_id it returned and a model-call budget the person agreed. max_model_calls is required: 0 runs only the checks that use no model. Refused if the plan changed since it was shown: call snare_plan again. Exit code 0 CLEAR, 1 HOLD, 2 could not start, 3 INCOMPLETE. Report proven findings as proven and reported ones as reported.",
    inputSchema: { type: "object", additionalProperties: false, required: ["request", "url", "plan_id", "max_model_calls"], properties: {
      request: { type: "string", description: "Exactly the request given to snare_plan" },
      url: { type: "string", description: "Exactly the address given to snare_plan" },
      since: { type: "string", description: "Exactly the since given to snare_plan, if any" },
      plan_id: { type: "string", description: "The plan_id snare_plan returned" },
      max_model_calls: { type: "integer", minimum: 0, maximum: MAX_CALLS, description: `The most model calls Snare may use, 0 to ${MAX_CALLS}. 0 runs only checks that use no model` } } },
  },
  {
    name: "snare_recheck",
    description: "After you fix a finding, checks every open finding from the last run again and prints one line each (no longer reproduces, still reproduces, could not be checked), then the verdict. Uses no model calls. Exit code 0 CLEAR, 1 HOLD, 2 could not start, 3 INCOMPLETE.",
    inputSchema: { type: "object", additionalProperties: false, properties: {
      url: { type: "string", description: "Optional: another address on this machine for the same app. A remote address is refused." } } },
  },
);
LOCAL_TOOLS.push(
  {
    name: "snare_map_change",
    description: "Read-only, early. Lists what this change touched, from git on this machine: files changed against a base branch, server routes and handlers Snare can recognise (Express-style calls, Next.js route handlers and pages, FastAPI, Flask), changes to auth, permission, middleware or database code, added or changed packages, and candidate user paths from the attack files. Says plainly what it could not recognise. Never reads .env files, never prints secret values, sends nothing.",
    inputSchema: { type: "object", additionalProperties: false, properties: {
      base: { type: "string", description: "Optional branch, tag or commit to compare with, like main. Default: the merge base with the main branch" } } },
  },
  {
    name: "snare_suspect",
    description: "Early. Records, lists or resolves a flaw you SUSPECT, in .snare/suspects.json on this machine. Every suspect is labelled \"suspected by the agent, not proven\": only Snare's own replay proves a flaw. While one is unresolved the Snare verdict is INCOMPLETE, never CLEAR. action add needs a one-sentence reason and, when you know them, route, method, who could do it, file and line. action resolve needs the suspect id and a short reason. Secrets are masked. Sends nothing.",
    inputSchema: { type: "object", additionalProperties: false, properties: {
      action: { type: "string", enum: ["add", "list", "resolve"], description: "add, list (the default) or resolve" },
      route: { type: "string", description: "add: the route, starting with /, like /api/posts/:id (at most 200 characters)" },
      method: { type: "string", enum: ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"], description: "add: the HTTP method, if known" },
      who: { type: "string", description: "add: who could do it, like a signed-out visitor or any signed-in user (at most 80 characters)" },
      reason: { type: "string", description: "add: one sentence on why you suspect it (at most 300 characters). Never put a password, key or token in it" },
      file: { type: "string", description: "add: the file in this repository, like src/posts.ts" },
      line: { type: "integer", minimum: 1, description: "add: the line in that file" },
      id: { type: "string", description: "resolve: the suspect id, like s-1a2b3c4" },
      resolution: { type: "string", description: "resolve: a short reason it is handled (at most 200 characters)" },
      status: { type: "string", enum: ["open", "resolved", "all"], description: "list: which suspects to show, default all" } } },
  },
);
TOOLS.push(...LOCAL_TOOLS, ...LOOP_TOOLS, ...REQUEST_TOOLS, ...MATRIX_TOOLS, ...RACE_TOOLS, ...LOCK_TOOLS, ...TRAPS_TOOLS, ...PROTECT_TOOLS);

const text = (t, isError = false) => ({ content: [{ type: "text", text: t }], isError });

const httpUrl = loopbackUrl; // loopback only: no MCP tool ever reaches a remote address

const cut = (s) => (s.length > LIMITS.outputChars ? `(the start was cut)\n${s.slice(-LIMITS.outputChars)}` : s);

function outcome(r, meaning) {
  if (r?.code === null || r?.code === undefined) return text(`Snare did not finish: ${r?.error ?? "it was stopped"}.`, true);
  const body = [r.stdout, r.stderr].filter((s) => s && s.trim()).join("\n");
  return text(`snare exit code ${r.code} (${meaning[r.code] ?? "unknown"}).\n${cut(body)}`, r.code === 2);
}

function findings(raw) {
  if (raw === null || raw === undefined) return text("No report yet. Run snare_attack first; it writes .snare/report/report.json.");
  let data;
  try {
    data = JSON.parse(raw);
  } catch {
    data = null;
  }
  if (data?.schemaVersion !== "snare-report-1") return text("The file in .snare/report/report.json is not a report Snare wrote. Run snare_attack again.", true);
  const v = data.verdict ?? {};
  const lines = [`Verdict ${v.overall} (exit code ${v.exitCode}) for ${data.target ?? "this folder"} at ${data.where}.`];
  for (const l of v.lines ?? []) lines.push(`${l.label}: ${l.state}. ${l.reason}`);
  const fs = Array.isArray(data.findings) ? data.findings : [];
  for (const f of fs) lines.push(`${f.id} ${f.lane} ${f.severity} (${f.confirmed}): ${f.title} | ${f.target} | rerun: ${f.rerun}`);
  if (fs.length === 0) lines.push("No findings.");
  return text(cut(lines.join("\n")));
}

const refOk = (v) => typeof v === "string" && REF.test(v) && !v.includes("..");
const requestOk = (v) => typeof v === "string" && v.length <= MAX_REQUEST && !v.trimStart().startsWith("-") && !/[\u0000-\u001f]/.test(v);
const REQUEST_HINT = `request must be the person's own words: text of at most ${MAX_REQUEST} characters that does not start with a dash.`;
const SINCE_HINT = "since must be a branch, tag or commit, like main or origin/main.";

async function plan(args, deps) {
  if (!requestOk(args.request)) return text(REQUEST_HINT, true);
  if (!httpUrl(args.url)) return text(URL_HINT, true);
  if (args.since !== undefined && !refOk(args.since)) return text(SINCE_HINT, true);
  const r = await deps.cli(["check", args.request, "--url", args.url, "--plan", ...(args.since ? ["--since", args.since] : []), AGENT], LIMITS.quickMs);
  if (r?.code === null || r?.code === undefined) return text(`Snare did not finish: ${r?.error ?? "it was stopped"}.`, true);
  const body = [r.stdout, r.stderr].filter((s) => s && s.trim()).join("\n");
  const id = /Plan id: ([0-9a-f]{8})\b/.exec(body)?.[1];
  if (r.code !== 0 || !id) return text(`snare exit code ${r.code} (${ATTACK_MEANING[r.code] ?? "unknown"}), so there is no plan to run.\n${cut(body)}`, true);
  (deps.plans ??= new Map()).set(id, { request: args.request, url: args.url, since: args.since });
  return text(`${cut(body)}\n\nplan_id: ${id}\nShow this plan to the person. To run exactly it, call snare_run with the same request, url and since, this plan_id, and the max_model_calls they agree to (0 runs only checks that use no model).`);
}

async function run(args, deps) {
  if (!Number.isInteger(args.max_model_calls) || args.max_model_calls < 0 || args.max_model_calls > MAX_CALLS) {
    return text(args.max_model_calls === undefined ? NO_BUDGET : `max_model_calls must be a whole number from 0 to ${MAX_CALLS}. 0 runs keyless lanes only.`, true);
  }
  if (typeof args.plan_id !== "string" || !PLAN_ID.test(args.plan_id)) return text("plan_id must be the 8-character id snare_plan returned.", true);
  if (!requestOk(args.request)) return text(REQUEST_HINT, true);
  if (!httpUrl(args.url)) return text(URL_HINT, true);
  if (args.since !== undefined && !refOk(args.since)) return text(SINCE_HINT, true);
  const shown = deps.plans?.get(args.plan_id);
  if (!shown) return text("This plan was not shown by snare_plan in this session: call snare_plan first, show the plan to the person, then run it.", true);
  if (shown.request !== args.request || shown.url !== args.url || shown.since !== args.since) {
    return text("The request, url or since does not match the plan that was shown. Call snare_plan with the new values and show that plan first.", true);
  }
  const argv = ["check", args.request, "--url", args.url, "--yes", "--plan-id", args.plan_id, "--max-model-calls", String(args.max_model_calls), ...(args.since ? ["--since", args.since] : []), AGENT];
  const r = await deps.cli(argv, LIMITS.attackMs);
  if (r?.code === 2 && /plan changed/i.test(`${r.stdout}\n${r.stderr}`)) {
    deps.plans.delete(args.plan_id);
    return text(`Snare did not run anything: the plan changed; call snare_plan again and show the person the new plan.\n${cut([r.stdout, r.stderr].filter((s) => s && s.trim()).join("\n"))}`, true);
  }
  return outcome(r, ATTACK_MEANING);
}

async function local(name, args, deps) {
  if (name === "snare_plan") return plan(args, deps);
  if (name === "snare_run") return run(args, deps);
  if (name === "snare_recheck") {
    if (args.url !== undefined && !httpUrl(args.url)) return text(URL_HINT, true);
    return outcome(await deps.cli(["recheck", "--yes", "--max-model-calls", "0", ...(args.url ? ["--url", args.url] : [])], LIMITS.attackMs), ATTACK_MEANING);
  }
  if (name === "snare_findings") return findings(await deps.readReport());
  if (name === "snare_map_change") return mapChange(deps.top ?? process.cwd(), args);
  if (name === "snare_suspect") return suspect(deps.top ?? process.cwd(), args);
  if (name === "snare_doctor") {
    const r = await deps.cli(["doctor", "--json"], LIMITS.quickMs);
    if (r?.code === null || r?.code === undefined) return text(`snare doctor did not finish: ${r?.error ?? "it was stopped"}.`, true);
    return text(cut(r.stdout || r.stderr || "snare doctor printed nothing."));
  }
  if (name === "snare_attack") {
    if (!httpUrl(args.url)) return text(URL_HINT, true);
    if (args.lanes !== undefined && !(typeof args.lanes === "string" && LANES.test(args.lanes))) return text("lanes must be a comma list of lane names, like access,secrets.", true);
    if (args.changed_since !== undefined && !(typeof args.changed_since === "string" && REF.test(args.changed_since) && !args.changed_since.includes(".."))) {
      return text("changed_since must be a branch, tag or commit, like main or origin/main.", true);
    }
    const argv = ["attack", "--url", args.url, ...(args.lanes ? ["--lanes", args.lanes] : []), ...(args.changed_since ? ["--changed-since", args.changed_since] : []), ...(args.dry_run === true ? ["--dry-run"] : []), AGENT];
    return outcome(await deps.cli(argv, LIMITS.attackMs), ATTACK_MEANING);
  }
  if (typeof args.id !== "string" || !ID.test(args.id)) return text("id must be a finding id like f-1a2b3c4, printed under each finding.", true);
  if (args.url !== undefined && !httpUrl(args.url)) return text(URL_HINT, true);
  return outcome(await deps.cli(["rerun", args.id, ...(args.url ? ["--url", args.url] : [])], LIMITS.attackMs), RERUN_MEANING);
}

/** The snare command: SNARE_CLI (a path to snare.mjs), else this repository's plugin/cli/snare.mjs, else snare on PATH. */
function cliCommand(env, here = HERE) {
  if (env.SNARE_CLI) return [process.execPath, [path.resolve(env.SNARE_CLI)]];
  const copy = path.resolve(here, "..", "cli", "snare.mjs");
  return existsSync(copy) ? [process.execPath, [copy]] : ["snare", []];
}

const running = new Set();

/** Runs the CLI as its own process group (no shell) and resolves { code, stdout, stderr, error }. At the time limit the whole group gets
 *  Ctrl+C, as a terminal would send it, then a kill 10 seconds later. Only the end of long output is kept. */
export function runCli(args, { cwd, env, timeoutMs, spawn = nodeSpawn, here = HERE }) {
  const [cmd, pre] = cliCommand(env, here);
  return new Promise((resolve) => {
    let out = "", err = "", done = false, child;
    const keep = (s, chunk) => (s + chunk).slice(-LIMITS.outputChars * 2);
    const group = (sig) => {
      try {
        if (process.platform === "win32") child.kill(sig);
        else process.kill(-child.pid, sig);
      } catch { /* already gone */ }
    };
    try {
      child = spawn(cmd, [...pre, ...args], { cwd, env, stdio: ["ignore", "pipe", "pipe"], shell: false, detached: process.platform !== "win32" });
    } catch (e) {
      resolve({ code: null, stdout: "", stderr: "", error: e?.code ?? "it could not start" });
      return;
    }
    running.add(group);
    const timer = setTimeout(() => { group("SIGINT"); setTimeout(() => group("SIGKILL"), 10_000).unref(); }, timeoutMs);
    const finish = (code, error) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      running.delete(group);
      resolve({ code, stdout: out, stderr: err, error });
    };
    child.stdout.on("data", (c) => { out = keep(out, c.toString()); });
    child.stderr.on("data", (c) => { err = keep(err, c.toString()); });
    child.on("error", (e) => finish(null, e?.code === "ENOENT" ? "the snare command was not found: install Snare, or set SNARE_CLI to its snare.mjs" : (e?.code ?? "an error")));
    child.on("close", (code, signal) => finish(code ?? (signal === "SIGINT" ? 130 : null), code === null && signal ? `stopped (${signal})` : undefined));
  });
}

function readReport(top) {
  const p = path.join(top, ".snare", "report", "report.json");
  try {
    const st = lstatSync(p);
    return st.isFile() && st.size <= LIMITS.reportBytes ? readFileSync(p, "utf8") : null;
  } catch {
    return null;
  }
}

export async function handle(msg, deps) {
  const { id, method, params } = msg ?? {};
  const reply = (result) => ({ jsonrpc: "2.0", id, result });
  const fail = (code, message) => ({ jsonrpc: "2.0", id, error: { code, message } });
  if (id === undefined || id === null) return null; // notifications
  if (method === "initialize") {
    return reply({ protocolVersion: params?.protocolVersion ?? "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "snare", version: "0.2.0" },
      instructions: "Call snare_briefing before writing code and snare_check before saying you are done. When the person says what to check, call snare_plan, show them the plan, and run it with snare_run and the model-call budget they agree (0 runs only checks that use no model); after a fix call snare_recheck. For a finished change, follow the snare-after-change skill: snare_map_change, then snare_suspect for each flaw you suspect (suspected is not proven). snare_attack, snare_rerun, snare_doctor and snare_findings also run Snare on this machine and need no hosted server." });
  }
  if (method === "ping") return reply({});
  if (method === "tools/list") return reply({ tools: TOOLS });
  if (method === "tools/call") {
    if (params?.name === "snare_briefing") {
      const b = await deps.briefing().catch(() => "");
      return reply(text(b?.trim() ? b : "No house rules or past mistakes for this repository yet. Build as you normally would, then call snare_check."));
    }
    if (params?.name === "snare_check") {
      const r = await deps.check().catch(() => null);
      if (!r || r.outcome === "error") return reply(text("Snare could not check this change now; it will check it at the pull request. You can finish."));
      if (r.outcome === "unauthorized") return reply(text("This Snare token is not valid. Ask the person to create a new one in Snare's Setup page."));
      if (r.outcome === "blocked") return reply(text(r.instructions || "Snare found problems in your change. Fix them, then call snare_check again.", true));
      if (r.outcome === "nothing") return reply(text("No changes to check yet."));
      return reply(text(r.instructions ? `Snare passed this change.\n${r.instructions}` : "Snare passed this change. You can finish."));
    }
    if (TRAPS_TOOLS.some((t) => t.name === params?.name)) return reply(await trapsCall(params.name, params.arguments ?? {}, deps));
    if (PROTECT_TOOLS.some((t) => t.name === params?.name)) return reply(await protectCall(params.name, params.arguments ?? {}, deps));
    if (LOCK_TOOLS.some((t) => t.name === params?.name)) return reply(await lockCall(params.name, params.arguments ?? {}, deps));
    if (REQUEST_TOOLS.some((t) => t.name === params?.name)) return reply(await requestCall(params.name, params.arguments ?? {}, deps));
    if (MATRIX_TOOLS.some((t) => t.name === params?.name)) return reply(await matrixCall(params.name, params.arguments ?? {}, deps));
    if (RACE_TOOLS.some((t) => t.name === params?.name)) return reply(await raceCall(params.name, params.arguments ?? {}, deps));
    if (LOOP_TOOLS.some((t) => t.name === params?.name)) return reply(await loopCall(params.name, params.arguments ?? {}, deps));
    if (LOCAL_TOOLS.some((t) => t.name === params?.name)) return reply(await local(params.name, params.arguments ?? {}, deps));
    return fail(-32602, `Unknown tool: ${params?.name ?? ""}`);
  }
  return fail(-32601, `Method not found: ${method}`);
}

function setup(cwd, env) {
  const token = env.SNARE_TOKEN?.trim() || (existsSync(path.join(homedir(), ".snare", "token")) ? readFileSync(path.join(homedir(), ".snare", "token"), "utf8").trim() : "");
  const urlFile = path.join(homedir(), ".snare", "url");
  const base = serverUrl(env, () => (existsSync(urlFile) ? readFileSync(urlFile, "utf8") : null));
  const git = (args) => execFileSync("git", args, { cwd, encoding: "utf8", maxBuffer: 20_000_000, stdio: ["ignore", "pipe", "ignore"] });
  let top = cwd, repository = "";
  try {
    top = git(["rev-parse", "--show-toplevel"]).trim();
    repository = repoName(git(["config", "--get", "remote.origin.url"]));
  } catch {
    // not a git repository, or no remote
  }
  const agent = agentId(env);
  const headers = { "content-type": "application/json", authorization: `Bearer ${token}` };
  let round = 0;
  const session = `mcp-${process.pid}-${Date.now()}`;
  return {
    plans: new Map(),
    loopDir: top,
    top,
    cli: (args, timeoutMs) => runCli(args, { cwd: top, env, timeoutMs }),
    readReport: async () => readReport(top),
    briefing: async () => {
      if (!token || !base) return "";
      const res = await fetch(`${base}/api/agent/briefing?repository=${encodeURIComponent(repository)}&agent=${agent}`, { headers, signal: AbortSignal.timeout(5000) });
      return res.ok ? String((await res.json())?.text ?? "") : "";
    },
    check: async () => {
      if (!token || !base) return { outcome: "unauthorized" };
      const g = (args) => execFileSync("git", args, { cwd: top, encoding: "utf8", maxBuffer: 20_000_000, stdio: ["ignore", "pipe", "ignore"] });
      const change = collectChange(top, g, (p) => (existsSync(p) ? readFileSync(p) : null));
      if (change.files.length === 0 && change.deleted.length === 0) return { outcome: "nothing" };
      round += 1;
      const res = await fetch(`${base}/api/agent/check`, { method: "POST", headers, signal: AbortSignal.timeout(55_000),
        body: JSON.stringify({ repository, sessionRef: session, round: Math.min(round, 10), agent, model: env.SNARE_MODEL || null, ...change }) });
      if (res.status === 401) return { outcome: "unauthorized" };
      return res.ok ? await res.json() : null;
    },
  };
}

/** Runs the server on stdio until stdin closes (resolves 0). `snare mcp` calls this with SNARE_CLI set to its own snare.mjs. */
export function serve(env = process.env, cwd = env.SNARE_CWD || process.cwd()) {
  const deps = setup(cwd, env);
  const rl = createInterface({ input: process.stdin });
  rl.on("line", async (line) => {
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      return;
    }
    const out = await handle(msg, deps);
    if (out) process.stdout.write(`${JSON.stringify(out)}\n`);
  });
  return new Promise((resolve) => rl.on("close", () => { for (const stop of running) stop("SIGINT"); resolve(0); }));
}

if (process.argv[1] === fileURLToPath(import.meta.url)) serve();
