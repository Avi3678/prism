// The one front the CLI and the MCP tools share: prism loop start | status | next | record | stop, and prism_loop_next / prism_loop_record.
import { randomBytes } from "node:crypto";
import { existsSync, lstatSync, readFileSync } from "node:fs";
import path from "node:path";
import { detectTestCommand, parseCommand, readPrismReport, realHarden, realVerify } from "./adapters.mjs";
import * as ctl from "./controller.mjs";
import { ID, LIMITS, LedgerError, load } from "./ledger.mjs";

export const LOOP_USAGE = `Usage: prism loop start [--max-rounds N] [--test-command "<cmd>"] [--e2e-command "<cmd>"] [--client-code] [--canary <id>]... [--dir <folder>] [--json]
       prism loop status | next [--dir <folder>] [--json]
       prism loop record <simulate|fix_and_harden|verify> --json '<payload>' | --file <path> [--dir <folder>]
       prism loop stop [--reason "<text>"] [--dir <folder>]

Your coding agent drives the loop: attack simulation, find, fix and harden, verify, then repeat. Each call prints where it is and exactly what to do next.
It runs on this machine, on your own project only, with no account and no network, and never calls a model. Early: not yet tried on real projects.
It stops, naming the rule: converged, not improving, blocked, or round limit (default 5, at most 10). It never says your app is secure.`;

export function makeDeps(project, settings, over = {}) {
  return {
    dir: project, now: () => new Date().toISOString().replace(/\.\d+Z$/, "Z"), rand: () => randomBytes(4).toString("hex"),
    readReport: readPrismReport,
    verify: realVerify({ testCommand: settings.testCommand, e2eCommand: settings.e2eCommand }),
    harden: realHarden(), ...over,
  };
}

/** The api the tools and the CLI call. `over` swaps adapters and the clock (tests). */
export function loopApi(projectDir, over = {}) {
  const project = path.resolve(projectDir);
  const settings = () => load(project).ledger?.settings ?? {};
  const guard = (fn) => async (...a) => {
    try { return await fn(...a); } catch (e) { return { ok: false, error: e instanceof LedgerError ? e.message : `Prism could not do that (${e?.code ?? e?.name ?? "error"}).` }; }
  };
  const api = {
    start: async (opts = {}) => {
      const o = { ...opts };
      if (o.testCommand === undefined) o.testCommand = detectTestCommand(project);
      if (o.testCommand && !parseCommand(o.testCommand)) return { ok: false, error: "The test command must be plain words, like npm test: no quotes, pipes or shell characters, because Prism runs it without a shell." };
      if (o.e2eCommand && !parseCommand(o.e2eCommand)) return { ok: false, error: "The e2e command must be plain words, like npm run e2e." };
      return ctl.start(project, o, makeDeps(project, o, over));
    },
    status: () => ctl.status(project),
    record: (step, payload) => ctl.record(project, step, payload, makeDeps(project, settings(), over)),
    stop: (reason) => ctl.stop(project, reason, makeDeps(project, settings(), over)),
  };
  return Object.fromEntries(Object.entries(api).map(([k, f]) => [k, guard(f)]));
}

const num = (v) => (/^\d+$/.test(v ?? "") ? Number(v) : NaN);

/** Parses the CLI words after "loop". */
export function parseLoopArgs(args) {
  const [verb, ...rest] = args;
  const o = { verb, dir: ".", canaries: [], json: false };
  let i = 0;
  if (verb === "record") { o.step = rest[0]; i = 1; }
  for (; i < rest.length; i++) {
    const a = rest[i], v = rest[i + 1];
    const need = () => { if (v === undefined || v.startsWith("--")) throw new Error(`${a} needs a value`); i++; return v; };
    if (a === "--max-rounds") o.maxRounds = num(need());
    else if (a === "--test-command") o.testCommand = need();
    else if (a === "--e2e-command") o.e2eCommand = need();
    else if (a === "--client-code") o.clientCode = true;
    else if (a === "--canary") o.canaries.push(need());
    else if (a === "--dir") o.dir = need();
    else if (a === "--reason") o.reason = need();
    else if (a === "--json") { if (verb === "record" && v !== undefined && !v.startsWith("--")) o.payload = need(); else o.json = true; }
    else if (a === "--file") o.file = need();
    else throw new Error(`Unknown option ${String(a).slice(0, 40)}`);
  }
  return o;
}

export function format(v) {
  if (!v.ok) return [`Prism loop: ${v.error}`, ...(v.nextSteps?.length ? ["", "Next:", ...v.nextSteps.map((s, i) => `${i + 1}. ${s}`)] : [])].join("\n");
  const L = [`Prism loop ${v.loopId}: ${v.phase === "stopped" ? "stopped" : `round ${v.round} of ${v.maxRounds}, step ${v.phase}`} (rev ${v.rev})`];
  if (v.stop) L.push(`Stop rule: ${v.stop.rule}${v.stop.also.length ? ` (also: ${v.stop.also.join(", ")})` : ""}. ${v.stop.reason}`);
  if (v.result) {
    L.push("Checked:", ...v.result.checked.map((s) => `  - ${s}`));
    L.push("NOT CHECKED:", ...(v.result.notChecked.length ? v.result.notChecked.map((s) => `  - ${s}`) : ["  - (nothing was skipped, but see the list above for what was not looked at)"]));
    L.push(`Still open: proven ${v.result.open.proven.join(", ") || "none"}; suspected ${v.result.open.suspected.join(", ") || "none"}`);
  } else if (v.notChecked) L.push("NOT CHECKED so far:", ...v.notChecked.map((s) => `  - ${s}`));
  L.push("", "Next:", ...v.nextSteps.map((s, i) => `${i + 1}. ${s}`));
  return L.join("\n");
}

const MAX_PAYLOAD = 200_000;
function readPayload(o, dir) {
  if (o.payload !== undefined) return o.payload.length > MAX_PAYLOAD ? null : o.payload;
  if (o.file) {
    const p = path.resolve(dir, o.file);
    const st = lstatSync(p);
    return st.isFile() && st.size <= MAX_PAYLOAD ? readFileSync(p, "utf8") : null;
  }
  return null;
}

/** prism loop ... -> { code, text }. Exit code 0 ok, 2 refused or could not run. */
export async function runLoop(args, { cwd, over = {} } = {}) {
  let o;
  try {
    if (args.includes("--help") || args.includes("-h") || args.length === 0) return { code: args.length ? 0 : 2, text: LOOP_USAGE };
    o = parseLoopArgs(args);
  } catch (e) { return { code: 2, text: `${e.message}\n\n${LOOP_USAGE}` }; }
  const dir = path.resolve(cwd, o.dir);
  if (!existsSync(dir)) return { code: 2, text: `${dir} does not exist.` };
  const api = loopApi(dir, over);
  let v;
  if (o.verb === "start") v = await api.start({ maxRounds: o.maxRounds, testCommand: o.testCommand, e2eCommand: o.e2eCommand, clientCode: o.clientCode, canaries: o.canaries });
  else if (o.verb === "status" || o.verb === "next") v = await api.status();
  else if (o.verb === "stop") v = await api.stop(o.reason);
  else if (o.verb === "record") {
    let payload;
    try { payload = JSON.parse(readPayload(o, dir) ?? "x"); } catch { return { code: 2, text: `record needs --json '<payload>' or --file <path>: a JSON object of at most ${MAX_PAYLOAD} bytes.` }; }
    v = await api.record(o.step, payload);
  } else return { code: 2, text: LOOP_USAGE };
  return { code: v.ok ? 0 : 2, text: o.json ? JSON.stringify(v, null, 2) : format(v) };
}
export { ID, LIMITS };
