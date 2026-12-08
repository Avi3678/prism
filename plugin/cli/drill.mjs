// snare drill: prove every trap and every alert channel in a sandbox copy of the wired app. The copy runs on 127.0.0.1 with a
// throwaway secret, the in-memory sink and the local alert log, and no outbound sink; Snare sends one harmless attacker-like request
// per trap (snare traps verify --no-attack) and reads the alerts back. --sinks also sends one marked test alert to each outbound sink
// set in your own shell, after a yes. Nothing here reaches an address that is not on this machine unless you pass --sinks.
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { writeState } from "./map.mjs";
import { eventsToken, verifySummary } from "./try-traps.mjs";

export const DRILL_SCHEMA = "snare-drill-1";
export const DRILL_USAGE = `Usage: snare drill [--keep] [--start "<command>"] [--sinks [--yes]] [--dir <folder>] [--json]

Copies this repository as you see it (committed and uncommitted) to .snare/sandbox/<run>/, starts the copy on 127.0.0.1 with a
throwaway secret, sends one harmless request to each trap and checks that its alert arrived, in memory and in the local alert log.
Writes .snare/drill.json: PASS, FAIL or NOT CHECKED per trap and per channel. The copy runs as you, with no process isolation (the
same as npm run dev), and is removed at the end unless --keep.
--sinks  also send one marked test alert to each outbound sink set in your shell (webhook, Splunk); asks first, or --yes.
Exit codes: 0 no trap failed, 2 a trap failed or could not be checked, 1 the copy could not be made or started.`;

export const NOT_WIRED = "the traps runtime is not wired into this app yet";
export const OUTBOUND = ["SNARE_TRAPS_WEBHOOK", "SNARE_TRAPS_SPLUNK_URL", "SNARE_TRAPS_SPLUNK_TOKEN", "SNARE_TRAPS_ALLOW_PRIVATE_SINK", "SNARE_TRAPS_JA4"];
const SINK_ENV = { webhook: "SNARE_TRAPS_WEBHOOK", splunk: "SNARE_TRAPS_SPLUNK_URL" };

const valueOf = (args, flag) => { const i = args.indexOf(flag); return i >= 0 ? args[i + 1] : undefined; };

function parse(args) {
  for (let i = 0; i < args.length; i++) {
    if (["--start", "--dir"].includes(args[i])) { if (args[i + 1] === undefined) return { error: `${args[i]} needs a value.` }; i++; }
    else if (!["--keep", "--sinks", "--yes", "--json"].includes(args[i])) return { error: `Unknown option ${args[i]}.` };
  }
  return { keep: args.includes("--keep"), sinks: args.includes("--sinks"), yes: args.includes("--yes"), json: args.includes("--json"), start: valueOf(args, "--start") };
}

/** The runtime's startup line ({"snare_traps": "on" | "off", sinks: [...]}) from the copy's output, or null. */
export function runtimeLine(output) {
  let found = null;
  for (const line of String(output).split("\n")) {
    const at = line.indexOf("{");
    if (at < 0 || !line.includes("snare_traps")) continue;
    try {
      const j = JSON.parse(line.slice(at));
      if (j && (j.snare_traps === "on" || j.snare_traps === "off")) found = j;
    } catch { /* not the runtime's line */ }
  }
  return found;
}

/** The planned traps of the copy's runtime plan (snare-traps/snare-traps.plan.json or snare-traps.plan.json). */
export function readPlan(folder) {
  for (const rel of [path.join("snare-traps", "snare-traps.plan.json"), "snare-traps.plan.json"]) {
    try { return JSON.parse(readFileSync(path.join(folder, rel), "utf8")); } catch { /* next */ }
  }
  return null;
}

const clean = (v) => String(v ?? "").replace(/[\x00-\x1f\x7f]/g, "").slice(0, 200);

/** {id: {result, reason}} from verify's PASS / FAIL / NOT CHECKED lines. */
export function verifyResults(text) {
  const out = {};
  for (const l of verifySummary(text).lines) {
    const m = /^(PASS|FAIL|NOT CHECKED) {2}(\S+)(?: {2}\((.*)\))?$/.exec(l);
    if (m) out[m[2]] = { result: m[1], reason: m[3] ?? "" };
  }
  return out;
}

/** An alert-log line with every string stripped of control characters and capped, depth and size bounded. */
export function scrubEvent(v, depth = 0) {
  if (typeof v === "string") return clean(v);
  if (Array.isArray(v)) return depth > 6 ? [] : v.slice(0, 50).map((x) => scrubEvent(x, depth + 1));
  if (v && typeof v === "object") {
    if (depth > 6) return {};
    return Object.fromEntries(Object.entries(v).slice(0, 60).map(([k, x]) => [clean(k).slice(0, 64), scrubEvent(x, depth + 1)]));
  }
  return v;
}

function readLog(file) {
  try {
    return readFileSync(file, "utf8").split("\n").filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
  } catch {
    return [];
  }
}

/** Per sink, from the test-alert output: FAIL when the runtime said the sink failed, else PASS when the command succeeded. */
export function sinkResults(text, code, env) {
  const failed = new Set();
  for (const line of String(text).split("\n")) {
    const at = line.indexOf("{");
    if (at < 0) continue;
    try { const j = JSON.parse(line.slice(at)); if (j?.snare_traps === "sink_failed") failed.add(j.sink); } catch { /* not JSON */ }
  }
  const out = {};
  for (const [sink, name] of Object.entries(SINK_ENV)) out[sink] = !env[name] ? "NOT SET" : failed.has(sink) || code !== 0 ? "FAIL" : "PASS";
  return out;
}

function render(result, copy, keep) {
  const lines = [];
  for (const t of result.traps) lines.push(`${t.result}  ${t.id}${t.reason ? `  (${t.reason})` : ""}`);
  lines.push("", "Alert channels:");
  for (const [k, v] of Object.entries(result.channels)) lines.push(`  ${k}: ${v}`);
  const n = (w) => result.traps.filter((t) => t.result === w).length;
  lines.push("", `${n("PASS")} passed, ${n("FAIL")} failed, ${n("NOT CHECKED")} not checked. Written to .snare/drill.json.`);
  if (keep && copy) lines.push(`The copy was kept at ${path.relative(copy.root, copy.path)} (snare sandbox clean removes it).`);
  return lines.join("\n");
}

export async function runDrill(args, { dir, sandbox, runAttack, ask, isTTY = false, env = process.env, now = () => new Date(), secret = () => randomBytes(32).toString("hex"), startTimeoutMs } = {}) {
  if (args.includes("--help") || args.includes("-h")) return { code: 0, text: DRILL_USAGE };
  const o = parse(args);
  if (o.error) return { code: 2, text: `${o.error}\n\n${DRILL_USAGE}` };
  if (o.sinks && !o.yes && !isTTY) {
    return { code: 2, text: "--sinks sends a marked test alert to your Slack, Discord, webhook or Splunk. With no terminal to ask in, add --yes after you agree: snare drill --sinks --yes" };
  }
  let copy;
  try {
    copy = sandbox.makeCopy(dir, { now });
  } catch (e) {
    return { code: 1, text: `Snare could not make the sandbox copy (${e?.message ?? "unknown error"}).` };
  }
  const plan = readPlan(copy.path);
  const planned = (plan?.traps ?? []).filter((t) => t && t.enabled !== false && t.type !== "breadcrumb");
  const theSecret = secret();
  const logFile = path.join(copy.path, ".snare", "alerts.jsonl");
  let started = null;
  const finish = async (result, code, text) => {
    await started?.stop?.();
    if (!o.keep) sandbox.removeCopy(copy);
    if (result) writeState(dir, "drill.json", `${JSON.stringify(result, null, 2)}\n`);
    return { code, text: o.json && result ? JSON.stringify(result, null, 2) : text, result };
  };
  try {
    started = await sandbox.startCopy(copy, { startCommand: o.start, env: { SNARE_TRAPS_SINK: "memory", SNARE_TRAPS_LOG: logFile, SNARE_TRAPS_SECRET: theSecret, PYTHONUNBUFFERED: "1" },
      drop: OUTBOUND, ...(startTimeoutMs ? { timeoutMs: startTimeoutMs } : {}) });
  } catch (e) {
    started = null;
    return finish(null, 1, `Snare could not start the sandbox copy (${e?.message ?? "unknown error"}).`);
  }
  if (!started?.url) {
    const tail = started?.tail ? `\nLast lines of its output (secrets masked):\n${started.tail}` : "";
    return finish(null, 1, `The sandbox copy did not start: ${started?.error ?? "unknown error"}.${tail}\nIf it needs settings, put them in .snare/sandbox.env (never your real secrets), or pass --start "<command>".`);
  }
  const base = { schema: DRILL_SCHEMA, time: now().toISOString(), snapshot: copy.snapshot };
  const line = runtimeLine(started.output());
  const outboundState = (sink) => (env[SINK_ENV[sink]] ? "NOT SENT (add --sinks)" : "NOT SET");
  if (!line || line.snare_traps !== "on") {
    const reason = line ? `${NOT_WIRED} (the runtime said off: ${clean(line.reason)})` : NOT_WIRED;
    const traps = planned.map((t) => ({ id: t.id, result: "NOT CHECKED", reason }));
    if (!traps.length) traps.push({ id: "-", result: "NOT CHECKED", reason: plan ? reason : "no traps are planned and installed yet (snare protect)" });
    const result = { ...base, traps, channels: { memory: "NOT CHECKED", log: "NOT CHECKED", webhook: outboundState("webhook"), splunk: outboundState("splunk") }, events: [] };
    return finish(result, 2, `${render(result, copy, o.keep)}\nAsk your coding agent to apply the wiring snare traps install printed, then run snare drill again.`);
  }
  let vtext = "";
  const vcode = await runAttack(["verify", "--url", started.url, "--no-attack", "--dir", copy.path], { command: "traps", cwd: copy.path,
    env: { ...env, SNARE_REQUEST_WRITES: "yes", SNARE_TRAPS_EVENTS_TOKEN: eventsToken(theSecret), SNARE_TRAPS_SECRET: "", SNARE_APP_URL: started.url },
    collect: (t) => { vtext += t; } });
  const checked = verifyResults(vtext);
  const traps = planned.map((t) => ({ id: t.id, ...(checked[t.id] ?? { result: "NOT CHECKED", reason: `snare traps verify has no check for a ${clean(t.type)} yet` }) }));
  for (const [id, c] of Object.entries(checked)) if (!traps.some((t) => t.id === id)) traps.push({ id, ...c });
  const fired = traps.filter((t) => t.result === "PASS").map((t) => t.id);
  const memory = Object.keys(checked).length === 0 ? (vcode === 2 ? "FAIL" : "NOT CHECKED") : fired.length ? "PASS" : "FAIL";
  const logged = readLog(logFile);
  const inLog = new Set(logged.map((e) => e?.unmapped?.snare?.trap_id));
  let log;
  if (!(line.sinks ?? []).includes("log")) log = "NOT CHECKED: this runtime has no alert log";
  else log = fired.length && fired.every((id) => inLog.has(id)) ? "PASS" : fired.length ? `FAIL (missing: ${fired.filter((id) => !inLog.has(id)).join(", ")})` : "NOT CHECKED";
  const channels = { memory, log, webhook: outboundState("webhook"), splunk: outboundState("splunk") };
  if (o.sinks) {
    const go = o.yes || (await ask?.confirm?.("Send one marked test alert to each sink set in your shell (it reaches your Slack, Discord, webhook or Splunk)?", false));
    if (go) {
      let stext = "";
      const scode = await runAttack(["test-alert", "--dir", copy.path], { command: "traps", env, cwd: copy.path, collect: (t) => { stext += t; } });
      Object.assign(channels, sinkResults(stext, scode, env));
    }
  }
  const events = logged.slice(-50).map((e) => scrubEvent(e)); // alert-log lines (runtime/alert-event.schema.json), visitor text cleaned
  const result = { ...base, traps, channels, events };
  const bad = traps.some((t) => t.result === "FAIL") || memory === "FAIL" || String(log).startsWith("FAIL") || Object.values(channels).includes("FAIL");
  return finish(result, bad ? 2 : 0, render(result, copy, o.keep));
}
