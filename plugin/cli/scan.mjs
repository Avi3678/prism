// snare scan: weak points with no model. Repository checks (weak.mjs), then Snare's no-model lanes against the running app when an
// address is known, then .snare/weak-points.md and .json as a fix list for the coding agent. --deep hands over to the deep scan,
// which installs only after a yes and is never part of the default path.
import { readFileSync } from "node:fs";
import path from "node:path";
import { buildMap, readMap, writeMap, writeState } from "./map.mjs";
import { staticWeakPoints } from "./weak.mjs";

export const WEAK_SCHEMA = "snare-weak-points-1";
export const SCAN_USAGE = `Usage: snare scan [--url <address of your running app>] [--dir <folder>] [--json]
       snare scan --deep [--mode quick|standard|deep] [--url <address>] [--install] [--yes]

Weak points, with no model: tracked env and key files, risky CI workflows, literal tokens in agent config, admin routes with no
visible auth check, then Snare's no-model checks against your running app (security headers, exposed files, secrets in pages,
sign-in limits, the link crawl). Writes .snare/weak-points.md and .json, a fix list for your coding agent.
--deep runs the deep scan (optional, off by default; it installs only after you say yes, and it needs Docker and a model key).
Exit codes: 0 no open weak points, 2 at least one open, 1 error, 3 the deep scan is not available.`;

export const NO_APP = "App checks: NOT CHECKED (no running app; snare drill starts a copy)";
export const NO_DEEP = "The deep scan is not part of this build.";

const valueOf = (args, flag) => {
  const i = args.indexOf(flag);
  return i >= 0 ? args[i + 1] : undefined;
};
const TAKES = ["--url", "--dir", "--mode"];
const FLAGS = ["--json", "--deep", "--install", "--yes"];

function parse(args) {
  for (let i = 0; i < args.length; i++) {
    if (TAKES.includes(args[i])) {
      if (args[i + 1] === undefined || args[i + 1].startsWith("--")) return { error: `${args[i]} needs a value.` };
      i++;
    } else if (!FLAGS.includes(args[i])) return { error: `Unknown option ${args[i]}.` };
  }
  const mode = valueOf(args, "--mode") ?? "quick";
  if (!["quick", "standard", "deep"].includes(mode)) return { error: "--mode is quick, standard or deep." };
  return { url: valueOf(args, "--url"), json: args.includes("--json"), deep: args.includes("--deep"), install: args.includes("--install"), yes: args.includes("--yes"), mode };
}

function readPrior(dir) {
  try {
    const j = JSON.parse(readFileSync(path.join(dir, ".snare", "weak-points.json"), "utf8"));
    return j?.schema === WEAK_SCHEMA && Array.isArray(j.items) ? j.items : [];
  } catch {
    return [];
  }
}

/** Items open now, plus those that were open last run and are gone now, marked fixed. */
export function mergeWithPrior(items, prior) {
  const now = new Set(items.map((i) => i.id));
  const fixed = prior.filter((p) => p.status === "open" && !now.has(p.id)).map((p) => ({ ...p, status: "fixed" }));
  return [...items, ...fixed];
}

export function toMarkdown(result) {
  const open = result.items.filter((i) => i.status === "open");
  const fixed = result.items.filter((i) => i.status === "fixed");
  const lines = ["# Weak points", "", `Written by snare scan at ${result.time}. No model was used. Ask your coding agent to apply each fix, then run snare scan again.`, ""];
  if (!open.length) lines.push("No open weak points from Snare's repository checks.", "");
  for (const i of open) lines.push(`## ${i.id}`, "", `- Where: ${i.where}`, `- Why: ${i.why}`, `- Fix: ${i.fix}`, `- Status: open`, "");
  if (fixed.length) {
    lines.push("## Fixed since the last run", "");
    for (const i of fixed) lines.push(`- ${i.id} (${i.where})`);
    lines.push("");
  }
  lines.push("## App checks", "", result.app.line, "");
  return lines.join("\n");
}

async function deepScan(opts, { runAttack, env, errWrite = (t) => process.stderr.write(t) }) {
  const argv = ["--mode", opts.mode, ...(opts.url ? ["--url", opts.url] : []), ...(opts.install ? ["--install"] : []), ...(opts.yes ? ["--yes"] : [])];
  let all = "";
  const code = await runAttack(argv, { command: "deep-scan", env, collect: (t) => { all += t; if (!all.startsWith("usage:")) errWrite(t); } });
  if (code === 2 && /invalid choice: 'deep-scan'/.test(all)) return { code: 3, text: NO_DEEP };
  if (all.startsWith("usage:")) errWrite(all);
  return { code, text: "" };
}

export async function runScan(args, { dir, runAttack, sandboxUrl = null, env = process.env, inventory, now = () => new Date(), errWrite } = {}) {
  if (args.includes("--help") || args.includes("-h")) return { code: 0, text: SCAN_USAGE };
  const opts = parse(args);
  if (opts.error) return { code: 2, text: `${opts.error}\n\n${SCAN_USAGE}` };
  if (opts.deep) return deepScan({ ...opts, url: opts.url ?? env.SNARE_APP_URL ?? sandboxUrl ?? undefined }, { runAttack, env, errWrite });
  let map = readMap(dir);
  if (!map) {
    map = await buildMap(dir, { inventory });
    writeMap(dir, map);
  }
  const items = staticWeakPoints(dir, map);
  const url = opts.url ?? env.SNARE_APP_URL ?? sandboxUrl ?? null;
  let app;
  if (url) {
    const code = await runAttack(["weak points", "--yes", "--max-model-calls", "0", "--no-attacker", "--url", url], { command: "check", env });
    const said = { 0: "clear", 1: "HOLD, a check failed", 2: "could not start", 3: "incomplete, not everything was checked" }[code] ?? `exit ${code}`;
    app = { url, code, line: `App checks against ${url}: ${said}. snare report shows the results.` };
  } else app = { url: null, code: null, line: NO_APP };
  const merged = mergeWithPrior(items, readPrior(dir));
  const result = { schema: WEAK_SCHEMA, time: now().toISOString(), items: merged, app };
  writeState(dir, "weak-points.json", `${JSON.stringify(result, null, 2)}\n`);
  writeState(dir, "weak-points.md", toMarkdown(result));
  const open = merged.filter((i) => i.status === "open");
  const fixed = merged.filter((i) => i.status === "fixed");
  const lines = [];
  for (const i of open) lines.push(`OPEN   ${i.where}: ${i.why}`);
  for (const i of fixed) lines.push(`FIXED  ${i.where}`);
  lines.push(app.line);
  lines.push(`${open.length} open weak point${open.length === 1 ? "" : "s"}${fixed.length ? `, ${fixed.length} fixed since the last run` : ""}. Fix list for your coding agent: .snare/weak-points.md`);
  const code = open.length || app.code === 1 ? 2 : app.code === 2 ? 1 : 0;
  return { code, text: opts.json ? JSON.stringify(result, null, 2) : lines.join("\n"), result };
}
