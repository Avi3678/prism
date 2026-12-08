// snare protect: the whole flow in one command. Map the repository, list weak points (no model), plan and install every trap kind
// that fits (after a yes: Snare writes only its own files), print the wiring for the coding agent, and drill the traps when the app is
// already wired. It never edits an app file, never turns blocking on and never reaches an address that is not on this machine.
import { execFileSync } from "node:child_process";
import { lstatSync, readFileSync } from "node:fs";
import path from "node:path";
import { buildMap, summarize, writeMap } from "./map.mjs";
import { runScan } from "./scan.mjs";

export const PROTECT_USAGE = `Usage: snare protect [--origin https://<your site>] [--near <words>] [--add <kind,...>] [--yes] [--no-drill] [--start "<command>"] [--dir <folder>]

1 map the repository (.snare/map.json), 2 list weak points with no model (.snare/weak-points.md), 3 plan and install every trap kind
that fits (snare.traps.toml, the runtime file and decoy files: Snare's own files, never your app's), then print the wiring for your
coding agent, 4 drill the traps in a sandbox copy when the app is already wired.
--origin   your deployed site's address (https, a host name, nothing after it): needed for callback credentials, CI canaries, the decoy
           MCP entry and the clone beacon. Stated by you, not verified.
--near     words naming routes to place decoys beside, like billing.
--add      kinds to add to an existing plan: decoy_admin, callback_credential, ci_canary, mcp_decoy, clone_beacon.
--yes      plan and install without asking (with no terminal, Snare asks for this flag instead of a question).`;

export const ASK = "Plan and install traps? This writes snare.traps.toml, the runtime file and decoy files, never your app's files.";
export const HAND_OFF = "Ask your coding agent to apply the wiring, then run snare drill.";
export const LOG_HINT = "For local development, start your app with SNARE_TRAPS_LOG=.snare/alerts.jsonl to keep every alert in a file you and your agent can read.";
export const KINDS = ["decoy_admin", "callback_credential", "ci_canary", "mcp_decoy", "clone_beacon"];

/** Mirrors the engine's schema.origin_problem: https, a host name (no IP, not localhost), no path, query, user or port but 443. */
export function originProblem(url) {
  if (typeof url !== "string" || !url || url.length > 253) return "origin must be a web address like https://app.example.com.";
  let u;
  try { u = new URL(url); } catch { return "origin is not a valid web address."; }
  if (u.protocol !== "https:") return "origin must start with https://.";
  if (u.username || u.password || /@/.test(url.split("/")[2] ?? "")) return "origin must not carry a user name or password.";
  const raw = url.replace(/^https:\/\/[^/?#]*/i, "");
  if (!["", "/"].includes(raw)) return "origin must be only the site's address, with no path, query or fragment.";
  if (u.port && u.port !== "443") return "origin must use the standard https port.";
  const host = u.hostname.toLowerCase();
  if (!host || host === "localhost" || host.endsWith(".localhost") || host.startsWith("[")) return "origin must be a public host name, not localhost or an address.";
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return "origin must be a host name, not an IP address.";
  if (!/^(?:[a-z0-9-]{1,63}\.)+[a-z0-9-]{2,63}$/.test(host)) return "origin must be a host name like app.example.com.";
  return null;
}

const TAKES = ["--origin", "--near", "--add", "--start", "--dir"];

export function parseProtect(args) {
  const o = { yes: false, drill: true };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (TAKES.includes(a)) {
      if (args[i + 1] === undefined || args[i + 1].startsWith("--")) return { error: `${a} needs a value.` };
      o[a.slice(2)] = args[++i];
    } else if (a === "--yes" || a === "-y") o.yes = true;
    else if (a === "--no-drill") o.drill = false;
    else return { error: `Unknown option ${a}.` };
  }
  if (o.origin !== undefined) {
    const why = originProblem(o.origin);
    if (why) return { error: `--origin: ${why}` };
  }
  if (o.add !== undefined) {
    const bad = o.add.split(",").map((x) => x.trim()).filter((x) => x && !KINDS.includes(x));
    if (bad.length) return { error: `--add: ${bad[0]} is not a kind Snare can add (it adds ${KINDS.join(", ")}).` };
  }
  if (o.near !== undefined && !/^[A-Za-z0-9 ,_-]{1,80}$/.test(o.near)) return { error: "--near takes plain words, like billing." };
  return { opts: o };
}

const SNARE_OWN = new Set(["snare-traps.mjs", "snare_traps.py", "snare-traps.plan.json", "snare.traps.toml", "snare.traps.gitleaks.toml"]);
const SOURCE = /\.(?:[cm]?[jt]sx?|py)$/;

/** True when an app source file (not one of Snare's own) loads the traps runtime: a drill would then find its startup line. */
export function isWired(dir, { files } = {}) {
  let list = files;
  if (!list) {
    try {
      list = execFileSync("git", ["-c", "core.fsmonitor=false", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], { cwd: dir, maxBuffer: 50_000_000, timeout: 20_000, stdio: ["ignore", "pipe", "ignore"] }).toString().split("\0").filter(Boolean);
    } catch {
      return false;
    }
  }
  let n = 0;
  for (const rel of list) {
    if (!SOURCE.test(rel) || SNARE_OWN.has(path.basename(rel)) || rel.startsWith(".snare/") || rel.includes("node_modules/")) continue;
    if (++n > 400) break;
    try {
      const f = path.join(dir, rel);
      if (lstatSync(f).isSymbolicLink() || lstatSync(f).size > 300_000) continue;
      if (/snare[-_]traps|\bload_traps\b|\bloadTraps\b|\bcreateTraps\b/.test(readFileSync(f, "utf8"))) return true;
    } catch { /* gone */ }
  }
  return false;
}

/** The command a person or agent runs after agreeing, with the same options and --yes. */
export function yesCommand(args) {
  const q = (a) => (/^[A-Za-z0-9_./:,=@-]+$/.test(a) ? a : `"${a.replace(/(["\\$`])/g, "\\$1")}"`);
  return `snare protect ${[...args.filter((a) => a !== "--yes" && a !== "-y"), "--yes"].map(q).join(" ")}`;
}

export async function runProtect(args, deps) {
  if (args.includes("--help") || args.includes("-h")) return { code: 0, text: PROTECT_USAGE };
  const parsed = parseProtect(args);
  if (parsed.error) return { code: 2, text: `${parsed.error}\n\n${PROTECT_USAGE}` };
  const o = parsed.opts;
  const { dir, runAttack, inventory, detect, ask, isTTY = false, env = process.env, drill, wired = isWired, out = () => {} } = deps;
  const steps = [];
  const say = (t) => { steps.push(t); out(t); };

  say("1  Map");
  const map = await buildMap(dir, { inventory, detect });
  writeMap(dir, map);
  say(summarize(map).split("\n").map((l) => `   ${l}`).join("\n"));

  say("2  Weak points (no model)");
  const scan = await runScan([], { dir, env, inventory, runAttack: (a, opt) => runAttack(a, opt), sandboxUrl: map.running });
  say(scan.text.split("\n").map((l) => `   ${l}`).join("\n"));

  say("3  Defend");
  if (map.routes.length === 0) {
    say("   Snare found no routes in this repository, so it cannot place traps beside them yet. Nothing was written. Run snare protect again once the app has routes.");
    return { code: 0, text: steps.join("\n"), stopped: true };
  }
  if (!o.yes) {
    if (!isTTY) {
      say(`   ${ASK}\n   Nothing was written. To go ahead, run (or ask your agent to run, after you agree):\n   ${yesCommand(args)}`);
      return { code: 0, text: steps.join("\n"), stopped: true };
    }
    if (!(await ask.confirm(ASK, false))) {
      say("   Not planned; nothing was written.");
      return { code: 0, text: steps.join("\n"), stopped: true };
    }
  }
  const planArgv = ["plan", "--dir", dir, ...(o.origin ? ["--origin", o.origin] : []), ...(o.near ? ["--near", o.near] : []), ...(o.add ? ["--add", o.add] : [])];
  let planText = "";
  const planCode = await runAttack(planArgv, { command: "traps", env, collect: (t) => { planText += t; } });
  if (![0, 1].includes(planCode)) {
    say(`   snare traps plan did not finish (exit ${planCode}):\n${planText.trim().split("\n").slice(-8).map((l) => `   ${l}`).join("\n")}`);
    return { code: 1, text: steps.join("\n") };
  }
  const leftOut = planText.split("\n").filter((l) => /left out|already planned|not a kind|is now a real route/.test(l));
  let installText = "";
  const installCode = await runAttack(["install", "--dir", dir], { command: "traps", env, collect: (t) => { installText += t; } });
  if (![0, 1].includes(installCode)) {
    say(`   snare traps install did not finish (exit ${installCode}):\n${installText.trim().split("\n").slice(-8).map((l) => `   ${l}`).join("\n")}`);
    return { code: 1, text: steps.join("\n") };
  }
  say(installText.trimEnd());
  say(HAND_OFF);

  let drillCode = 0;
  say("4  Drill");
  if (!o.drill) say("   Skipped (--no-drill).");
  else if (!wired(dir)) say("   Not yet: the traps runtime is not wired into this app. Once your coding agent applies the wiring, run snare drill.");
  else {
    const r = await drill([...(o.start ? ["--start", o.start] : []), "--dir", dir]);
    drillCode = r.code;
    say(r.text.split("\n").map((l) => `   ${l}`).join("\n"));
  }

  say("\nSummary");
  say(`   Mapped ${map.routes.length} routes; weak points in .snare/weak-points.md; traps in snare.traps.toml (Snare's own files only).`);
  if (leftOut.length) say(["   Left out or kept as it was:", ...leftOut.map((l) => `     ${l.trim()}`)].join("\n"));
  say(`   ${LOG_HINT}`);
  return { code: drillCode === 2 ? 2 : drillCode === 1 ? 1 : 0, text: steps.join("\n") };
}
