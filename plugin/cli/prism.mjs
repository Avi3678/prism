#!/usr/bin/env node
// prism init: sets up attacks/, the model and the test accounts (setup.mjs). prism login, logout and models: e2e's sign-in (login.mjs).
// prism attack: runs those files against your app from this machine (attack.mjs starts the engine).
// prism doctor: checks this machine and prints the fix for anything missing (doctor.mjs).
// prism try: attacks a bundled sample app three times, with no account, key or setup (try.mjs).
// prism guide: prints the docs pages offline, the same files the site shows at /docs (guide.mjs).
// prism crowd: a swarm of attackers against your running app (attack.mjs starts the engine's crowd command).
import { realpathSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { runAttack, scannerDir } from "./attack.mjs";
import { attackerSetup, SETUP_USAGE } from "./attacker.mjs";
import { detectApps } from "./detect.mjs";
import { DOCTOR_USAGE, parseDoctorArgs, runDoctor } from "./doctor.mjs";
import { Cancelled, makeAsker } from "./ask.mjs";
import { guide } from "./guide.mjs";
import { harnessDir, NODE_RANGE, nodeSupported, readProviders } from "./harness.mjs";
import { bundled, harnessSource } from "./home.mjs";
import { runClaudeHook } from "./hook.mjs";
import { LOGIN_USAGE, runE2e } from "./login.mjs";
import { STARTER_FILES, init } from "./scaffold.mjs";
import { AGENT_PROMPT, INIT_USAGE, parseInitArgs, setup } from "./setup.mjs";
import { realTools, runTry } from "./try.mjs";
import { runSetup, REGISTER_USAGE } from "./register.mjs";

export { STARTER_FILES, init };

export const USAGE = `Usage: prism try [--traps] [--yes]   attack a bundled sample app three times (or, with --traps, plant traps in it and trip one): no account, no key, no setup
       prism init [--yes] [--model <id>] [--accounts] [--install] ...   set up attacks, the model and test accounts
       prism setup [--client <ids>] [--yes] [--dry-run] [--undo]   register Prism's tools and skills with your coding agents (early)
       prism login [provider]   sign in to a subscription (runs the browser engine's own sign-in)
       prism logout [provider]  forget a sign-in
       prism models [provider]  list the model ids a sign-in can use
       prism agent-prompt       print setup instructions for a coding agent
       prism doctor [--json]    check this machine for what Prism needs, with the fix for anything missing
       prism mcp                run Prism's MCP server for your coding agent (stdio)
       prism hook claude-code   the Claude Code Stop hook: attack after each agent turn, block only on HOLD (init adds it)
       prism guide [page]       print Prism's docs on this machine, with no network
       prism attacker setup | status   turn the AI attacker on (it costs money at your model provider, up to your cap), or see what it still needs
       prism check ["<what to check>"] [--url <address>] [--plan] [--yes] [--max-model-calls N] [--budget 10m] [--swarm] [--deep] [--no-attacker] [--approve] [--format pr-comment [--limit N]]   say what to check in plain words
       prism recheck [--url <address>] [--yes] [--max-model-calls N]   after a fix, check every open finding again
       prism report [--open]   write the last run as one HTML page (.prism/report/index.html)
       prism attack --url <address of your running app> [--dir <folder>] [--dry-run] [--allow-remote] [--no-attacker]
       prism rerun <finding id> [--url <address>]   check one finding from the last attack again
       prism exploit save <finding id> | run [name] | list   keep an attack that worked as a file in exploits/, and replay those files with no model
       prism signin <A|B|member|admin> | --status | --forget <role>   sign in once by hand in a browser (SSO, MFA, magic link) and let Prism reuse that session (early)
       prism request send | prove | replay   send one request to your own app as a chosen role, or prove a suspected flaw with Prism's own rules (early)
       prism staging allow <https://host> | status | revoke   allow Prism to test ONE remote staging copy you own, with a typed consent that expires (early; never production)
       prism matrix [--url <address>] [--json]   try every route from your source as every role and flag where a lower role succeeds (early, no model)
       prism race [name] [--list] [--json]   fire identical requests at once at your test copy and check a rule you state, like "a coupon redeems once" (early, no model)
       prism lock [name] [--list]   turn each proven flaw into an ordinary e2e test file in security-tests/ (run: npx e2e run --config security-tests/e2e.config.ts) (early)
       prism traps plan|install|verify|lock|list|rotate|test-alert   Plant decoys and honey credentials in your app, verify and lock them (early)
       prism fix-brief [--json] | fix-guard --base <ref> [--snapshot-file f] | fix-check --branch <b>   CI: brief your own coding agent on each proven finding, refuse a fix that edits the locks, and say if the lock held (early, no model)
       prism suspects import <file.sarif>   turn a Semgrep, CodeQL or Opengrep SARIF report into suspects, labelled reported by the tool, not proven (early)
       prism loop start | status | next | record | stop   the loop: simulate an attack, find, fix and harden, verify, repeat (early)
       prism crowd [--url <address>] [--users N] [--seed <hex>] [--dry-run]   a swarm of attackers against your running app

prism init --help, prism check --help, prism recheck --help, prism attack --help and prism doctor --help list every option.`;

const NEXT_STEPS = "Next: run prism attack --url <your app>. attacks/README.md has examples of attack sentences to copy for your own app.";

export function report(result) {
  const lines = [];
  for (const f of result.created) lines.push(`Created ${f}`);
  for (const f of result.kept) lines.push(`Kept ${f} (already there, not changed)`);
  for (const n of result.notes) lines.push(n);
  if (result.ok) lines.push(NEXT_STEPS);
  return lines.join("\n");
}

/** npm only warns about "engines", so the commands that start the browser engine check Node first. init reports Node itself;
 *  help, agent-prompt and doctor run on any Node. */
export const NEEDS_NODE = ["try", "attack", "rerun", "crowd", "signin", "login", "logout", "models"];

export function nodeGate(command, version) {
  if (!NEEDS_NODE.includes(command) || nodeSupported(version)) return null;
  return `Prism needs Node.js ${NODE_RANGE}. This is ${version}. Install Node.js 24 LTS from https://nodejs.org and run this again.`;
}

export function main(argv, cwd) {
  const [command, ...rest] = argv.slice(2);
  if (command === "check") return { check: rest };
  if (command === "attacker" && (["setup", "status"].includes(rest[0]) || rest.includes("--help"))) return { attacker: rest };
  if (command === "recheck") return { recheck: rest };
  if (command === "report") return { report: rest };
  if (command === "attack") return { attack: rest };
  if (command === "rerun") return { rerun: rest };
  if (command === "exploit") return { exploit: rest };
  if (command === "crowd") return { crowd: rest };
  if (command === "loop") return { loop: rest };
  if (command === "request") return { request: rest };
  if (command === "matrix") return { matrix: rest };
  if (command === "race") return { race: rest };
  if (command === "lock") return { lock: rest };
  if (command === "staging") return { staging: rest };
  if (command === "traps") return { traps: rest };
  if (["fix-brief", "fix-guard", "fix-check"].includes(command)) return { fix: { command, args: rest } };
  if (command === "signin") return { signin: rest };
  if (command === "suspects") return { suspects: rest };
  if (command === "try") return { try: rest };
  if (command === "init") return { init: { args: rest } };
  if (command === "setup") return { setup: rest };
  if (command === "login" || command === "logout" || command === "models") return { e2e: { command, args: rest } };
  if (command === "doctor") return { doctor: rest };
  if (command === "mcp") return { mcp: rest };
  if (command === "hook") return { hook: rest };
  if (command === "guide") return guide(rest);
  if (command === "agent-prompt") return { code: 0, text: AGENT_PROMPT };
  return { code: command === "--help" || command === "-h" ? 0 : 1, text: USAGE };
}

function isProgram() {
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

async function program() {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const gate = nodeGate(process.argv[2], process.versions.node);
  if (gate) { console.error(gate); return 2; }
  const out = main(process.argv, process.cwd());
  if (out.attack) return runAttack(out.attack, { cwd: process.cwd(), env: process.env });
  // check starts no browser preflight: the engine says what is missing only when a browser lane is in the plan (a plan with none needs no browser).
  if (out.check) return runAttack(out.check, { cwd: process.cwd(), env: process.env, command: "check" });
  if (out.recheck) return runAttack(out.recheck, { cwd: process.cwd(), env: process.env, command: "recheck" });
  if (out.report) return runAttack(out.report, { cwd: process.cwd(), env: process.env, command: "report" });
  if (out.rerun) return runAttack(out.rerun, { cwd: process.cwd(), env: process.env, command: "rerun" });
  if (out.exploit) return runAttack(out.exploit, { cwd: process.cwd(), env: process.env, command: "exploit" });
  if (out.matrix) return runAttack(out.matrix, { cwd: process.cwd(), env: process.env, command: "matrix" });
  if (out.race) return runAttack(out.race, { cwd: process.cwd(), env: process.env, command: "race" });
  if (out.request) return runAttack(out.request, { cwd: process.cwd(), env: process.env, command: "request" });
  if (out.lock) return runAttack(out.lock, { cwd: process.cwd(), env: process.env, command: "lock" });
  if (out.staging) return runAttack(out.staging, { cwd: process.cwd(), env: process.env, command: "staging" });
  if (out.traps) return runAttack(out.traps, { cwd: process.cwd(), env: process.env, command: "traps" });
  if (out.fix) return runAttack(out.fix.args, { cwd: process.cwd(), env: process.env, command: out.fix.command });
  if (out.signin) return runAttack(out.signin, { cwd: process.cwd(), env: process.env, command: "signin" });
  if (out.suspects) return runAttack(out.suspects, { cwd: process.cwd(), env: process.env, command: "suspects" });
  if (out.crowd) return runAttack(out.crowd, { cwd: process.cwd(), env: process.env, command: "crowd" });
  if (out.loop) {
    const { runLoop } = await import(bundled(here) ? "./engine/loop/index.mjs" : "../loop/index.mjs");
    const r = await runLoop(out.loop, { cwd: process.cwd() });
    (r.code === 0 ? console.log : console.error)(r.text);
    return r.code;
  }
  if (out.mcp) {
    // The server speaks JSON-RPC on stdout, so nothing else may print here. It runs the prism command that started it.
    const { serve } = await import(bundled(here) ? "./engine/mcp/server.mjs" : "../mcp/server.mjs");
    return serve({ ...process.env, PRISM_CLI: fileURLToPath(import.meta.url) });
  }
  if (out.hook) {
    if (out.hook[0] !== "claude-code") { console.error("Usage: prism hook claude-code"); return 2; }
    const chunks = [];
    for await (const c of process.stdin) chunks.push(c);
    await runClaudeHook({ stdin: Buffer.concat(chunks).toString("utf8"), env: process.env });
    return 0; // a hook never fails the agent
  }
  if (out.try) return runTry(out.try, { env: process.env, here });
  if (out.setup) {
    if (out.setup.includes("--help") || out.setup.includes("-h")) { console.log(REGISTER_USAGE); return 0; }
    const ask = makeAsker();
    try {
      const r = await runSetup(out.setup, { env: process.env, ask, isTTY: Boolean(process.stdin.isTTY && process.stderr.isTTY), out: (t) => console.error(t) });
      (r.code === 0 ? console.log : console.error)(r.text);
      return r.code;
    } catch (e) {
      if (e instanceof Cancelled) { console.error("Cancelled; no changes were made"); return 0; }
      console.error(`Prism could not finish setup (${e?.code ?? e?.name ?? "unknown error"}).`);
      return 1;
    } finally {
      ask.close();
    }
  }
  if (out.doctor) {
    if (out.doctor.includes("--help") || out.doctor.includes("-h")) { console.log(DOCTOR_USAGE); return 0; }
    const parsed = parseDoctorArgs(out.doctor);
    if (parsed.error) { console.error(`${parsed.error}\n\n${DOCTOR_USAGE}`); return 2; }
    const r = runDoctor({ cwd: process.cwd(), env: process.env, here, json: parsed.json });
    console.log(r.text);
    return r.code;
  }
  if (out.e2e) {
    if (out.e2e.args.includes("--help")) { console.log(LOGIN_USAGE); return 0; }
    return runE2e(out.e2e.command, out.e2e.args, { harness: harnessDir(process.env, here), env: process.env });
  }
  if (out.attacker) {
    const [verb, ...more] = out.attacker;
    if (more.includes("--help") || verb === "--help") { console.log(SETUP_USAGE); return 0; }
    if (more.length > 0 && !(more.length === 2 && more[0] === "--dir")) { console.error(SETUP_USAGE); return 2; }
    const dir = path.resolve(process.cwd(), more[1] ?? ".");
    const status = (d) => runAttack(["--dir", d], { cwd: process.cwd(), env: process.env, command: "attacker-status" });
    if (verb === "status") return status(dir);
    const ask = makeAsker();
    try {
      const r = await attackerSetup({ dir, ask, env: process.env, providers: readProviders(scannerDir(process.env, here)),
        isTTY: Boolean(process.stdin.isTTY && process.stderr.isTTY), out: (t) => console.error(t), status });
      (r.code === 0 ? console.log : console.error)(r.text);
      return r.code;
    } catch (e) {
      if (e instanceof Cancelled) { console.error("Cancelled; no changes were made"); return 0; }
      console.error(`Prism could not finish setting up the AI attacker (${e?.code ?? e?.name ?? "unknown error"}).`);
      return 1;
    } finally {
      ask.close();
    }
  }
  if (out.init) {
    if (out.init.args.includes("--help") || out.init.args.includes("-h")) { console.log(INIT_USAGE); return 0; }
    const providers = readProviders(scannerDir(process.env, here));
    const parsed = parseInitArgs(out.init.args, providers.order);
    if (parsed.error) { console.error(`${parsed.error}\n\n${INIT_USAGE}`); return 2; }
    const ask = makeAsker();
    try {
      const r = await setup({ dir: path.resolve(process.cwd(), parsed.flags.dir ?? "."), flags: parsed.flags, ask, env: process.env, providers,
        harness: harnessDir(process.env, here), source: harnessSource(here), tools: realTools(process.env), isTTY: Boolean(process.stdin.isTTY && process.stderr.isTTY), out: (t) => console.error(t),
        detect: detectApps,
        signInRoutes: async (d) => {
          const { inventory } = await import(bundled(here) ? "./engine/mcp/routes.mjs" : "../mcp/routes.mjs");
          return inventory(d, { env: process.env, noir: false }).routes;
        },
        attack: (args, o) => runAttack(args, { ...o }), offerAttacker: true,
        attackerStatus: (d) => runAttack(["--dir", d], { cwd: process.cwd(), env: process.env, command: "attacker-status" }) });
      (r.code === 0 ? console.log : console.error)(r.text);
      return r.code;
    } catch (e) {
      if (e instanceof Cancelled) { console.error("Cancelled; no changes were made"); return 0; }
      console.error(`Prism could not finish setting up (${e?.code ?? e?.name ?? "unknown error"}).`);
      return 1;
    } finally {
      ask.close();
    }
  }
  (out.code === 0 ? console.log : console.error)(out.text);
  return out.code;
}

if (isProgram()) process.exitCode = await program();
