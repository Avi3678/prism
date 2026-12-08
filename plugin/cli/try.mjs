// snare try: attacks a small sample app on this machine three times with the keyless crawl, to show the whole idea in one command:
// the leak as shipped (HOLD), the correct fix (CLEAR), and a fix that also locks the owner out (HOLD). No account, no key, no model.
// The sample is examples/invoices-app/server.py, run on 127.0.0.1 with the engine's own Python (uv), in a temporary folder.
import { spawn as nodeSpawn, spawnSync as nodeSpawnSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, unwatchFile, watchFile, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { createServer } from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { makeAsker } from "./ask.mjs";
import { writeEnvValues } from "./envfile.mjs";
import { preflight, runAttack, scannerDir } from "./attack.mjs";
import { engineInstalled, harnessDir, NODE_RANGE, nodeSupported } from "./harness.mjs";
import { bundled, engineEnv, engineHome, withTools } from "./home.mjs";
import { BIN_NAME } from "./names.mjs";
import { fetchTool, plan as planTools } from "./tools.mjs";
import { TRAPS_FILES, describeAlert, eventsToken, loopbackHttp, pickDecoy, verifySummary, wireSample } from "./try-traps.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));

export const TRY_USAGE = `Usage: ${BIN_NAME} try [--traps] [--keep] [--verbose] [--yes]

Starts a small sample invoices app on 127.0.0.1 and attacks it three times with the keyless crawl: as shipped (one account can
read another's invoice), with the correct fix, and with a fix that refuses the owner too. No account, no key and no model; nothing
leaves this machine except the one-time downloads. It works in a temporary folder and writes nothing where you run it.
Run 1 shows the attack screen; runs 2 and 3 are one line each. --verbose shows all three in full.
--keep copies the sample into ./snare-sample (after a Changes list and your yes) and keeps it running until Ctrl+C, so you can run
${BIN_NAME} attack against it, edit server.py to fix the leak (it restarts when you save) and run ${BIN_NAME} rerun yourself.
--traps shows traps instead: Snare plans traps beside the sample's routes, installs its runtime and wires it into its own temporary
copy of the sample (never your files), checks every trap, then sends one request to a decoy document and shows the alert it raised.
No browser engine is needed. With --keep the trapped sample stays running in ./snare-sample and its alerts print in this terminal.
--yes installs what is missing without asking: Snare's browser engine and, if uv is missing, a pinned, checksum-checked uv, all in Snare's
own folders. Exit codes: 0 the three runs behaved as expected, 1 they did not, 2 could not start.`;

export const SAMPLE_ACCOUNTS = { SNARE_A_USERNAME: "ana@example.test", SNARE_A_PASSWORD: "ana-test-password",
  SNARE_B_USERNAME: "ben@example.test", SNARE_B_PASSWORD: "ben-test-password" };

export const RUNS = [
  { title: "the sample as shipped: any signed-in user can read any invoice", short: "the sample as shipped", mode: {}, expect: 1 },
  { title: "the correct fix (FIXED=1): only the owner reads an invoice", short: "the correct fix", mode: { FIXED: "1" }, expect: 0 },
  { title: "a fix that refuses the owner too (OVERBLOCK=1)", short: "a fix that locks the owner out", mode: { OVERBLOCK: "1" }, expect: 1 },
];

export const FIRST_RUN = "First run only: Snare installs its browser engine, a headless Chromium and its Python packages in its own folder, "
  + "never in your repository (about 460 MB on disk, measured once on macOS arm64).";

const WORD = { 0: "CLEAR", 1: "HOLD", 2: "COULD NOT START", 3: "INCOMPLETE", 130: "STOPPED" };
const UV_HELP = [
  "Snare's engine runs on uv, which also fetches the Python it needs (3.12) by itself. Install uv once, then run this again:",
  process.platform === "win32" ? '  winget install --id=astral-sh.uv -e' : "  brew install uv          (macOS with Homebrew)",
  "  pipx install uv          (any system with pipx)",
  "  or another way from https://docs.astral.sh/uv/getting-started/installation/",
].join("\n");

/** The pinned tool downloads for this machine: what would be fetched, and the fetch itself (checksum checked). */
export const realTools = (env) => ({ plan: (names) => planTools(names, { home: engineHome(env), env: withTools(env) }),
  fetch: (t) => fetchTool(t, { home: engineHome(env) }) });

export function sampleDir(here = HERE) {
  return bundled(here) ? path.join(here, "engine", "sample") : path.resolve(here, "..", "..", "examples", "invoices-app");
}

/** The shell's environment without any SNARE_ setting of your own app, plus the sample's test accounts and no model. */
export function tryEnv(env) {
  const own = ["SNARE_HOME", "SNARE_E2E_DIR", "SNARE_SCANNER_DIR"];
  const kept = Object.fromEntries(Object.entries(env).filter(([k]) => !k.startsWith("SNARE_") || own.includes(k)));
  return { ...kept, ...SAMPLE_ACCOUNTS, SNARE_MODEL_PROVIDER: "none", SNARE_SIGN_IN_URL: "/login" };
}

export function freePort() {
  return new Promise((resolve, reject) => {
    const s = createServer();
    s.on("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });
}

/** Starts the sample with the engine's Python (uv shows its one-time setup on stderr) and resolves once it answers. */
export async function startSample({ port, mode, env, here = HERE, spawn = nodeSpawn, timeoutMs = 300000, serverFile = path.join(sampleDir(here), "server.py"), show = false, track }) {
  const args = ["run", "--frozen", "--quiet", "--project", scannerDir(env, here), "python", "-I", serverFile, String(port)];
  const child = spawn("uv", args, { env: withTools({ ...engineEnv(env, here, harnessDir(env, here)), UV_NO_PROGRESS: "1", ...mode }), stdio: ["ignore", show ? "inherit" : "ignore", "inherit"] });
  let exited = false;
  child.on("exit", () => { exited = true; });
  child.on("error", () => { exited = true; });
  const stop = () => new Promise((resolve) => {
    if (exited) return resolve();
    child.once("exit", () => resolve());
    child.kill("SIGTERM");
  });
  track?.({ stop }); // the caller can stop the process even while this is still waiting for it to answer
  const until = Date.now() + timeoutMs;
  while (Date.now() < until && !exited) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}/`, { signal: AbortSignal.timeout(2000) });
      if (r.ok) return { stop };
    } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 250));
  }
  await stop();
  return null;
}

/** Calls onLine with each complete line of what is pushed; end() flushes a last line with no newline. */
function lineSink(onLine) {
  let buf = "";
  return { push(text) { buf += text; let i; while ((i = buf.indexOf("\n")) >= 0) { onLine(buf.slice(0, i)); buf = buf.slice(i + 1); } },
    end() { if (buf) onLine(buf); buf = ""; } };
}

/** The first FAIL reason in the verdict block of an attack screen: the line a person needs when a run is HOLD. */
export function firstFailure(text) {
  const lines = String(text).split("\n");
  const at = lines.findIndex((l) => /Snare verdict/.test(l));
  if (at < 0) return undefined;
  for (const l of lines.slice(at + 1)) {
    if (l.trim() === "") break;
    const m = /^\s+\S.*?\s+FAIL\s{2,}(.+?)\s*$/.exec(l);
    if (m) return m[1].length > 140 ? `${m[1].slice(0, 137)}...` : m[1];
  }
  return undefined;
}

const defaultWatch = (file, cb) => {
  watchFile(file, { interval: 500 }, (cur, prev) => { if (cur.mtimeMs !== prev.mtimeMs) cb(); });
  return () => unwatchFile(file);
};
const defaultSignals = { on(fn) {
  const h = () => { fn().finally(() => process.exit(130)); };
  process.once("SIGINT", h);
  process.once("SIGTERM", h);
  return () => { process.off("SIGINT", h); process.off("SIGTERM", h); };
} };
const untilCtrlC = () => new Promise((resolve) => { process.once("SIGINT", resolve); process.once("SIGTERM", resolve); });

export async function runTry(args, { env = process.env, here = HERE, out = console.error, isTTY = Boolean(process.stdin.isTTY),
                                     ask, spawnSync = nodeSpawnSync, attack = runAttack, check = preflight, start = startSample,
                                     nodeVersion = process.versions.node, now = () => Date.now(), tools = realTools(env), cwd = process.cwd(),
                                     watch = defaultWatch, waitForStop, signals = defaultSignals, http = loopbackHttp, makeSecret = () => randomBytes(32).toString("hex") } = {}) {
  if (args.includes("--help") || args.includes("-h")) { out(TRY_USAGE); return 0; }
  const unknown = args.find((a) => !["--yes", "-y", "--keep", "--verbose", "--traps"].includes(a));
  if (unknown) { out(`Unknown option ${unknown}.\n\n${TRY_USAGE}`); return 2; }
  const yes = args.includes("--yes") || args.includes("-y");
  const keep = args.includes("--keep");
  const verbose = args.includes("--verbose");
  const traps = args.includes("--traps");
  out(`${BIN_NAME} try: attacks a small sample app on this machine. No account, no key; only the one-time downloads leave this machine.`);
  out("Run Snare only against apps you own or have written permission to test.");
  if (!nodeSupported(nodeVersion)) {
    out(`Snare needs Node.js ${NODE_RANGE}. This is ${nodeVersion}. Install Node.js 24 LTS from https://nodejs.org and run this again.`);
    return 2;
  }
  const target = path.join(cwd, "snare-sample");
  if (keep && existsSync(target) && readdirSync(target).length > 0) {
    out(`./snare-sample already exists and is not empty. Move it away, or run ${BIN_NAME} try --keep from another folder.`);
    return 2;
  }
  const uv = spawnSync("uv", ["--version"], { encoding: "utf8", env: withTools(env) });
  let extra;
  const uvMissing = Boolean(uv.error) || uv.status !== 0;
  if (uvMissing) {
    // uv is the one program Snare's engine needs that is not Node. It is offered as a pinned, checksum-checked download in Snare's own
    // folder, in the same Changes list as the other installs, and only fetched after the yes (--yes is the yes).
    const items = tools.plan(["uv"]).filter((t) => !t.unsupported);
    if (items.length === 0) { out(UV_HELP); return 2; }
    extra = { changes: items.map((t) => t.line), run: async () => {
      for (const t of items) {
        out(`Downloading ${t.name} ${t.version}, checking its SHA-256...`);
        try {
          await tools.fetch(t);
        } catch (e) {
          out(`${e?.message ?? `${t.name}: the download failed`}\n${UV_HELP}`);
          return 2;
        }
      }
      return 0;
    } };
  }
  const runEnv = tryEnv(env);
  if (traps) {
    const asker = yes ? { confirm: async () => true } : ask ?? (isTTY ? makeAsker() : null);
    try {
      if (uvMissing) {
        if (!extra || !asker) { out(UV_HELP); return 2; }
        out(["Changes:", ...extra.changes.map((l) => `  - ${l}`)].join("\n"));
        if (!yes && !(await asker.confirm("Apply these changes?", true))) { out("Cancelled; nothing was downloaded."); return 0; }
        if ((await extra.run()) !== 0) return 2;
      }
      return await trapsTry({ keep, yes, asker, target, env: runEnv, here, out, attack, start, http, watch, waitForStop, makeSecret, signals });
    } finally {
      if (asker !== ask) asker?.close?.();
    }
  }
  if (!engineInstalled(harnessDir(runEnv, here))) out(FIRST_RUN);
  const asker = yes ? { confirm: async () => true } : ask ?? (isTTY ? makeAsker() : null);
  try {
    const ready = await check(["--url", "http://127.0.0.1"], { cwd: os.tmpdir(), env: runEnv, here, isTTY: yes || isTTY, ask: asker, out, extra });
    if (ready !== 0) {
      if (uvMissing && !yes) out(UV_HELP); // said no, or no terminal: the by-hand way
      if (!yes && !isTTY) out(`Or let snare try install it: ${BIN_NAME} try${keep ? " --keep" : ""} --yes`);
      return 2;
    }
    return keep ? await keepSample({ asker, yes, target, env: runEnv, here, out, start, watch, waitForStop }) : await threeRuns({ verbose, env: runEnv, here, out, attack, start, now });
  } finally {
    if (asker !== ask) asker?.close?.();
  }
}

/** snare try --traps: traps in Snare's own temporary sample copy, verified, then one decoy request and its alert in plain words. */
async function trapsTry({ keep, yes, asker, target, env, here, out, attack, start, http, watch, waitForStop, makeSecret, signals }) {
  const dir = mkdtempSync(path.join(os.tmpdir(), "snare-try-traps-"));
  let sample = null;
  const running = [];
  // Ctrl+C or a stop signal at any point: stop every sample process that was started and remove the temporary folder.
  const off = signals.on(async () => {
    await Promise.all(running.map((r) => r.stop()));
    rmSync(dir, { recursive: true, force: true });
  });
  const begin = (o) => start({ ...o, track: (r) => running.push(r) });
  try {
    cpSync(path.join(sampleDir(here), "server.py"), path.join(dir, "server.py"));
    cpSync(path.join(sampleDir(here), "openapi.json"), path.join(dir, "openapi.json")); // the sample's routes, for the plan to read
    out("\nStep 1  plan traps beside the sample's routes, install the runtime, wire it into Snare's own copy of the sample");
    for (const verb of [["plan"], ["install", "--framework", "python-http"]]) {
      let text = "";
      const code = await attack([...verb, "--dir", dir], { cwd: dir, env, here, command: "traps", collect: (t) => { text += t; } });
      if (code !== 0) {
        const tail = text.trim().split("\n").slice(-5).join("\n");
        if (tail) out(tail);
        out(`snare traps ${verb[0]} did not finish (exit ${code}). Run ${BIN_NAME} doctor for details.`);
        return 2;
      }
    }
    let planJson;
    try {
      planJson = JSON.parse(readFileSync(path.join(dir, "snare-traps.plan.json"), "utf8"));
      writeFileSync(path.join(dir, "server.py"), wireSample(readFileSync(path.join(dir, "server.py"), "utf8")));
    } catch (e) {
      out(`Snare could not wire the traps into its sample (${e?.message ?? "unknown error"}). Report this with the output of ${BIN_NAME} doctor.`);
      return 2;
    }
    const planted = (planJson.traps ?? []).filter((t) => t.enabled !== false);
    out(`  ${planted.length} traps planned: ${[...new Set(planted.map((t) => t.type))].join(", ")}. Snare changed only its own sample copy.`);
    const decoy = pickDecoy(planJson);
    if (!decoy) { out(`The plan has no decoy to show. Report this with the output of ${BIN_NAME} doctor.`); return 1; }
    const mode = { SNARE_TRAPS_SECRET: makeSecret(), SNARE_TRAPS_SINK: "memory" }; // a throwaway secret for Snare's own sample; it also derives the token the alerts endpoint wants
    if (keep) return await keepSample({ asker, yes, target, env, here, out, start: begin, watch, waitForStop, traps: { dir, mode, decoy } });
    const port = await freePort();
    const url = `http://127.0.0.1:${port}`;
    sample = await begin({ port, mode, env, here, serverFile: path.join(dir, "server.py") });
    if (!sample) { out(`The sample app did not start. Run ${BIN_NAME} doctor for details.`); return 2; }
    out(`\nStep 2  check every trap on ${url}, one request each, on this machine only`);
    let vtext = "";
    const vcode = await attack(["verify", "--url", url, "--no-attack", "--dir", dir],
      { cwd: dir, env: { ...env, SNARE_REQUEST_WRITES: "yes", SNARE_TRAPS_EVENTS_TOKEN: eventsToken(mode.SNARE_TRAPS_SECRET) }, here, command: "traps", collect: (t) => { vtext += t; } });
    const v = verifySummary(vtext);
    for (const l of v.lines) out(`  ${l}`);
    out(`\nStep 3  one request like an attacker's: GET ${decoy.path}`);
    const before = await http.events(port, mode.SNARE_TRAPS_SECRET);
    if (before === null) { out("The trap alerts could not be read from the sample."); return 1; }
    const seen = new Set(before.map((e) => e?.finding_info?.uid));
    const answer = await http.request({ port, method: "GET", path: decoy.path, headers: { "user-agent": "snare-try-visitor" } });
    const fresh = ((await http.events(port, mode.SNARE_TRAPS_SECRET)) ?? []).filter((e) => !seen.has(e?.finding_info?.uid));
    out(`  The sample answered ${answer.status}, as a real file would.`);
    for (const e of fresh) out(`  ${describeAlert(e)}`);
    const caught = fresh.some((e) => ["bait", "credential"].includes(e?.unmapped?.snare?.level));
    const ok = vcode === 0 && v.fail === 0 && caught;
    if (ok) {
      out(`\nWhat happened: Snare planted ${planted.length} traps in its own sample, checked each one (${v.pass} passed`
        + `${v.notChecked ? `, ${v.notChecked} not checked` : ""}), and one request to a decoy raised an alert at once. A real user never asks `
        + `for that path, so the alert is a sign that someone requested a decoy.\n`
        + `Next: ${BIN_NAME} try --traps --keep   keeps it running so you can trip the traps yourself.\n`
        + `Or in your own app: cd your-app, then ${BIN_NAME} traps plan`);
    } else {
      out(`\nThe traps did not behave as expected (verify exit ${vcode}, ${v.fail} failed${caught ? "" : ", no alert from the decoy"}). `
        + `Run ${BIN_NAME} doctor, and report it with its output.`);
    }
    return ok ? 0 : 1;
  } finally {
    off();
    await sample?.stop();
    rmSync(dir, { recursive: true, force: true });
  }
}

/** snare try --keep: the sample in ./snare-sample, running, with its test accounts and address saved for snare attack. */
async function keepSample({ asker, yes, target, env, here, out, start, watch, waitForStop, traps }) {
  const port = await freePort();
  const url = `http://127.0.0.1:${port}`;
  const changes = ["Changes:", "  - Copy the sample app into ./snare-sample (server.py, attacks/, and .snare/local.env with the sample's two test accounts and its address; the file stays out of git)"];
  if (traps) changes.push("  - Plant Snare's traps in that copy: snare_traps.py, its plan files, and a few lines in server.py that hand each request to the traps first");
  changes.push(`  - Run the sample on ${url} until you press Ctrl+C`);
  out(changes.join("\n"));
  if (!asker) { out(`Run ${BIN_NAME} try --keep --yes to apply these changes.`); return 2; }
  if (!yes && !(await asker.confirm("Apply these changes?", true))) { out("Cancelled; nothing was copied."); return 0; }
  mkdirSync(target, { recursive: true });
  cpSync(path.join(sampleDir(here), "server.py"), path.join(target, "server.py"));
  cpSync(path.join(sampleDir(here), "attacks"), path.join(target, "attacks"), { recursive: true });
  if (traps) {
    cpSync(path.join(traps.dir, "server.py"), path.join(target, "server.py"));
    for (const f of TRAPS_FILES) if (existsSync(path.join(traps.dir, f))) cpSync(path.join(traps.dir, f), path.join(target, f));
  }
  mkdirSync(path.join(target, ".snare"), { recursive: true });
  writeFileSync(path.join(target, ".snare", ".gitignore"), "*\n");
  const problem = writeEnvValues(target, { ...SAMPLE_ACCOUNTS, SNARE_MODEL_PROVIDER: "none", SNARE_SIGN_IN_URL: "/login", SNARE_APP_URL: url });
  if (problem) { out(problem); return 2; }
  const serverFile = path.join(target, "server.py");
  let sample = await start({ port, mode: traps?.mode ?? {}, env, here, serverFile, show: Boolean(traps) });
  if (!sample) { out(`The sample app did not start. Run ${BIN_NAME} doctor for details.`); return 2; }
  out((traps
    ? [`The sample is running at ${url} with traps on (Ctrl+C stops it). Its alerts print in this terminal.`, "In a second terminal:", "  cd snare-sample",
      `  export SNARE_TRAPS_EVENTS_TOKEN=${eventsToken(traps.mode.SNARE_TRAPS_SECRET)}     (the token verify needs to read this sample's alerts; Snare never prints the secret)`,
      "  snare traps verify --no-attack     (checks every trap; the address is remembered)",
      `  curl --noproxy '*' --max-redirs 0 ${url}${traps.decoy.path}     (one request like an attacker's: watch the alert here)`,
      "  The checkpoint and honey-login checks need SNARE_REQUEST_WRITES=yes in snare-sample/.snare/local.env, if you want them."]
    : [`The sample is running at ${url} (Ctrl+C stops it).`, "In a second terminal:", "  cd snare-sample",
      "  snare attack                      (the address is remembered)", '  open server.py, find "FIXED", follow the comment, save',
      "  snare rerun <finding id>          (it should say: no longer reproduces)"]).join("\n"));
  let busy = Promise.resolve();
  const unwatch = watch(serverFile, () => {
    busy = busy.then(async () => {
      out("server.py changed, restarting the sample");
      await sample.stop();
      const next = await start({ port, mode: traps?.mode ?? {}, env, here, serverFile, show: Boolean(traps) });
      if (next) sample = next;
      else { sample = { stop: async () => {} }; out("The sample did not start again. Fix server.py, then save it again."); }
    });
    return busy;
  });
  await (waitForStop ?? untilCtrlC());
  unwatch();
  await busy;
  await sample.stop();
  out("Stopped. ./snare-sample stays where it is; delete it when you are done.");
  return 0;
}

async function threeRuns({ verbose, env, here, out, attack, start, now }) {
  const dir = mkdtempSync(path.join(os.tmpdir(), "snare-try-"));
  try {
    cpSync(path.join(sampleDir(here), "attacks"), path.join(dir, "attacks"), { recursive: true });
    mkdirSync(path.join(dir, ".snare")); // the baseline for the over-block check is kept here between the three runs
    const port = await freePort(); // one address for all three runs: the baseline is kept per address
    const url = `http://127.0.0.1:${port}`;
    const got = [];
    for (const [i, run] of RUNS.entries()) {
      const full = i === 0 || verbose;
      const label = `Run ${i + 1} of ${RUNS.length}`;
      if (full) out(`\n${label}  ${run.short}`);
      const sample = await start({ port, mode: run.mode, env, here });
      if (!sample) { out(`The sample app did not start. Run ${BIN_NAME} doctor for details.`); return 2; }
      const t0 = now();
      let code, text = "";
      // The attack screen is captured: runs 2 and 3 show one line, and the Reports line is dropped, because this folder is deleted.
      const sink = lineSink((l) => { if (full && !/^Reports:/.test(l)) out(l); });
      try {
        code = await attack(["--url", url, "--no-attacker"], { cwd: dir, env, here, skipPreflight: true, collect: (t) => { text += t; sink.push(t); } });
      } finally {
        sink.end();
        await sample.stop();
      }
      got.push(code);
      const ok = code === run.expect;
      const reason = code === 0 || code === 130 ? undefined : firstFailure(text);
      const line = `${label}  ${run.short.padEnd(32)}${(WORD[code] ?? `exit ${code}`).padEnd(7)} ${((now() - t0) / 1000).toFixed(1)}s`
        + `${reason ? `  (${reason})` : ""}${ok ? "" : `  expected ${WORD[run.expect]}`}`;
      if (!full || verbose || !ok) out(line);
      if (code === 130) return 130;
    }
    const ok = got.every((c, i) => c === RUNS[i].expect);
    out(ok ? `\nAll three runs behaved as expected: the leak was proven, the correct fix passed and the over-blocking fix was caught.\n`
      + `Next: ${BIN_NAME} try --keep   keeps the sample running so you can attack it, fix it and rerun yourself.\n`
      + `Or in your own app: cd your-app, then ${BIN_NAME} init`
      : `\nThe runs did not behave as expected (${got.map((c) => WORD[c] ?? c).join(", ")}). Run ${BIN_NAME} doctor, and report it with its output.`);
    return ok ? 0 : 1;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
