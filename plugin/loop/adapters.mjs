// Adapters. Each is a small object so a test can swap in a fake (fakes.mjs).
//
//   verify  { check() -> {available, reason?, fix?}, runTests({dir}) -> Check, runE2e({dir}) -> Check }       Check = {status: pass|fail|not_checked, detail, fix?}
//   harden  { check() -> {available, reason?, fix?}, dryRun({dir}) -> {ok, changes, note}, apply({dir}) -> {ok, dir, note}, restore({dir}) -> {ok, note} }
//   attack and reverse results come from the person's coding agent (or .snare/report/report.json); controller.parseSim is their parser.
//
// The real adapters run only what is already installed. A missing tool is NOT CHECKED with the one command that would install it; they never
// install, download or start anything themselves, and they use no shell.
import { spawn } from "node:child_process";
import { cpSync, existsSync, lstatSync, mkdtempSync, readFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { cleanFindings, mask } from "./ledger.mjs";

const SHELLISH = /[;&|<>$`()\\\n\r"'*?{}~]/;
/** "npm test" -> ["npm","test"]. Plain words only: the command runs without a shell. */
export function parseCommand(text) {
  if (typeof text !== "string" || !text.trim() || text.length > 200 || SHELLISH.test(text) || text.trim().startsWith("-")) return null;
  return text.trim().split(/\s+/);
}

export function which(cmd, env = process.env) {
  if (cmd.includes("/")) return existsSync(cmd) ? cmd : null;
  for (const d of (env.PATH ?? "").split(path.delimiter)) if (d && existsSync(path.join(d, cmd))) return path.join(d, cmd);
  return null;
}

/** Runs argv with no shell, a time limit and a cap on kept output. */
export function run(argv, { cwd, env = process.env, timeoutMs = 600_000 } = {}) {
  return new Promise((resolve) => {
    let out = "", child;
    try { child = spawn(argv[0], argv.slice(1), { cwd, env, shell: false, stdio: ["ignore", "pipe", "pipe"] }); } catch (e) { resolve({ code: null, out: String(e?.code ?? "could not start") }); return; }
    const timer = setTimeout(() => child.kill("SIGKILL"), timeoutMs);
    const keep = (c) => { out = (out + c).slice(-4000); };
    child.stdout.on("data", keep); child.stderr.on("data", keep);
    child.on("error", (e) => { clearTimeout(timer); resolve({ code: null, out: String(e?.code ?? "error") }); });
    child.on("close", (code) => { clearTimeout(timer); resolve({ code, out }); });
  });
}

/** The project's own test command (and e2e command when given). */
export function realVerify({ testCommand, e2eCommand, env = process.env, exec = run, find = which } = {}) {
  const tests = parseCommand(testCommand);
  const check = () => {
    if (!tests) return { available: false, reason: testCommand ? "the test command has characters Snare will not pass to a shell" : "no test command", fix: `give one with snare loop start --test-command "npm test"` };
    if (!find(tests[0], env)) return { available: false, reason: `${tests[0]} is not installed here`, fix: `install ${tests[0]} yourself, or give another --test-command` };
    return { available: true };
  };
  const go = async (text, dir) => {
    const argv = parseCommand(text);
    if (!argv || !find(argv[0], env)) return { status: "not_checked", detail: `${argv?.[0] ?? "the command"} cannot run here`, fix: "check the command" };
    const r = await exec(argv, { cwd: dir, env });
    return r.code === 0 ? { status: "pass", detail: "exit code 0" } : { status: r.code === null ? "not_checked" : "fail", detail: mask(`exit code ${r.code}: ${r.out.slice(-300)}`) };
  };
  return { check, runTests: ({ dir }) => go(testCommand, dir), runE2e: ({ dir }) => go(e2eCommand, dir) };
}

const COPY_SKIP = new Set(["node_modules", ".git", ".snare", ".bla-hardened", ".venv"]);
/** BLA (already installed, never downloaded here). Works on a copy, never on the project: dry run, apply, restore. */
export function realHarden({ env = process.env, exec = run, find = which, tmp = tmpdir } = {}) {
  const check = () => find("bla", env) ? { available: true }
    : { available: false, reason: "bla is not installed here", fix: "install BLA 3.7.0 yourself (npm install --global bla@3.7.0, a download Snare will not do), then run this again" };
  const bla = (args, dir) => exec(["bla", ...args], { cwd: dir, env, timeoutMs: 300_000 });
  return {
    check,
    async dryRun({ dir }) {
      const r = await bla(["harden", ".", "--dry-run"], dir);
      return { ok: r.code === 0, changes: Number((/(\d+)\s+(?:file|change)/i.exec(r.out) ?? [])[1] ?? 0), note: mask(r.out.slice(-200)) };
    },
    async apply({ dir }) {
      const copy = path.join(mkdtempSync(path.join(tmp(), "snare-loop-")), "copy");
      cpSync(dir, copy, { recursive: true, filter: (s) => !COPY_SKIP.has(path.basename(s)) });
      const a = await bla(["harden", "."], copy); // writes the mirror
      if (a.code !== 0) return { ok: false, note: mask(a.out.slice(-200)) };
      const b = await bla(["harden", ".", "--apply"], copy); // promotes it inside the copy
      return { ok: b.code === 0, dir: copy, note: mask(b.out.slice(-200)) };
    },
    async restore({ dir }) {
      const r = await bla(["harden", ".", "--restore"], dir);
      return { ok: r.code === 0, note: mask(r.out.slice(-200)) };
    },
  };
}

/** Findings from the last snare attack, as the loop's list. Only a plain, small report.json written by Snare is read. */
export function readSnareReport(project) {
  const p = path.join(project, ".snare", "report", "report.json");
  try {
    const st = lstatSync(p);
    if (!st.isFile() || st.size > 5_000_000) return null;
    const data = JSON.parse(readFileSync(p, "utf8"));
    if (data?.schemaVersion !== "snare-report-1" || !Array.isArray(data.findings)) return null;
    return cleanFindings(data.findings.map((f) => ({ id: f?.id, title: f?.title, status: f?.confirmed === "replayed" || f?.confirmed === "observed" ? "proven" : "suspected" })));
  } catch { return null; }
}

/** A test command from package.json, or null. */
export function detectTestCommand(project) {
  try {
    const t = JSON.parse(readFileSync(path.join(project, "package.json"), "utf8"))?.scripts?.test;
    return typeof t === "string" && !/no test specified/.test(t) ? "npm test" : null;
  } catch { return null; }
}
export { statSync };
