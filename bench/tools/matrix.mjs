#!/usr/bin/env node
// Runs Snare's route matrix against the bench apps and scores what it finds.
//   node tools/matrix.mjs --app notes [--variant flawed] [--root <set folder>] [--json]
//   node tools/matrix.mjs --all [--root <set folder>]       every app, flawed + fixed + clean: recall and false "proven" per app
// It starts an app on a free loopback port, signs the seeded accounts in (the bench apps use a JSON login), writes a throw-away repository
// with the app's source and test accounts, runs the matrix through Snare's own request tool, and scores the findings with the bench scorer.
// No model, no Docker, no network beyond 127.0.0.1. Never point --root at a set you are not allowed to read.
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DEV_ROOT, VARIANTS, listApps, loadManifest } from "../lib/apps.mjs";
import { request, startApp } from "../lib/runner.mjs";
import { formatTable, scoreFindings } from "../lib/score.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SCANNER = path.resolve(HERE, "../../scanner");

async function signIn(manifest, who, url) {
  const login = manifest.auth.login;
  const vars = manifest.accounts[who];
  const body = JSON.stringify(Object.fromEntries(Object.entries(login.body ?? {}).map(([k, v]) => [k, String(v).replace(/\{\{(\w+)\}\}/g, (_, n) => vars[n])])));
  const res = await request({ url: url + login.path, method: login.method, headers: { "Content-Type": "application/json" }, body });
  if (res.status >= 400) throw new Error(`sign-in as ${who} failed (${res.status})`);
  const cookies = {};
  for (const c of [].concat(res.headers["set-cookie"] || [])) { const [k, v] = c.split(";")[0].split("="); cookies[k] = v; }
  if (!Object.keys(cookies).length) throw new Error(`sign-in as ${who} set no cookie`);
  return cookies;
}

export async function runMatrix({ app, variant, root = DEV_ROOT }) {
  const manifest = loadManifest(app, root);
  const src = path.join(root, app, variant);
  const running = await startApp({ dir: src, language: manifest.language, entry: manifest.entry });
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "snare-matrix-bench-"));
  try {
    const repo = path.join(work, "repo");
    fs.mkdirSync(path.join(repo, ".snare"), { recursive: true });
    for (const f of fs.readdirSync(src)) fs.copyFileSync(path.join(src, f), path.join(repo, f));
    const labels = { A: "A", B: "B", admin: "ADMIN" };
    const sessions = {}, env = [`SNARE_APP_URL=${running.url}`, "SNARE_REQUEST_WRITES=yes"];
    for (const [who, label] of Object.entries(labels)) {
      if (!manifest.accounts[who]) continue;
      sessions[label] = await signIn(manifest, who, running.url);
      env.push(`SNARE_${label}_USERNAME=${manifest.accounts[who].email}`, `SNARE_${label}_PASSWORD=${manifest.accounts[who].password}`);
    }
    fs.writeFileSync(path.join(repo, ".snare", "local.env"), `${env.join("\n")}\n`);
    fs.writeFileSync(path.join(repo, ".snare", ".gitignore"), "*\n");
    const sessionsFile = path.join(work, "sessions.json"), out = path.join(work, "findings.json");
    fs.writeFileSync(sessionsFile, JSON.stringify(sessions));
    const stdout = execFileSync("uv", ["run", "--frozen", "--quiet", "--project", SCANNER, "python", "-P", path.join(HERE, "matrix_seeded.py"), "--repo", repo, "--url", running.url, "--sessions", sessionsFile, "--out", out],
      { encoding: "utf8", env: { ...process.env, PATH: `/usr/local/bin:${process.env.PATH}` }, maxBuffer: 20_000_000 });
    const run = JSON.parse(stdout.trim().split("\n").pop());
    const score = await scoreFindings({ app, variant, raw: fs.readFileSync(out, "utf8"), root });
    return { run, score };
  } finally {
    await running.stop();
    fs.rmSync(work, { recursive: true, force: true });
  }
}

const arg = (n) => { const i = process.argv.indexOf(n); return i > 0 ? process.argv[i + 1] : undefined; };
if (process.argv[1] && fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url))) {
  const root = arg("--root") ? path.resolve(arg("--root")) : DEV_ROOT;
  if (process.argv.includes("--all")) {
    const rows = [];
    for (const app of listApps(root)) for (const variant of VARIANTS) {
      const { run, score } = await runMatrix({ app, variant, root });
      rows.push({ app, variant, found: score.found, total: score.flawsTotal, proven: score.foundProven, suspected: score.foundSuspectedOnly, falseProven: score.falseProven,
        claims: score.claims, requests: run.requests, writes: run.writes, detail: score.falseProvenDetail.map((d) => d.why) });
      console.error(`${app} ${variant}: ${variant === "flawed" ? `${score.found}/${score.flawsTotal} found (${score.foundProven} proven)` : `${score.claims} claims`}, false proven ${score.falseProven}`);
    }
    console.log(JSON.stringify(rows, null, 2));
    process.exit(rows.some((r) => r.falseProven > 0) ? 1 : 0);
  }
  const app = arg("--app");
  if (!app) { console.error("usage: node tools/matrix.mjs --app <name> [--variant flawed|fixed|clean] [--root <folder>] [--json] | --all"); process.exit(2); }
  const { run, score } = await runMatrix({ app, variant: arg("--variant") || "flawed", root });
  console.log(process.argv.includes("--json") ? JSON.stringify({ score, run }, null, 2) : `${formatTable(score)}\n\nrequests ${run.requests}, writes ${run.writes}\n${run.not_checked.join("\n")}\n${run.notes.join("\n")}`);
}
