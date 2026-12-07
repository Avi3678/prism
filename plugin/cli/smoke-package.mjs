#!/usr/bin/env node
// Package smoke test: builds the package the way a release does, installs the tarball into a fresh folder with a scratch HOME and
// runs the commands a stranger would run first. Writes only under one temporary folder. Downloads happen only when `try` installs
// the engine into that scratch folder (use --quick to skip `try`).
// Use: node smoke-package.mjs [--quick] [--keep-tmp]   (Node 22.22.3+ or 24.8+ on PATH)
import { spawn, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { stage } from "./pack.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const npm = process.platform === "win32" ? "npm.cmd" : "npm";

/** What the packaged tarball must hold for the installed command to work with no copy of the repository. */
export const REQUIRED_FILES = [
  "package.json", "prism.mjs", "hook.mjs", "tools.mjs", "tools.lock.json", "guide/pages.json", "guide/quick-start.md",
  "skills/prism/SKILL.md", "skills/prism-attack-files/SKILL.md", "engine/mcp/server.mjs", "engine/mcp/loop-tools.mjs", "engine/mcp/request-tools.mjs", "engine/loop/index.mjs", "engine/loop/controller.mjs", "engine/claude-code/hooks/stop.mjs",
  "engine/scanner/pyproject.toml", "engine/scanner/uv.lock", "engine/e2e/package-lock.json", "engine/sample/server.py", "engine/sample/openapi.json",
  // The AI attacker: what uv installs it from, its licence and Prism's change notices.
  ...["pyproject.toml", "uv.lock", "LICENSE", "README.md", "PRISM-CHANGES.md", "PRISM-UPSTREAM.md", "scripts/tui_sidecar_hook.py",
    "strix/interface/main.py", "strix/report/prism_evidence.py", "strix/agents/prompts/system_prompt.jinja"].map((f) => `engine/vendor/strix/${f}`),
];

/** The required files a tarball's file list lacks. */
export function missingFromTarball(files) {
  return REQUIRED_FILES.filter((f) => !files.includes(f));
}

/** Sends `initialize` to `prism mcp` over stdio and resolves with the server's reply (or rejects after timeoutMs). */
export function mcpInitialize(bin, env, cwd, timeoutMs = 20_000) {
  return new Promise((resolve, reject) => {
    const child = spawn(bin, ["mcp"], { env, cwd, stdio: ["pipe", "pipe", "pipe"] });
    let buf = "";
    const timer = setTimeout(() => { child.kill(); reject(new Error(`no initialize reply in ${timeoutMs} ms: ${buf}`)); }, timeoutMs);
    child.stdout.on("data", (d) => {
      buf += d;
      const line = buf.split("\n").find((l) => l.trim().startsWith("{"));
      if (!line) return;
      clearTimeout(timer);
      child.kill();
      try { resolve(JSON.parse(line)); } catch (e) { reject(e); }
    });
    child.on("error", reject);
    child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "smoke", version: "0" } } })}\n`);
  });
}

function run(label, bin, args, opts) {
  const t = Date.now();
  const r = spawnSync(bin, args, { encoding: "utf8", ...opts });
  console.log(`\n$ ${label}   (exit ${r.status}, ${((Date.now() - t) / 1000).toFixed(1)} s)`);
  const text = `${r.stdout || ""}${r.stderr || ""}`.trimEnd();
  console.log(text.split("\n").slice(0, 60).join("\n"));
  return { ...r, text };
}

async function main() {
  const quick = process.argv.includes("--quick");
  const root = realpathSync(mkdtempSync(path.join(tmpdir(), "prism-smoke-")));
  const home = path.join(root, "home");
  const work = path.join(root, "work");
  const inst = path.join(root, "install");
  for (const d of [home, work, inst]) mkdirSync(d, { recursive: true });
  const env = { ...process.env, HOME: home, PRISM_HOME: path.join(home, "prism"), XDG_CACHE_HOME: "", npm_config_update_notifier: "false", NO_COLOR: "1" };
  delete env.XDG_CACHE_HOME;
  let failures = 0;
  const check = (ok, what) => { console.log(`${ok ? "PASS" : "FAIL"}  ${what}`); if (!ok) failures++; };
  console.log(`Smoke folder: ${root}\nNode ${process.version}`);

  const pkgDir = stage(path.join(root, "pkg"));
  const pack = spawnSync(npm, ["pack", pkgDir, "--json", "--ignore-scripts", "--pack-destination", root], { encoding: "utf8", env });
  check(pack.status === 0, "npm pack");
  const info = JSON.parse(pack.stdout)[0];
  const tgz = path.join(root, info.filename);
  console.log(`Tarball: ${info.filename}, ${info.size} bytes, ${info.files.length} files`);
  const missing = missingFromTarball(info.files.map((f) => f.path));
  check(missing.length === 0, `tarball holds ${REQUIRED_FILES.length} required files${missing.length ? `; missing ${missing.join(", ")}` : ""}`);

  const ins = run("npm install <tarball> (fresh folder)", npm, ["install", "--prefix", inst, tgz, "--ignore-scripts"], { env, cwd: work });
  check(ins.status === 0, "install from the tarball");
  const bin = path.join(inst, "node_modules", ".bin", "prism");

  const help = run("prism --help", bin, ["--help"], { env, cwd: work });
  check(help.status === 0 && /prism try/.test(help.text), "prism --help lists commands");
  const guide = run("prism guide", bin, ["guide"], { env, cwd: work });
  check(guide.status === 0 && /quick-start/.test(guide.text), "prism guide lists pages");
  const doctor = run("prism doctor", bin, ["doctor"], { env, cwd: work });
  check(doctor.status === 0 || doctor.status === 2, "prism doctor ran (exit 0 or 2; 2 means a required row is missing before the engine is installed)");
  try {
    const reply = await mcpInitialize(bin, env, work);
    check(reply.result?.serverInfo?.name !== undefined || reply.result?.protocolVersion !== undefined, `prism mcp answers initialize: ${JSON.stringify(reply.result?.serverInfo || reply.result).slice(0, 120)}`);
  } catch (e) { check(false, `prism mcp answers initialize (${e.message})`); }

  if (!quick) {
    const t = run("prism try --yes (first run: installs the engine and Chromium into the scratch folder)", bin, ["try", "--yes"], { env, cwd: work, timeout: 900_000 });
    check(t.status === 0 && /All three runs behaved as expected/.test(t.text), "prism try --yes: three runs as expected, exit 0");
  }
  console.log(failures ? `\n${failures} check(s) failed. Folder kept: ${root}` : "\nAll checks passed.");
  if (!failures && !process.argv.includes("--keep-tmp")) rmSync(root, { recursive: true, force: true });
  process.exit(failures ? 1 : 0);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
export { HERE };
