// The sandbox copy: the working tree as the person sees it (committed plus uncommitted), at .snare/sandbox/<run>/, started on a
// loopback port Snare chose. No .env file is copied (.snare/sandbox.env is read instead); node_modules and .venv are linked, so
// nothing is downloaded. Without Docker the copy runs as the person with no process isolation, the same as npm run dev.
import { execFileSync, spawn as nodeSpawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { copyFileSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import http from "node:http";
import { createServer } from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { bundled } from "./home.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const SANDBOX_DIR = path.join(".snare", "sandbox");
export const SANDBOX_ENV = path.join(".snare", "sandbox.env");
export const SANDBOX_USAGE = "Usage: snare sandbox list | clean [--dir <folder>]   the sandbox copies snare drill left behind (--keep), and removing them";

const LINKED = ["node_modules", ".venv"];
const SKIP_DIRS = new Set(["node_modules", ".venv", "venv", "dist", "build", "out", ".next", ".nuxt", ".svelte-kit", "__pycache__", "coverage", "target", ".turbo", ".cache"]);
const ARCHIVE = /\.(zip|tar|tgz|gz|bz2|xz|7z|rar|jar|war)$/i;

/** A file Snare never copies: env files (examples aside), keys and other secret-like names. */
export function secretLike(name) {
  if (/\.(example|sample|template)$/i.test(name)) return false;
  return /^\.env(\..*)?$/i.test(name) || /\.env$/i.test(name) || /\.(pem|key|p12|pfx|keystore|jks)$/i.test(name)
    || /^id_(rsa|dsa|ecdsa|ed25519)/.test(name) || /^\.(netrc|npmrc|pypirc)$/i.test(name) || /^credentials(\.json)?$/i.test(name);
}

function git(dir, args, input) {
  return execFileSync("git", ["-c", "core.fsmonitor=false", ...args], { cwd: dir, input, maxBuffer: 200_000_000, timeout: 120_000, stdio: [input === undefined ? "ignore" : "pipe", "pipe", "pipe"] });
}

/** True when dir is the top of a git repository with at least one commit. */
export function isGitTop(dir) {
  try {
    const top = git(dir, ["rev-parse", "--show-toplevel"]).toString().trim();
    git(dir, ["rev-parse", "--verify", "HEAD"]);
    return path.resolve(top) === path.resolve(dir) || realpath(top) === realpath(dir);
  } catch {
    return false;
  }
}
function realpath(p) {
  try { return realpathSync(p); } catch { return path.resolve(p); }
}

const isLink = (p) => { try { return lstatSync(p).isSymbolicLink(); } catch { return false; } };

function copyFile(from, to) {
  mkdirSync(path.dirname(to), { recursive: true });
  copyFileSync(from, to);
}

/** Copies a folder with the default excludes: hidden (except .github), dependency and build folders, secret-like names, archives, links. */
function copyTree(from, to, rel = "") {
  let entries;
  try { entries = readdirSync(path.join(from, rel), { withFileTypes: true }); } catch { return; }
  for (const d of entries) {
    const r = rel ? path.join(rel, d.name) : d.name;
    if (d.isSymbolicLink()) continue;
    if (d.name.startsWith(".") && !(d.name === ".github" && rel === "") && !/^\.env.*\.(example|sample|template)$/i.test(d.name)) continue;
    if (d.isDirectory()) {
      if (SKIP_DIRS.has(d.name)) continue;
      copyTree(from, to, r);
    } else if (d.isFile() && !secretLike(d.name) && !ARCHIVE.test(d.name)) {
      copyFile(path.join(from, r), path.join(to, r));
    }
  }
}

/** Removes env and secret-like files a worktree checked out (tracked .env files are never left in a copy), and .snare/. */
function scrub(root, rel = "") {
  let entries;
  try { entries = readdirSync(path.join(root, rel), { withFileTypes: true }); } catch { return; }
  for (const d of entries) {
    const r = rel ? path.join(rel, d.name) : d.name;
    if (r === ".git" || d.isSymbolicLink()) continue;
    if (d.isDirectory()) {
      if (r === ".snare") { rmSync(path.join(root, r), { recursive: true, force: true }); continue; }
      if (d.name !== "node_modules") scrub(root, r);
    } else if (secretLike(d.name)) rmSync(path.join(root, r), { force: true });
  }
}

/** SHA-256 over sorted "path\0sha256(file)\n" lines: links, node_modules, .git and .snare left out. */
export function snapshotOf(root) {
  const lines = [];
  const walk = (rel) => {
    let entries;
    try { entries = readdirSync(path.join(root, rel), { withFileTypes: true }); } catch { return; }
    for (const d of entries) {
      const r = rel ? `${rel}/${d.name}` : d.name;
      if (d.isSymbolicLink() || d.name === "node_modules" || (rel === "" && (d.name === ".git" || d.name === ".snare"))) continue;
      if (d.isDirectory()) walk(r);
      else if (d.isFile()) lines.push(`${r}\0${createHash("sha256").update(readFileSync(path.join(root, r))).digest("hex")}\n`);
    }
  };
  walk("");
  lines.sort();
  return createHash("sha256").update(lines.join("")).digest("hex");
}

export const newRunId = (now = new Date()) => `${now.toISOString().replace(/[-:]/g, "").replace(/\..*/, "")}-${randomBytes(3).toString("hex")}`;

export function makeCopy(dir, { run, now = () => new Date() } = {}) {
  run = run ?? newRunId(now());
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(run)) throw new Error("bad run id");
  const state = path.join(dir, ".snare");
  for (const p of [state, path.join(state, "sandbox")]) if (isLink(p)) throw new Error(`${path.relative(dir, p)} is a link`);
  mkdirSync(path.join(dir, SANDBOX_DIR), { recursive: true });
  if (!existsSync(path.join(state, ".gitignore"))) writeFileSync(path.join(state, ".gitignore"), "*\n");
  const copy = path.join(dir, SANDBOX_DIR, run);
  if (existsSync(copy)) throw new Error(`${path.relative(dir, copy)} already exists`);
  let method = "copy";
  if (isGitTop(dir)) {
    git(dir, ["worktree", "add", "--detach", "--quiet", copy, "HEAD"]);
    method = "worktree";
    const diff = git(dir, ["diff", "HEAD", "--binary"]);
    if (diff.length) git(copy, ["apply", "--whitespace=nowarn", "-"], diff);
    const others = git(dir, ["ls-files", "--others", "--exclude-standard", "-z"]).toString().split("\0").filter(Boolean);
    for (const rel of others) {
      const from = path.join(dir, rel);
      if (rel.startsWith(".snare/") || isLink(from) || secretLike(path.basename(rel)) || ARCHIVE.test(rel)) continue;
      try { if (lstatSync(from).isFile()) copyFile(from, path.join(copy, rel)); } catch { /* gone since */ }
    }
    scrub(copy);
  } else {
    mkdirSync(copy, { recursive: true });
    copyTree(dir, copy);
  }
  const honey = path.join(state, "honey");
  if (existsSync(honey) && !isLink(honey)) {
    for (const name of readdirSync(honey)) {
      const from = path.join(honey, name);
      if (!isLink(from) && lstatSync(from).isFile()) copyFile(from, path.join(copy, ".snare", "honey", name));
    }
  }
  for (const name of LINKED) {
    const real = path.join(dir, name);
    if (existsSync(real) && !isLink(real) && lstatSync(real).isDirectory() && !existsSync(path.join(copy, name))) {
      symlinkSync(real, path.join(copy, name), process.platform === "win32" ? "junction" : "dir");
    }
  }
  return { path: copy, root: dir, run, method, snapshot: snapshotOf(copy) };
}

export function removeCopy(copy) {
  if (copy.method === "worktree") {
    try { git(copy.root, ["worktree", "remove", "--force", copy.path]); } catch { /* fall through to rm */ }
  }
  rmSync(copy.path, { recursive: true, force: true });
  if (copy.method === "worktree") { try { git(copy.root, ["worktree", "prune"]); } catch { /* not a repository any more */ } }
}

export function listCopies(dir) {
  const folder = path.join(dir, SANDBOX_DIR);
  try {
    return readdirSync(folder, { withFileTypes: true }).filter((d) => d.isDirectory() && !d.isSymbolicLink()).map((d) => d.name).sort();
  } catch {
    return [];
  }
}

export function cleanCopies(dir) {
  const gone = [];
  for (const run of listCopies(dir)) {
    const p = path.join(dir, SANDBOX_DIR, run);
    removeCopy({ path: p, root: dir, run, method: existsSync(path.join(p, ".git")) ? "worktree" : "copy" });
    gone.push(run);
  }
  return gone;
}

export function runSandbox(args, { dir }) {
  const [verb, ...rest] = args;
  if (!verb || verb === "--help" || verb === "-h" || !["list", "clean"].includes(verb) || rest.some((a, i) => a !== "--dir" && rest[i - 1] !== "--dir")) {
    return { code: verb === "--help" || verb === "-h" ? 0 : 2, text: SANDBOX_USAGE };
  }
  if (verb === "list") {
    const runs = listCopies(dir);
    return { code: 0, text: runs.length ? runs.map((r) => path.join(SANDBOX_DIR, r)).join("\n") : "No sandbox copies." };
  }
  const gone = cleanCopies(dir);
  return { code: 0, text: gone.length ? `Removed ${gone.length} sandbox cop${gone.length === 1 ? "y" : "ies"}.` : "No sandbox copies." };
}

// -- starting the copy -------------------------------------------------------------------------------------------------------------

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

const readJson = (f) => { try { return JSON.parse(readFileSync(f, "utf8")); } catch { return null; } };

/** argv to start the app in folder, or null. A --start command is split on spaces (never run through a shell). */
export function startArgv(folder, { startCommand, port, platform = process.platform } = {}) {
  if (startCommand) return String(startCommand).trim().split(/\s+/).filter(Boolean);
  const pkg = readJson(path.join(folder, "package.json"));
  const npm = platform === "win32" ? "npm.cmd" : "npm";
  for (const s of ["dev", "start", "serve"]) if (typeof pkg?.scripts?.[s] === "string") return [npm, "run", s];
  const py = platform === "win32" ? "python" : "python3";
  if (existsSync(path.join(folder, "manage.py"))) return [py, "manage.py", "runserver", `127.0.0.1:${port}`];
  for (const name of ["main.py", "app.py", "api.py"]) {
    let text = "";
    try { text = readFileSync(path.join(folder, name), "utf8"); } catch { continue; }
    if (/\b(FastAPI|Starlette)\s*\(/.test(text) && /^app\s*=/m.test(text)) return [py, "-m", "uvicorn", `${name.slice(0, -3)}:app`, "--host", "127.0.0.1", "--port", String(port)];
  }
  if (existsSync(path.join(folder, "server.py"))) return [py, "server.py", String(port)];
  return null;
}

/** The environment the copy gets: PATH, HOME, NODE_* and PYTHON* from the shell, .snare/sandbox.env, then the given values. */
export function copyEnv(shell, sandboxValues, given, port, drop = []) {
  const keep = Object.fromEntries(Object.entries(shell).filter(([k]) => ["PATH", "HOME", "TMPDIR", "TEMP", "TMP", "LANG", "SystemRoot", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "ComSpec", "PATHEXT"].includes(k)
    || k.startsWith("NODE_") || k.startsWith("PYTHON")));
  const out = { ...keep, ...sandboxValues, ...given, PORT: String(port), HOST: "127.0.0.1" };
  for (const k of drop) delete out[k];
  return out;
}

export function readSandboxEnv(dir) {
  const file = path.join(dir, SANDBOX_ENV);
  if (isLink(file) || !existsSync(file)) return {};
  const out = {};
  for (const raw of readFileSync(file, "utf8").split(/\r?\n/)) {
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(raw);
    if (!m || raw.trim().startsWith("#")) continue;
    out[m[1]] = m[2].trim().replace(/^(['"])(.*)\1$/, "$2");
  }
  return out;
}

function answers(port, timeoutMs = 1500) {
  return new Promise((resolve) => {
    const rq = http.request({ host: "127.0.0.1", port, path: "/", method: "GET", agent: false, timeout: timeoutMs, headers: { "user-agent": "snare-drill" } }, (rs) => { rs.resume(); resolve(true); });
    rq.on("timeout", () => rq.destroy());
    rq.on("error", () => resolve(false));
    rq.end();
  });
}

async function masker() {
  const { maskSecrets } = await import(bundled(HERE) ? "./engine/mcp/flow.mjs" : "../mcp/flow.mjs");
  return maskSecrets;
}

export async function startCopy(copy, { startCommand, env = {}, drop = [], shell = process.env, spawn = nodeSpawn, timeoutMs = 90_000, port } = {}) {
  port = port ?? await freePort();
  const argv = startArgv(copy.path, { startCommand, port });
  const mask = await masker();
  if (!argv) return { url: null, stop: async () => {}, output: () => "", error: "Snare could not tell how to start this app. Pass --start \"<command>\"." };
  const lines = [];
  const push = (t) => { for (const l of String(t).split(/\r?\n/)) if (l) lines.push(l); while (lines.length > 400) lines.shift(); };
  let child;
  let exited = false;
  try {
    child = spawn(argv[0], argv.slice(1), { cwd: copy.path, env: copyEnv(shell, readSandboxEnv(copy.root), env, port, drop), stdio: ["ignore", "pipe", "pipe"], detached: process.platform !== "win32" });
  } catch (e) {
    return { url: null, stop: async () => {}, output: () => "", error: `Snare could not start ${argv[0]} (${e?.code ?? "error"}).` };
  }
  child.stdout?.on("data", push);
  child.stderr?.on("data", push);
  const done = new Promise((resolve) => { child.on("exit", () => { exited = true; resolve(); }); child.on("error", (e) => { exited = true; push(`could not start: ${e?.code ?? "error"}`); resolve(); }); });
  const stop = async () => {
    if (exited) return;
    try { if (process.platform !== "win32") process.kill(-child.pid, "SIGTERM"); else child.kill(); } catch { try { child.kill(); } catch { /* gone */ } }
    const t = setTimeout(() => { try { if (process.platform !== "win32") process.kill(-child.pid, "SIGKILL"); else child.kill("SIGKILL"); } catch { /* gone */ } }, 3000);
    await done;
    clearTimeout(t);
  };
  const output = (n = 400) => mask(lines.slice(-n).join("\n"));
  const until = Date.now() + timeoutMs;
  while (Date.now() < until && !exited) {
    if (await answers(port)) return { url: `http://127.0.0.1:${port}`, port, stop, output, argv };
    await new Promise((r) => setTimeout(r, 200));
  }
  const died = exited;
  await stop();
  return { url: null, stop, output, argv, error: died ? "the app exited before it answered" : `the app did not answer on 127.0.0.1:${port} within ${Math.round(timeoutMs / 1000)} s`, tail: output(40) };
}
