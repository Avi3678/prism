import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { cleanCopies, copyEnv, listCopies, makeCopy, removeCopy, runSandbox, secretLike, snapshotOf, startArgv, startCopy } from "./sandbox.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const SAMPLE = path.resolve(here, "..", "..", "examples", "invoices-app", "server.py");
const g = (dir, ...args) => execFileSync("git", ["-c", "user.email=t@example.test", "-c", "user.name=t", ...args], { cwd: dir, stdio: ["ignore", "pipe", "pipe"] }).toString();

function gitRepo() {
  const dir = mkdtempSync(path.join(tmpdir(), "snare-sandbox-"));
  g(dir, "init", "-q");
  writeFileSync(path.join(dir, "app.js"), "console.log('one')\n");
  writeFileSync(path.join(dir, ".env"), "SECRET=snare-test-value-123\n");
  writeFileSync(path.join(dir, ".env.example"), "SECRET=\n");
  writeFileSync(path.join(dir, ".gitignore"), "node_modules/\nignored.txt\n");
  g(dir, "add", "-A");
  g(dir, "commit", "-q", "-m", "first");
  mkdirSync(path.join(dir, "node_modules", "dep"), { recursive: true });
  writeFileSync(path.join(dir, "node_modules", "dep", "index.js"), "x\n");
  return dir;
}

test("the copy matches the working tree, with the uncommitted edit and an untracked file, and no .env", () => {
  const dir = gitRepo();
  writeFileSync(path.join(dir, "app.js"), "console.log('two')\n");
  writeFileSync(path.join(dir, "new.js"), "fresh\n");
  writeFileSync(path.join(dir, "ignored.txt"), "no\n");
  mkdirSync(path.join(dir, ".snare", "honey"), { recursive: true });
  writeFileSync(path.join(dir, ".snare", ".gitignore"), "*\n");
  writeFileSync(path.join(dir, ".snare", "honey", "cb.txt"), "key_x\n");
  writeFileSync(path.join(dir, ".snare", "local.env"), "SNARE_A_PASSWORD=x\n");
  const before = g(dir, "status", "--porcelain");
  const copy = makeCopy(dir, { run: "t1" });
  assert.equal(copy.method, "worktree");
  assert.equal(copy.path, path.join(dir, ".snare", "sandbox", "t1"));
  assert.equal(readFileSync(path.join(copy.path, "app.js"), "utf8"), "console.log('two')\n");
  assert.equal(readFileSync(path.join(copy.path, "new.js"), "utf8"), "fresh\n");
  assert.equal(existsSync(path.join(copy.path, "ignored.txt")), false);
  assert.equal(existsSync(path.join(copy.path, ".env")), false);
  assert.equal(existsSync(path.join(copy.path, ".env.example")), true);
  assert.equal(existsSync(path.join(copy.path, ".snare", "local.env")), false);
  assert.equal(readFileSync(path.join(copy.path, ".snare", "honey", "cb.txt"), "utf8"), "key_x\n");
  assert.ok(lstatSync(path.join(copy.path, "node_modules")).isSymbolicLink());
  assert.deepEqual(listCopies(dir), ["t1"]);
  removeCopy(copy);
  assert.equal(existsSync(copy.path), false);
  assert.equal(g(dir, "status", "--porcelain"), before);
  assert.doesNotMatch(g(dir, "worktree", "list"), /\.snare\/sandbox/);
  assert.ok(existsSync(path.join(dir, "node_modules", "dep", "index.js")), "the real node_modules is untouched");
});

test("the snapshot is stable across two copies and changes with a one-byte edit", () => {
  const dir = gitRepo();
  const a = makeCopy(dir, { run: "a" });
  const b = makeCopy(dir, { run: "b" });
  assert.equal(a.snapshot, b.snapshot);
  writeFileSync(path.join(dir, "app.js"), "console.log('onf')\n");
  const c = makeCopy(dir, { run: "c" });
  assert.notEqual(c.snapshot, a.snapshot);
  assert.equal(snapshotOf(c.path), c.snapshot);
  assert.deepEqual(cleanCopies(dir), ["a", "b", "c"]);
  assert.deepEqual(listCopies(dir), []);
  assert.equal(g(dir, "worktree", "list").trim().split("\n").length, 1);
});

test("a folder that is not a git repository is copied with the default excludes", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "snare-sandbox-plain-"));
  writeFileSync(path.join(dir, "server.py"), "print(1)\n");
  writeFileSync(path.join(dir, ".env.local"), "X=1\n");
  writeFileSync(path.join(dir, "id_rsa"), "k\n");
  writeFileSync(path.join(dir, "dump.zip"), "z\n");
  mkdirSync(path.join(dir, ".github", "workflows"), { recursive: true });
  writeFileSync(path.join(dir, ".github", "workflows", "ci.yml"), "on: push\n");
  mkdirSync(path.join(dir, ".hidden"));
  writeFileSync(path.join(dir, ".hidden", "x"), "x\n");
  mkdirSync(path.join(dir, "dist"));
  writeFileSync(path.join(dir, "dist", "a.js"), "x\n");
  const copy = makeCopy(dir, { run: "p" });
  assert.equal(copy.method, "copy");
  assert.ok(existsSync(path.join(copy.path, "server.py")));
  assert.ok(existsSync(path.join(copy.path, ".github", "workflows", "ci.yml")));
  for (const gone of [".env.local", "id_rsa", "dump.zip", ".hidden", "dist"]) assert.equal(existsSync(path.join(copy.path, gone)), false, gone);
  removeCopy(copy);
  assert.equal(existsSync(copy.path), false);
});

test("secret-like names, the start command and the copy's environment", () => {
  assert.equal(secretLike(".env"), true);
  assert.equal(secretLike(".env.production"), true);
  assert.equal(secretLike(".env.example"), false);
  assert.equal(secretLike("server.pem"), true);
  assert.equal(secretLike("app.js"), false);
  const dir = mkdtempSync(path.join(tmpdir(), "snare-sandbox-argv-"));
  writeFileSync(path.join(dir, "server.py"), "x");
  assert.deepEqual(startArgv(dir, { port: 4000, platform: "linux" }), ["python3", "server.py", "4000"]);
  writeFileSync(path.join(dir, "package.json"), JSON.stringify({ scripts: { start: "node s.js", dev: "next dev" } }));
  assert.deepEqual(startArgv(dir, { port: 4000, platform: "linux" }), ["npm", "run", "dev"]);
  assert.deepEqual(startArgv(dir, { startCommand: "node  server.js --x", port: 1 }), ["node", "server.js", "--x"]);
  const env = copyEnv({ PATH: "/bin", HOME: "/h", NODE_OPTIONS: "--x", PYTHONPATH: "p", AWS_SECRET_ACCESS_KEY: "s", SNARE_TRAPS_WEBHOOK: "https://x" }, { DB_URL: "sqlite" }, { SNARE_TRAPS_SINK: "memory" }, 5555);
  assert.deepEqual(env, { PATH: "/bin", HOME: "/h", NODE_OPTIONS: "--x", PYTHONPATH: "p", DB_URL: "sqlite", SNARE_TRAPS_SINK: "memory", PORT: "5555", HOST: "127.0.0.1" });
});

test("startCopy runs the bundled sample on the chosen port, and stops it", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "snare-sandbox-run-"));
  copyFileSync(SAMPLE, path.join(dir, "server.py"));
  const copy = makeCopy(dir, { run: "r" });
  const started = await startCopy(copy, { timeoutMs: 20_000 });
  try {
    assert.match(started.url ?? "", /^http:\/\/127\.0\.0\.1:\d+$/, started.error);
    const r = await fetch(`${started.url}/`);
    assert.equal(r.status, 200);
  } finally {
    await started.stop();
  }
  await assert.rejects(fetch(`${started.url}/`, { signal: AbortSignal.timeout(1000) }));
  removeCopy(copy);
});

test("a start command that never listens times out with its output masked", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "snare-sandbox-slow-"));
  writeFileSync(path.join(dir, "wait.js"), "console.log('api_key=snare-test-value-123'); setInterval(() => {}, 1000);\n");
  const copy = makeCopy(dir, { run: "s" });
  const started = await startCopy(copy, { startCommand: `${process.execPath} wait.js`, timeoutMs: 1500 });
  assert.equal(started.url, null);
  assert.match(started.error, /did not answer/);
  assert.match(started.tail, /api_key=\*\*\*\*/);
  assert.doesNotMatch(started.tail, /snare-test-value-123/);
  removeCopy(copy);
});

test("snare sandbox list and clean", () => {
  const dir = gitRepo();
  assert.equal(runSandbox(["list"], { dir }).text, "No sandbox copies.");
  makeCopy(dir, { run: "k" });
  assert.equal(runSandbox(["list"], { dir }).text, path.join(".snare", "sandbox", "k"));
  assert.equal(runSandbox(["clean"], { dir }).text, "Removed 1 sandbox copy.");
  assert.equal(runSandbox(["nope"], { dir }).code, 2);
});
