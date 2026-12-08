import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { handle } from "./server.mjs";
import { FLOW_LIMITS, SUSPECT_LABEL, mapChange, maskSecrets, routesIn, suspect } from "./flow.mjs";

const call = (name, args, top) => handle({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }, { top });
const body = (r) => r.result.content[0].text;
const git = (cwd, ...a) => execFileSync("git", ["-c", "user.email=t@t.test", "-c", "user.name=t", "-c", "commit.gpgsign=false", ...a], { cwd, stdio: "ignore" });
const put = (top, rel, text) => { mkdirSync(path.dirname(path.join(top, rel)), { recursive: true }); writeFileSync(path.join(top, rel), text); };

/** A repository on main with one commit, then a branch with a change on it. */
function repo() {
  const top = mkdtempSync(path.join(tmpdir(), "snare-flow-"));
  git(top, "init", "-q", "-b", "main");
  put(top, "package.json", JSON.stringify({ dependencies: { express: "^4.0.0", lodash: "4.17.20" } }));
  put(top, "src/old.js", "export const x = 1;\n");
  put(top, "attacks/invoices.md", "A signed-in user cannot open another account's invoices\n");
  put(top, "attacks/profile.md", "---\ntags: profile\n---\nkind: works\nA signed-in user can still edit their profile\n");
  git(top, "add", "-A"); git(top, "commit", "-q", "-m", "base");
  git(top, "checkout", "-q", "-b", "feature");
  return top;
}

test("routesIn recognises Express, Next.js, FastAPI and Flask, and says how", () => {
  const ex = routesIn("src/server.js", "app.get('/api/invoices/:id', h);\nrouter.post(\"/api/posts\", h);\napp.route('/x').get(a).delete(b);");
  assert.deepEqual(ex.map((r) => `${r.method} ${r.route}`).sort(), ["DELETE /x", "GET /api/invoices/:id", "GET /x", "POST /api/posts"]);
  const nx = routesIn("src/app/api/posts/[id]/route.ts", "export async function GET() {}\nexport const DELETE = () => {};");
  assert.deepEqual(nx.map((r) => `${r.method} ${r.route}`).sort(), ["DELETE /api/posts/[id]", "GET /api/posts/[id]"]);
  assert.equal(routesIn("app/(shop)/cart/page.tsx", "")[0].route, "/cart");
  assert.equal(routesIn("pages/api/users/index.ts", "")[0].route, "/api/users");
  const fa = routesIn("api/main.py", "from fastapi import FastAPI\n@app.post('/items/{id}')\ndef f(): pass\n");
  assert.equal(`${fa[0].kind} ${fa[0].method} ${fa[0].route}`, "fastapi POST /items/{id}");
  const fl = routesIn("app.py", "from flask import Flask\n@app.route('/login', methods=['GET', 'POST'])\ndef l(): pass\n");
  assert.deepEqual(fl.map((r) => `${r.kind} ${r.method} ${r.route}`), ["flask GET /login", "flask POST /login"]);
});

test("snare_map_change lists routes, sensitive code, packages and candidate paths, and never reads .env", async () => {
  const top = repo();
  put(top, "src/server.js", "app.delete('/api/invoices/:id', del);\n");
  put(top, "src/middleware/auth.js", "export const requireUser = () => {};\n");
  put(top, "db/migrations/001.sql", "create table posts (id int);\ncreate policy p on posts using (true);\n");
  put(top, "package.json", JSON.stringify({ dependencies: { express: "^4.0.0", lodash: "4.17.21", "left-pad": "1.3.0" } }));
  put(top, ".env", "SECRET_KEY=snarefake0123456789snarefake012345\n");
  put(top, "src/billing.go", "package billing\n");
  const t = body(await call("snare_map_change", {}, top));
  assert.doesNotMatch(t, /sk-live|SECRET_KEY/);
  const out = JSON.parse(t);
  assert.ok(out.routes.some((r) => r.method === "DELETE" && r.route === "/api/invoices/:id" && r.file === "src/server.js"));
  assert.ok(out.sensitive_code.some((s) => s.file === "src/middleware/auth.js" && s.tags.includes("auth") && s.tags.includes("middleware")));
  const db = out.sensitive_code.find((s) => s.file === "db/migrations/001.sql");
  assert.ok(db.tags.includes("database") && db.tags.includes("row-level-security"));
  assert.deepEqual(out.packages[0].added, ["left-pad@1.3.0"]);
  assert.deepEqual(out.packages[0].changed, ["lodash: 4.17.20 -> 4.17.21"]);
  assert.ok(out.changed_files.every((f) => f.file !== ".env"));
  const sentences = out.candidate_paths.from_attack_files;
  assert.equal(sentences.find((s) => s.source === "attacks/invoices.md").maybe_touched, true);
  assert.equal(sentences.find((s) => s.source === "attacks/profile.md").kind, "journey");
  assert.deepEqual(out.unrecognised_code_files, ["src/billing.go"]);
  const said = out.not_recognised.join("\n");
  assert.match(said, /\.env files, keys, \.snare\) left out on purpose/);
  assert.match(said, /does not recognise for routes/);
  assert.match(said, /not evidence that a route is unchanged/);
});

test("snare_map_change checks its input, needs a repository and never takes an option for a ref", async () => {
  const top = repo();
  for (const base of ["--output=x", "a..b", 5, "x y"]) assert.equal((await call("snare_map_change", { base }, top)).result.isError, true);
  assert.equal((await call("snare_map_change", { base: "nope" }, top)).result.isError, true);
  const bare = mkdtempSync(path.join(tmpdir(), "snare-flow-bare-"));
  assert.match(body(await call("snare_map_change", {}, bare)), /not a git repository/);
  const r = await call("snare_map_change", { base: "main" }, top);
  assert.equal(r.result.isError, false);
  assert.equal(JSON.parse(body(r)).changed_file_count, 0);
});

test("snare_map_change with no main branch says only uncommitted changes are listed", async () => {
  const top = mkdtempSync(path.join(tmpdir(), "snare-flow-nomain-"));
  git(top, "init", "-q", "-b", "work");
  put(top, "a.js", "x\n"); git(top, "add", "-A"); git(top, "commit", "-q", "-m", "a");
  put(top, "b.js", "app.get('/b', h)\n");
  const out = JSON.parse(body(await call("snare_map_change", {}, top)));
  assert.match(out.not_recognised.join("\n"), /only changes not yet committed/);
  assert.ok(out.routes.some((r) => r.route === "/b"));
});

test("maskSecrets hides keys, tokens and key=value pairs but leaves paths alone", () => {
  const s = maskSecrets("a snarefake0123456789snarefake012345 b ghp_abcdefghijklmnopqrstuvwx c Bearer abcdefghijklmnop1234 password=hunter22 d src/app/api/very/long/path/name/that/keeps/going/route.ts");
  assert.doesNotMatch(s, /0123456789abcdef|ghp_abc|abcdefghijklmnop1234|hunter22/);
  assert.match(s, /src\/app\/api\/very\/long\/path\/name\/that\/keeps\/going\/route\.ts/);
});

test("snare_suspect adds, lists and resolves, labelled suspected, not proven", async () => {
  const top = repo();
  const add = body(await call("snare_suspect", { action: "add", route: "/api/posts", method: "post", who: "any signed-in user", reason: "No ownership check before publishing.", file: "src/posts.ts", line: 12 }, top));
  const id = /Recorded (s-[0-9a-f]{7})/.exec(add)[1];
  assert.match(add, new RegExp(SUSPECT_LABEL));
  const file = JSON.parse(readFileSync(path.join(top, ".snare", "suspects.json"), "utf8"));
  assert.equal(file.schemaVersion, "snare-suspects-1");
  assert.deepEqual([file.suspects[0].status, file.suspects[0].method, file.suspects[0].label], ["open", "POST", SUSPECT_LABEL]);
  assert.match(body(await call("snare_suspect", { action: "add", route: "/api/posts", method: "POST", who: "any signed-in user", reason: "No ownership check before publishing.", file: "src/posts.ts", line: 12 }, top)), /Already recorded/);
  assert.match(body(await call("snare_suspect", {}, top)), /1 suspect recorded, 1 open[\s\S]*suspected by the agent, not proven/);
  const done = body(await call("snare_suspect", { action: "resolve", id, resolution: "Added an owner check; snare_recheck passed." }, top));
  assert.match(done, /resolved by the agent[\s\S]*Snare has not proven the fix/);
  assert.match(body(await call("snare_suspect", { action: "list", status: "open" }, top)), /0 open/);
  assert.equal(JSON.parse(readFileSync(path.join(top, ".snare", "suspects.json"), "utf8")).suspects[0].resolvedBy, "agent");
});

test("snare_suspect refuses bad input and keeps its length limits", async () => {
  const top = repo();
  const bad = [
    { action: "add" }, { action: "add", reason: "x".repeat(FLOW_LIMITS.reason + 1) }, { action: "add", reason: "ok", route: "api/x" },
    { action: "add", reason: "ok", route: "/a b" }, { action: "add", reason: "ok", method: "FETCH" }, { action: "add", reason: "ok", line: 0 },
    { action: "add", reason: "ok", line: 1.5 }, { action: "add", reason: "ok", file: "../x" }, { action: "add", reason: "ok", file: "/etc/passwd" },
    { action: "add", reason: "ok", file: ".env" }, { action: "add", reason: "bad\u0000text" }, { action: "add", reason: 5 },
    { action: "add", reason: "ok", who: "w".repeat(FLOW_LIMITS.who + 1) }, { action: "resolve", id: "f-1a2b3c4", resolution: "x" },
    { action: "resolve", id: "s-1234567" }, { action: "resolve", id: "s-1234567", resolution: "x" }, { action: "delete" }, { action: "list", status: "x" },
  ];
  for (const a of bad) assert.equal((await call("snare_suspect", a, top)).result.isError, true, JSON.stringify(a));
  assert.equal(existsSync(path.join(top, ".snare", "suspects.json")), false);
});

test("snare_suspect masks secrets before anything is written", async () => {
  const top = repo();
  const r = body(await call("snare_suspect", { action: "add", reason: "Logs the token snarefake0123456789snarefake012345 and password=hunter22", route: "/api/x" }, top));
  assert.match(r, /Secret-looking text was masked/);
  const raw = readFileSync(path.join(top, ".snare", "suspects.json"), "utf8");
  assert.doesNotMatch(raw, /sk-live|hunter22/);
});

test("snare_suspect stops at its cap and will not follow a link or use a file it did not write", async () => {
  const top = repo();
  for (let i = 0; i < FLOW_LIMITS.suspects; i += 1) assert.equal((await call("snare_suspect", { action: "add", reason: `reason number ${i}` }, top)).result.isError, false);
  assert.equal((await call("snare_suspect", { action: "add", reason: "one too many" }, top)).result.isError, true);
  const linked = repo();
  mkdirSync(path.join(linked, "elsewhere"));
  symlinkSync(path.join(linked, "elsewhere"), path.join(linked, ".snare"));
  assert.equal((await call("snare_suspect", { action: "add", reason: "r" }, linked)).result.isError, true);
  assert.equal(existsSync(path.join(linked, "elsewhere", "suspects.json")), false);
  const foreign = repo();
  put(foreign, ".snare/suspects.json", "{\"hello\": 1}");
  const r = await call("snare_suspect", { action: "add", reason: "r" }, foreign);
  assert.equal(r.result.isError, true);
  assert.equal(readFileSync(path.join(foreign, ".snare", "suspects.json"), "utf8"), "{\"hello\": 1}");
  assert.ok(lstatSync(path.join(foreign, ".snare")).isDirectory());
});
