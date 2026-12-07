import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { REQUEST_TOOLS } from "./request-tools.mjs";
import { handle, runCli } from "./server.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const call = async (name, args, deps) => {
  const r = await handle({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }, deps);
  return { isError: r.result.isError, text: r.result.content[0].text };
};
const fake = (answer = { code: 0, stdout: JSON.stringify({ ok: true, sent: true, status: 200, body: "hi" }), stderr: "" }) => {
  const seen = [];
  return { seen, cli: async (argv, ms) => { seen.push({ argv, ms }); return typeof answer === "function" ? answer(argv) : answer; } };
};

test("the two tools are listed, closed, and plain", async () => {
  const r = await handle({ jsonrpc: "2.0", id: 2, method: "tools/list" }, fake());
  const names = r.result.tools.map((t) => t.name);
  assert.ok(names.includes("prism_request") && names.includes("prism_prove"));
  for (const t of REQUEST_TOOLS) {
    assert.ok(t.description.length > 100 && t.inputSchema.additionalProperties === false);
    assert.match(t.description, /Early/);
  }
  assert.doesNotMatch(JSON.stringify(REQUEST_TOOLS), /[–—]/);
  // there is no argument that could name a credential, a header, a host or turn writes on
  const props = Object.keys(REQUEST_TOOLS[0].inputSchema.properties).concat(Object.keys(REQUEST_TOOLS[1].inputSchema.properties));
  for (const p of props) assert.doesNotMatch(p, /cookie|token|password|header|credential|writes|allow|remote|shell|command|enable/i);
});

test("prism_request builds one safe command line and passes a stable session id", async () => {
  const d = fake();
  await call("prism_request", { role: "B", method: "GET", path: "/api/posts/7" }, d);
  await call("prism_request", { role: "signed_out", method: "POST", path: "/api/publish", json: { title: "{marker}" } }, d);
  const [a, b] = d.seen.map((s) => s.argv);
  assert.deepEqual(a.slice(0, 8), ["request", "send", "--as", "B", "--method", "GET", "--path", "/api/posts/7"]);
  assert.equal(a[a.indexOf("--session") + 1], b[b.indexOf("--session") + 1]);
  assert.match(a[a.indexOf("--session") + 1], /^mcp-\d+-[a-z0-9]+$/);
  assert.equal(b[b.indexOf("--json") + 1], '{"title":"{marker}"}');
  for (const argv of [a, b]) assert.ok(!argv.some((x) => /allow-remote|--yes/.test(x)));
});

test("an argument can never turn writes on or widen a limit", async () => {
  const d = fake();
  for (const extra of [{ writes: true }, { allow_writes: true }, { enable_writes: "yes" }, { PRISM_REQUEST_WRITES: "yes" }, { allow_remote: true }, { cookie: "a=b" }, { headers: { X: "1" } }, { cap: 9999 }, { env: { PRISM_REQUEST_WRITES: "yes" } }]) {
    const r = await call("prism_request", { role: "A", path: "/x", ...extra }, d);
    assert.equal(r.isError, true);
    assert.match(r.text, /not an argument of this tool/);
  }
  const p = await call("prism_prove", { candidate: { kind: "write" }, writes: true }, d);
  assert.match(p.text, /not an argument/);
  assert.equal(d.seen.length, 0);
});

test("bad input is refused before Prism runs", async () => {
  const d = fake();
  for (const [args, want] of [
    [{ role: "root", path: "/x" }, /role must/], [{ role: "A", path: "http://evil.test/" }, /path must/], [{ role: "A", path: "x" }, /path must/],
    [{ role: "A", path: "/" + "a".repeat(600) }, /path must/], [{ role: "A", path: "/x", method: "TRACE" }, /method must/],
    [{ role: "A", path: "/x", json: [1] }, /json must/], [{ role: "A", path: "/x", json: { a: "x".repeat(5000) } }, /larger/],
    [{ role: "A", path: "/x", marker: "abc" }, /marker must/], [{ role: "A", path: "/x", url: "file:///etc/passwd" }, /url must/],
    [{ role: "A", path: "/x", url: "http://user:pw@localhost:3000" }, /url must/],
  ]) {
    const r = await call("prism_request", args, d);
    assert.equal(r.isError, true);
    assert.match(r.text, want);
  }
  for (const [args, want] of [[{}, /candidate must/], [{ candidate: [] }, /candidate must/], [{ candidate: { kind: "write" }, suspect: "x" }, /suspect must/],
    [{ candidate: { kind: "write" }, save: "Bad Name" }, /save must/], [{ candidate: { kind: "write", junk: "x".repeat(8000) } }, /larger/]]) {
    const r = await call("prism_prove", args, d);
    assert.equal(r.isError, true);
    assert.match(r.text, want);
  }
  assert.equal(d.seen.length, 0);
});

test("a refusal says nothing was sent, and secrets in an answer are masked again", async () => {
  const refused = fake({ code: 2, stdout: JSON.stringify({ ok: false, sent: false, reason: "Writes are off. A write changes data." }), stderr: "" });
  const r = await call("prism_request", { role: "A", method: "POST", path: "/x", json: { t: "{marker}" } }, refused);
  assert.equal(r.isError, true);
  assert.match(r.text, /Nothing was sent\. Writes are off/);
  const leaky = fake({ code: 0, stdout: JSON.stringify({ ok: true, sent: true, status: 200, body: "key sk_live_abcdefghijklmnop1234 token=abcdef123456" }), stderr: "" });
  const ok = await call("prism_request", { role: "A", path: "/x" }, leaky);
  assert.doesNotMatch(ok.text, /sk_live_abcdefghijklmnop1234|abcdef123456/);
  const dead = await call("prism_request", { role: "A", path: "/x" }, fake({ code: null, error: "stopped" }));
  assert.match(dead.text, /did not finish/);
  const mute = await call("prism_request", { role: "A", path: "/x" }, fake({ code: 1, stdout: "", stderr: "boom" }));
  assert.match(mute.text, /printed no answer/);
});

test("prism_prove names the verdict plainly and passes the suspect and the save name", async () => {
  for (const [state, head] of [["proven", /^PROVEN by Prism/], ["not_proven", /^NOT PROVEN/], ["not_checked", /^NOT CHECKED[^]*stays suspected/]]) {
    const d = fake({ code: 0, stdout: JSON.stringify({ state, reason: "r" }), stderr: "" });
    const r = await call("prism_prove", { candidate: { kind: "write", as: "signed_out" }, suspect: "s-1a2b3c4", save: "publish-open" }, d);
    assert.match(r.text, head);
    const argv = d.seen[0].argv;
    assert.equal(argv[argv.indexOf("--suspect") + 1], "s-1a2b3c4");
    assert.equal(argv[argv.indexOf("--save") + 1], "publish-open");
    assert.equal(JSON.parse(argv[argv.indexOf("--candidate") + 1]).kind, "write");
  }
});

// The real chain: this MCP server -> prism.mjs -> the engine (uv) -> a request to a local app.
let uv = true;
try { execFileSync("uv", ["--version"], { stdio: "ignore" }); } catch { uv = false; }

test("end to end through the real command: a read goes through, a write is refused, a remote address is refused", { skip: !uv, timeout: 180_000 }, async () => {
  const hits = [];
  const srv = createServer((req, res) => { hits.push(`${req.method} ${req.url}`); res.setHeader("Set-Cookie", "sid=zzz"); res.end("hello from the app"); });
  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const url = `http://127.0.0.1:${srv.address().port}`;
  const dir = mkdtempSync(path.join(tmpdir(), "req-e2e-"));
  const env = { ...process.env, PRISM_CLI: path.resolve(HERE, "..", "cli", "prism.mjs"), PRISM_APP_URL: url };
  const deps = { cli: (argv, timeoutMs) => runCli(argv, { cwd: dir, env, timeoutMs }) };
  try {
    const ok = await call("prism_request", { role: "signed_out", path: "/hello" }, deps);
    assert.equal(ok.isError, false, ok.text);
    assert.match(ok.text, /hello from the app/);
    assert.doesNotMatch(ok.text, /zzz|set-cookie/i);
    const write = await call("prism_request", { role: "signed_out", method: "POST", path: "/hello", json: { t: "{marker}" } }, deps);
    assert.match(write.text, /Writes are off/);
    assert.deepEqual(hits, ["GET /hello"]);
    const remote = await call("prism_request", { role: "signed_out", path: "/hello", url: "http://8.8.8.8:80" }, deps);
    assert.match(remote.text, /on this machine|own address|loopback/);
    const log = readFileSync(path.join(dir, ".prism", "request-log.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
    assert.equal(log.filter((l) => l.sent).length, 1);
    // a flag in an untracked local.env, written by the person, is what turns writes on
    writeFileSync(path.join(dir, ".prism", "local.env"), "PRISM_REQUEST_WRITES=yes\n");
    const on = await call("prism_request", { role: "signed_out", method: "POST", path: "/hello", json: { t: "{marker}" } }, deps);
    assert.equal(on.isError, false, on.text);
    assert.match(on.text, /prism-marker-[0-9a-f]{8}/);
    assert.equal(hits.length, 2);
  } finally {
    srv.close();
  }
});

test("every MCP tool that takes a url refuses an address that is not on this machine, and never passes --allow-remote", async () => {
  const listed = (await handle({ jsonrpc: "2.0", id: 9, method: "tools/list" }, fake())).result.tools;
  for (const t of listed) {
    assert.doesNotMatch(t.name, /staging|consent/i);
    assert.doesNotMatch(Object.keys(t.inputSchema?.properties ?? {}).join(" "), /staging|consent|granted|expires|host|allow/i);
  }
  const withUrl = listed.filter((t) => t.inputSchema?.properties?.url);
  assert.ok(withUrl.length >= 8, withUrl.map((t) => t.name).join(","));
  const full = {
    prism_request: { role: "signed_out", path: "/x" }, prism_prove: { candidate: { kind: "read", as: "B", path: "/api/x/1", list_path: "/x", list_link: "/x/{id}" } },
    prism_matrix: {}, prism_race: {}, prism_attack: {}, prism_plan: { request: "check login" }, prism_run: { request: "check login", plan_id: "abcd1234", max_model_calls: 0 },
    prism_recheck: {}, prism_rerun: { id: "f-1a2b3c4" },
  };
  const bad = ["https://staging.example.com", "https://staging.attacker-example.com", "http://10.0.0.5:3000", "http://169.254.169.254", "http://localhost.evil.com", "http://127.0.0.1.evil.com", "http://[::ffff:127.0.0.1]"];
  const d = fake();
  for (const t of withUrl) {
    for (const url of bad) {
      const r = await call(t.name, { ...(full[t.name] ?? {}), url }, d);
      assert.equal(r.isError, true, `${t.name} ${url}`);
      assert.match(r.text, /Remote addresses only from a command you type: prism \.\.\. --url \.\.\. --allow-remote/, `${t.name} ${url}`);
    }
  }
  assert.equal(d.seen.length, 0); // nothing was run for any of them
  // a local address still goes through, and no tool ever passes --allow-remote
  await call("prism_request", { role: "signed_out", path: "/x", url: "http://localhost:3000" }, d);
  await call("prism_matrix", { url: "http://127.0.0.1:3000" }, d);
  await call("prism_race", { url: "http://localhost:3000" }, d);
  assert.equal(d.seen.length, 3);
  for (const { argv } of d.seen) assert.ok(!argv.some((x) => /allow-remote|staging|consent/.test(x)));
  for (const t of listed) assert.doesNotMatch(t.description ?? "", /Only the person's saved app address is used when one is set/);
});
