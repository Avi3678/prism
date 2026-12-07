import assert from "node:assert/strict";
import { test } from "node:test";
import { LOCK_TOOLS } from "./lock-tools.mjs";
import { handle } from "./server.mjs";

const call = async (args, deps) => {
  const r = await handle({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "prism_lock", arguments: args } }, deps);
  return { isError: r.result.isError, text: r.result.content[0].text };
};
const fake = (answer) => {
  const seen = [];
  return { seen, cli: async (argv, ms) => { seen.push({ argv, ms }); return answer; } };
};
const ok = { code: 0, stdout: JSON.stringify({ written: ["security-tests/a.e2e.ts"], updated: [], unchanged: [], edited: [], skipped: [], problems: [], notes: [] }), stderr: "" };

test("prism_lock is listed, closed and plain, with no argument for a credential, address or switch", async () => {
  const r = await handle({ jsonrpc: "2.0", id: 2, method: "tools/list" }, fake(ok));
  assert.ok(r.result.tools.some((t) => t.name === "prism_lock"));
  const [t] = LOCK_TOOLS;
  assert.equal(t.inputSchema.additionalProperties, false);
  assert.match(t.description, /Early/);
  assert.doesNotMatch(JSON.stringify(LOCK_TOOLS), /[–—]/);
  for (const p of Object.keys(t.inputSchema.properties)) assert.doesNotMatch(p, /cookie|token|password|header|credential|writes|allow|remote|shell|command|url|host/i);
});

test("prism_lock builds only a lock command line", async () => {
  const d = fake(ok);
  const all = await call({}, d);
  await call({ name: "invoice-read", list: true }, d);
  assert.deepEqual(d.seen[0].argv, ["lock", "--json"]);
  assert.deepEqual(d.seen[1].argv, ["lock", "invoice-read", "--list", "--json"]);
  assert.equal(all.isError, false);
  assert.match(all.text, /npx e2e run --config security-tests\/e2e\.config\.ts/);
});

test("prism_lock refuses unknown or malformed arguments before running anything", async () => {
  const d = fake(ok);
  for (const bad of [{ url: "http://x" }, { dir: "/" }, { PRISM_REQUEST_WRITES: "yes" }, { name: "../x" }, { name: "A B" }, { list: "yes" }]) {
    assert.equal((await call(bad, d)).isError, true, JSON.stringify(bad));
  }
  assert.equal(d.seen.length, 0);
});

test("prism_lock tells the agent which locks were kept because the person edited them", async () => {
  const kept = { code: 1, stdout: JSON.stringify({ written: [], updated: [], unchanged: [], edited: ["security-tests/a.e2e.ts"], skipped: [{ proof: "exploits/b.json", reason: "no list page" }], problems: [], notes: [] }), stderr: "" };
  const r = await call({}, fake(kept));
  assert.match(r.text, /Kept, because the person edited them/);
  assert.match(r.text, /Not made: exploits\/b.json: no list page/);
});

test("prism_lock reports a stopped or silent command plainly", async () => {
  assert.equal((await call({}, fake({ code: null, error: "stopped" }))).isError, true);
  const mute = await call({}, fake({ code: 1, stdout: "", stderr: "boom" }));
  assert.equal(mute.isError, true);
  assert.match(mute.text, /boom/);
});
