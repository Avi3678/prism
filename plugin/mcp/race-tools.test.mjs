import assert from "node:assert/strict";
import { test } from "node:test";
import { RACE_TOOLS } from "./race-tools.mjs";
import { handle } from "./server.mjs";

const call = async (args, deps) => {
  const r = await handle({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "prism_race", arguments: args } }, deps);
  return { isError: r.result.isError, text: r.result.content[0].text };
};
const fake = (answer) => { const seen = []; return { seen, cli: async (argv, ms) => { seen.push({ argv, ms }); return answer; } }; };

test("prism_race is listed, closed, early and plain, with only a name and an address to choose", () => {
  const t = RACE_TOOLS[0];
  assert.equal(t.inputSchema.additionalProperties, false);
  assert.match(t.description, /^Early/);
  assert.doesNotMatch(JSON.stringify(RACE_TOOLS), /[–—]/);
  assert.doesNotMatch(JSON.stringify(RACE_TOOLS), /\b(safe|secure|guaranteed)\b/i);
  assert.deepEqual(Object.keys(t.inputSchema.properties).sort(), ["name", "url"]);
});

test("it is listed by the server", async () => {
  const r = await handle({ jsonrpc: "2.0", id: 2, method: "tools/list" }, fake({}));
  assert.ok(r.result.tools.some((t) => t.name === "prism_race"));
});

test("it runs only prism race --json with an optional rule name, refusing anything else", async () => {
  const d = fake({ code: 1, stdout: JSON.stringify({ races: [{ name: "coupon-once", rule: "r", verdict: "proven", evidence: {} }] }), stderr: "" });
  const ok = await call({ name: "coupon-once", url: "http://localhost:3000" }, d);
  assert.deepEqual(d.seen[0].argv, ["race", "--json", "coupon-once", "--url", "http://localhost:3000"]);
  assert.match(ok.text, /^PROVEN/);
  for (const bad of [{ writes: "yes" }, { concurrency: 500 }, { path: "/x" }, { method: "POST" }, { as: "admin" }, { name: "--url" }, { name: "../x" }, { name: "A B" }, { url: "file:///etc/passwd" }]) {
    assert.equal((await call(bad, d)).isError, true, JSON.stringify(bad));
  }
  assert.equal(d.seen.length, 1);
});

test("a refused run says nothing was sent, not-checked is never a pass, an unreadable answer is an error", async () => {
  const refused = await call({}, fake({ code: 2, stdout: JSON.stringify({ sent: false, reason: "Writes are off." }), stderr: "" }));
  assert.equal(refused.isError, true);
  assert.match(refused.text, /Nothing was sent/);
  const open = await call({}, fake({ code: 3, stdout: JSON.stringify({ races: [{ name: "a", verdict: "not_checked" }] }), stderr: "" }));
  assert.match(open.text, /^NOT CHECKED/);
  assert.doesNotMatch(open.text, /^Held/);
  const held = await call({}, fake({ code: 0, stdout: JSON.stringify({ races: [{ name: "a", verdict: "held" }] }), stderr: "" }));
  assert.match(held.text, /^Held/);
  assert.equal((await call({}, fake({ code: 3, stdout: "oops", stderr: "" }))).isError, true);
});
