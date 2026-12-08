import assert from "node:assert/strict";
import { test } from "node:test";
import { MATRIX_TOOLS } from "./matrix-tools.mjs";
import { handle } from "./server.mjs";

const call = async (args, deps) => {
  const r = await handle({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "snare_matrix", arguments: args } }, deps);
  return { isError: r.result.isError, text: r.result.content[0].text };
};
const fake = (answer) => { const seen = []; return { seen, cli: async (argv, ms) => { seen.push({ argv, ms }); return answer; } }; };

test("snare_matrix is listed, closed, early and plain", () => {
  const t = MATRIX_TOOLS[0];
  assert.equal(t.inputSchema.additionalProperties, false);
  assert.match(t.description, /^Early/);
  assert.doesNotMatch(JSON.stringify(MATRIX_TOOLS), /[–—]/);
  for (const p of Object.keys(t.inputSchema.properties)) assert.doesNotMatch(p, /role|cookie|token|password|header|writes|allow|shell|command/i);
});

test("it runs only snare matrix --json, refuses unknown arguments and bad addresses", async () => {
  const d = fake({ code: 0, stdout: JSON.stringify({ matrix: { routes: [] }, proven: [{ id: "f-1" }], suspects: [] }), stderr: "" });
  const ok = await call({ url: "http://localhost:3000" }, d);
  assert.deepEqual(d.seen[0].argv, ["matrix", "--json", "--url", "http://localhost:3000"]);
  assert.match(ok.text, /^PROVEN/);
  assert.equal((await call({ writes: "yes" }, d)).isError, true);
  assert.equal((await call({ url: "file:///etc/passwd" }, d)).isError, true);
  assert.equal(d.seen.length, 1);
});

test("a refused run says nothing was sent and an unreadable answer is an error, never a pass", async () => {
  const refused = await call({}, fake({ code: 2, stdout: JSON.stringify({ sent: false, reason: "Not on this machine." }), stderr: "" }));
  assert.equal(refused.isError, true);
  assert.match(refused.text, /Nothing was sent/);
  assert.equal((await call({}, fake({ code: 3, stdout: "oops", stderr: "" }))).isError, true);
});
