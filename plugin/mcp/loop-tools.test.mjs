import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fakeHarden, fakeVerify } from "../loop/fakes.mjs";
import { LOOP_TOOLS } from "./loop-tools.mjs";
import { handle } from "./server.mjs";

const mkdeps = () => ({ loopDir: mkdtempSync(path.join(tmpdir(), "loopmcp-")), loopOver: { verify: fakeVerify(), harden: fakeHarden() }, cli: async () => ({ code: 0 }), readReport: async () => null });
const call = async (name, args, d) => {
  const r = await handle({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } }, d);
  return { isError: r.result.isError, body: JSON.parse(r.result.content[0].text) };
};

test("the two loop tools are listed with plain descriptions and closed schemas", async () => {
  const r = await handle({ jsonrpc: "2.0", id: 2, method: "tools/list" }, mkdeps());
  const names = r.result.tools.map((t) => t.name);
  assert.ok(names.includes("prism_loop_next") && names.includes("prism_loop_record"));
  for (const t of LOOP_TOOLS) assert.ok(t.description.length > 40 && t.inputSchema.additionalProperties === false);
  assert.doesNotMatch(JSON.stringify(LOOP_TOOLS), /[–—]/);
});

test("prism_loop_next starts a loop, and prism_loop_record walks it to the end", async () => {
  const d = mkdeps();
  let r = await call("prism_loop_next", {}, d);
  assert.equal(r.isError, true);
  r = await call("prism_loop_next", { start: { test_command: "npm test" } }, d);
  assert.equal(r.body.phase, "simulate");
  assert.ok(r.body.nextSteps.length > 1);
  r = await call("prism_loop_next", { start: { test_command: "npm test" } }, d); // already running: just the state
  assert.equal(r.body.phase, "simulate");
  r = await call("prism_loop_record", { step: "simulate", payload: { attack: { ran: true, findings: [{ id: "f-1", status: "proven", title: "t" }] } }, rev: r.body.rev }, d);
  assert.equal(r.body.phase, "fix_and_harden");
  r = await call("prism_loop_record", { step: "fix_and_harden", payload: { fixed: ["f-1"] } }, d);
  r = await call("prism_loop_record", { step: "verify", payload: { attack: { ran: true, findings: [] } } }, d);
  assert.equal(r.body.stop.rule, "converged");
  assert.match(r.body.result.disclaimer, /never says your app is secure/);
});

test("it validates input in the same style as the other tools", async () => {
  const d = mkdeps();
  for (const [args, want] of [
    [{ start: { max_rounds: 11 } }, /max_rounds/], [{ start: { max_rounds: "5" } }, /max_rounds/], [{ start: { test_command: 5 } }, /test_command/],
    [{ start: { canaries: ["ok", "has space"] } }, /canaries/], [{ start: { nope: 1 } }, /does not know|fields/], [{ start: [] }, /object/],
  ]) {
    const r = await call("prism_loop_next", args, d);
    assert.equal(r.isError, true);
    assert.match(r.body.error, want);
  }
  for (const [args, want] of [[{ step: "bogus" }, /step must/], [{ step: "simulate", payload: [] }, /payload/], [{ step: "simulate", rev: -1 }, /rev/],
    [{ step: "simulate", payload: { x: "a".repeat(200_000) } }, /too large/]]) {
    const r = await call("prism_loop_record", args, d);
    assert.equal(r.isError, true);
    assert.match(r.body.error, want);
  }
  const bad = await call("prism_loop_next", { start: { test_command: "npm test; rm -rf x" } }, d);
  assert.equal(bad.isError, true);
  assert.match(bad.body.error, /plain words/);
});

test("the stop step ends the loop and says it was the person's", async () => {
  const d = mkdeps();
  await call("prism_loop_next", { start: { test_command: "npm test" } }, d);
  const r = await call("prism_loop_record", { step: "stop", payload: { reason: "enough" } }, d);
  assert.equal(r.body.stop.rule, "stopped_by_you");
});
