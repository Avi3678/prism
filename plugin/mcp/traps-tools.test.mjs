import test from "node:test";
import assert from "node:assert/strict";
import { TRAPS_TOOLS, trapsCall } from "./traps-tools.mjs";

const fakeCli = (stdout = "{}", code = 0) => {
  const calls = [];
  return { calls, cli: async (argv, ms) => { calls.push({ argv, ms }); return { code, stdout, stderr: "" }; } };
};

test("three tools, each with a closed schema", () => {
  assert.deepEqual(TRAPS_TOOLS.map((t) => t.name), ["prism_traps_plan", "prism_traps_list", "prism_traps_verify"]);
  for (const t of TRAPS_TOOLS) assert.equal(t.inputSchema.additionalProperties, false);
});

test("plan and list build the engine command and return its answer", async () => {
  const d = fakeCli('{"app":"notes","version":1,"traps":[]}');
  await trapsCall("prism_traps_plan", { check: true }, d);
  assert.deepEqual(d.calls[0].argv, ["traps", "plan", "--check"]);
  const r = await trapsCall("prism_traps_list", {}, d);
  assert.deepEqual(d.calls[1].argv, ["traps", "list", "--json"]);
  assert.match(r.content[0].text, /"app": "notes"/);
});

test("verify takes only an address on this machine", async () => {
  const d = fakeCli("PASS  route-env-bak\n");
  const ok = await trapsCall("prism_traps_verify", { url: "http://localhost:3000", no_attack: true }, d);
  assert.equal(ok.isError, false);
  assert.deepEqual(d.calls[0].argv, ["traps", "verify", "--url", "http://localhost:3000", "--no-attack"]);
  for (const url of ["https://staging.example.com", "http://127.999.1.1:3000", "http://10.0.0.2:3000", "http://localhost.evil.com", "file:///etc/passwd"]) {
    const r = await trapsCall("prism_traps_verify", { url }, d);
    assert.equal(r.isError, true, url);
  }
  assert.equal(d.calls.length, 1);
});

test("unknown arguments are refused", async () => {
  const d = fakeCli();
  const r = await trapsCall("prism_traps_list", { secret: "x" }, d);
  assert.equal(r.isError, true);
  assert.equal(d.calls.length, 0);
});

test("list output that is not JSON is an error; check false and a non-boolean check", async () => {
  const bad = fakeCli("not json", 2);
  const r = await trapsCall("prism_traps_list", {}, bad);
  assert.equal(r.isError, true);
  assert.match(r.content[0].text, /exit code 2/);
  const d = fakeCli("ok");
  await trapsCall("prism_traps_plan", { check: false }, d);
  assert.deepEqual(d.calls[0].argv, ["traps", "plan"]);
  const n = await trapsCall("prism_traps_plan", { check: "yes" }, d);
  assert.equal(n.isError, true);
  assert.equal(d.calls.length, 1);
});

test("the verify tool tells the agent to hold only the events token, never the secret", () => {
  const d = TRAPS_TOOLS.find((t) => t.name === "prism_traps_verify").description;
  assert.match(d, /PRISM_TRAPS_EVENTS_TOKEN/);
  assert.match(d, /never the secret/);
});
