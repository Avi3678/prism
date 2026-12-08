import assert from "node:assert/strict";
import { test } from "node:test";
import { originProblem as cliOrigin } from "../cli/protect.mjs";
import { KINDS, PROTECT_TOOLS, originProblem, protectArgv, protectCall } from "./protect-tools.mjs";
import { handle } from "./server.mjs";

const fake = (out = { code: 0, stdout: "{}", stderr: "" }) => {
  const calls = [];
  return { calls, deps: { cli: async (argv, ms) => { calls.push([argv, ms]); return out; } } };
};

test("the three tools and their exact schemas", () => {
  assert.deepEqual(PROTECT_TOOLS.map((t) => t.name), ["snare_map", "snare_drill", "snare_protect_plan"]);
  assert.deepEqual(PROTECT_TOOLS[0].inputSchema, { type: "object", additionalProperties: false, properties: {} });
  assert.deepEqual(PROTECT_TOOLS[1].inputSchema.properties.keep.type, "boolean");
  assert.deepEqual(Object.keys(PROTECT_TOOLS[2].inputSchema.properties), ["origin", "add", "near"]);
  assert.deepEqual(PROTECT_TOOLS[2].inputSchema.properties.add.items.enum, KINDS);
  assert.match(PROTECT_TOOLS[2].description, /^Writes files: ask the person first and call this only after they say yes/);
  for (const t of PROTECT_TOOLS) assert.doesNotMatch(t.description, /\b(safe|secure|guaranteed)\b|100%|snare-deep-scan/i);
});

test("argv: map is read-only JSON, drill never has --sinks, protect plans without drilling", () => {
  assert.deepEqual(protectArgv("snare_map", {}).argv, ["map", "--json"]);
  assert.deepEqual(protectArgv("snare_drill", {}).argv, ["drill"]);
  assert.deepEqual(protectArgv("snare_drill", { keep: true }).argv, ["drill", "--keep"]);
  assert.match(protectArgv("snare_drill", { sinks: true }).error, /not an argument/);
  assert.deepEqual(protectArgv("snare_protect_plan", { origin: "https://app.example.com", add: ["ci_canary", "decoy_admin"], near: "billing" }).argv,
    ["protect", "--yes", "--no-drill", "--origin", "https://app.example.com", "--add", "ci_canary,decoy_admin", "--near", "billing"]);
  for (const args of [{}, { keep: true }, { origin: "https://app.example.com" }]) {
    for (const name of ["snare_map", "snare_drill", "snare_protect_plan"]) {
      const a = protectArgv(name, args).argv ?? [];
      assert.ok(!a.some((x) => /--sinks|--deep|--allow-remote|--url|--install/.test(x)), `${name} ${a.join(" ")}`);
    }
  }
});

test("a bad origin, kind or near is refused and nothing runs", async () => {
  for (const args of [{ origin: "http://x" }, { origin: "https://127.0.0.1" }, { add: ["honeypot"] }, { add: [] }, { near: "$(id)" }, { url: "http://localhost:3000" }]) {
    const { calls, deps } = fake();
    const r = await protectCall("snare_protect_plan", args, deps);
    assert.equal(r.isError, true, JSON.stringify(args));
    assert.deepEqual(calls, []);
  }
});

test("the origin rule is the same in the CLI and the MCP tool", () => {
  for (const url of ["https://app.example.com", "https://app.example.com/", "http://app.example.com", "https://127.0.0.1", "https://localhost", "https://[::1]",
    "https://a.example.com/x", "https://u:p@a.example.com", "https://a.example.com:8443", "https://a.example.com:443", "https://a.example.com?x"]) {
    assert.equal(originProblem(url), cliOrigin(url), url);
  }
});

test("calls return the CLI's output; map parses JSON", async () => {
  const m = fake({ code: 0, stdout: '{"schema":"snare-map-1"}', stderr: "" });
  const r = await protectCall("snare_map", {}, m.deps);
  assert.match(r.content[0].text, /"schema": "snare-map-1"/);
  const d = fake({ code: 2, stdout: "", stderr: "FAIL  route-env-bak" });
  const r2 = await protectCall("snare_drill", {}, d.deps);
  assert.match(r2.content[0].text, /FAIL {2}route-env-bak\nExit code 2\./);
  assert.equal(r2.isError, false);
});

test("the server lists the three tools and routes calls to them", async () => {
  const calls = [];
  const deps = { cli: async (argv) => { calls.push(argv); return { code: 0, stdout: "{}", stderr: "" }; }, cwd: process.cwd(), env: {} };
  const list = await handle({ jsonrpc: "2.0", id: 1, method: "tools/list" }, deps);
  for (const n of ["snare_map", "snare_drill", "snare_protect_plan"]) assert.ok(list.result.tools.some((t) => t.name === n), n);
  await handle({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "snare_drill", arguments: {} } }, deps);
  assert.deepEqual(calls, [["drill"]]);
});
