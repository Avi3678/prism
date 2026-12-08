import { TRAPS_TOOLS } from "./traps-tools.mjs";
import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { agentId, handle, LIMITS, runCli } from "./server.mjs";

const deps = (over = {}) => ({
  briefing: async () => "House rules (your team turned these on):\n- Every table a migration creates must enable row-level security.",
  check: async () => ({ outcome: "blocked", instructions: "Snare found 1 problem in your change. Fix it, then finish:\n1. a.sql: New table without row-level security." }),
  cli: async () => ({ code: 0, stdout: "", stderr: "" }),
  readReport: async () => null,
  ...over,
});
const call = (name, args, d) => handle({ jsonrpc: "2.0", id: 9, method: "tools/call", params: { name, arguments: args } }, d);

test("it introduces itself as an MCP server with tools", async () => {
  const r = await handle({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18" } }, deps());
  assert.equal(r.id, 1);
  assert.equal(r.result.serverInfo.name, "snare");
  assert.ok(r.result.capabilities.tools);
});

test("notifications get no answer", async () => {
  assert.equal(await handle({ jsonrpc: "2.0", method: "notifications/initialized" }, deps()), null);
});

test("it lists the two hosted tools and the local ones, each with a plain description", async () => {
  const r = await handle({ jsonrpc: "2.0", id: 2, method: "tools/list" }, deps());
  assert.deepEqual(r.result.tools.map((t) => t.name), ["snare_briefing", "snare_check", "snare_attack", "snare_rerun", "snare_doctor", "snare_findings", "snare_plan", "snare_run", "snare_recheck", "snare_map_change", "snare_suspect", "snare_loop_next", "snare_loop_record", "snare_request", "snare_prove", "snare_matrix", "snare_race", "snare_lock", ...TRAPS_TOOLS.map((t) => t.name), "snare_map", "snare_drill", "snare_protect_plan"]);
  for (const n of ["snare_traps_plan", "snare_traps_list", "snare_traps_verify"]) assert.ok(r.result.tools.some((t) => t.name === n), n); // and snare_traps_alerts once the alerts workstream lands
  const run = r.result.tools.find((t) => t.name === "snare_run");
  assert.deepEqual(run.inputSchema.required, ["request", "url", "plan_id", "max_model_calls"]);
  assert.doesNotMatch(r.result.tools.map((t) => t.description).join("\n"), /snare-deep-scan|Nuclei|ZAP|garak|k6|katana|Schemathesis|gitleaks|OSV|Trivy|Playwright|e2e/);
  for (const t of r.result.tools) assert.ok(t.description.length > 20 && t.inputSchema.type === "object");
});

test("the briefing tool returns the rules and past mistakes", async () => {
  const r = await handle({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "snare_briefing", arguments: {} } }, deps());
  assert.match(r.result.content[0].text, /row-level security/);
});

test("an empty briefing says there is nothing special", async () => {
  const r = await handle({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "snare_briefing", arguments: {} } }, deps({ briefing: async () => "" }));
  assert.match(r.result.content[0].text, /No house rules or past mistakes/);
});

test("a blocked check is an error result the agent must act on", async () => {
  const r = await handle({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "snare_check", arguments: {} } }, deps());
  assert.equal(r.result.isError, true);
  assert.match(r.result.content[0].text, /Fix it, then finish/);
});

test("a passed check says so, and an unreachable Snare never blocks", async () => {
  const ok = await handle({ jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "snare_check", arguments: {} } }, deps({ check: async () => ({ outcome: "passed", instructions: "" }) }));
  assert.equal(ok.result.isError, false);
  assert.match(ok.result.content[0].text, /passed/i);
  const down = await handle({ jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "snare_check", arguments: {} } }, deps({ check: async () => null }));
  assert.equal(down.result.isError, false);
  assert.match(down.result.content[0].text, /pull request/);
});

test("unknown tools and methods are errors", async () => {
  const t = await handle({ jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: "nope", arguments: {} } }, deps());
  assert.equal(t.error.code, -32602);
  const m = await handle({ jsonrpc: "2.0", id: 8, method: "resources/list" }, deps());
  assert.equal(m.error.code, -32601);
});

test("the agent name comes from SNARE_AGENT and must be one Snare knows", () => {
  assert.equal(agentId({ SNARE_AGENT: "cursor" }), "cursor");
  assert.equal(agentId({ SNARE_AGENT: "windsurf" }), "windsurf");
  assert.equal(agentId({ SNARE_AGENT: "rm -rf" }), "other-ai");
  assert.equal(agentId({}), "other-ai");
});

test("snare_attack runs the CLI with an argument list and says what the exit code means; a HOLD is a result, not a tool error", async () => {
  const calls = [];
  const d = deps({ cli: async (args, ms) => { calls.push([args, ms]); return { code: 1, stdout: "Snare verdict ... HOLD", stderr: "  Running the crawl" }; } });
  const r = await call("snare_attack", { url: "http://localhost:3000", lanes: "access,secrets", dry_run: true }, d);
  assert.deepEqual(calls[0][0], ["attack", "--url", "http://localhost:3000", "--lanes", "access,secrets", "--dry-run", "--no-attacker"]);
  assert.equal(calls[0][1], LIMITS.attackMs);
  assert.equal(r.result.isError, false);
  assert.match(r.result.content[0].text, /^snare exit code 1 \(HOLD\)\./);
  assert.match(r.result.content[0].text, /Snare verdict \.\.\. HOLD/);
  const two = await call("snare_attack", { url: "http://localhost:3000" }, deps({ cli: async () => ({ code: 2, stdout: "", stderr: "Snare could not reach" }) }));
  assert.equal(two.result.isError, true);
  assert.match(two.result.content[0].text, /could not start/);
});

test("bad input is refused before the CLI runs: no option-like url, no other scheme, no odd lanes, no odd id", async () => {
  const calls = [];
  const d = deps({ cli: async (args) => { calls.push(args); return { code: 0, stdout: "", stderr: "" }; } });
  for (const url of ["-x", "file:///etc/passwd", "http://user:pw@localhost:3000", 3000]) assert.equal((await call("snare_attack", { url }, d)).result.isError, true);
  assert.equal((await call("snare_attack", { url: "http://localhost:3000", lanes: "access;rm" }, d)).result.isError, true);
  assert.equal((await call("snare_rerun", { id: "f-zzzzzzz" }, d)).result.isError, true);
  assert.deepEqual(calls, []);
});

test("snare_rerun passes the id and the address, with the rerun meanings of the exit code", async () => {
  const calls = [];
  const d = deps({ cli: async (args) => { calls.push(args); return { code: 0, stdout: "f-1a2b3c4 no longer reproduces. Exit code 0.", stderr: "" }; } });
  const r = await call("snare_rerun", { id: "f-1a2b3c4", url: "http://localhost:3001" }, d);
  assert.deepEqual(calls[0], ["rerun", "f-1a2b3c4", "--url", "http://localhost:3001"]);
  assert.match(r.result.content[0].text, /^snare exit code 0 \(no longer reproduces\)\./);
});

test("snare_doctor asks for JSON, and a missing required check is a result, not a tool error", async () => {
  const calls = [];
  const d = deps({ cli: async (args) => { calls.push(args); return { code: 2, stdout: '{"ok":false,"code":2,"checks":[]}', stderr: "" }; } });
  const r = await call("snare_doctor", {}, d);
  assert.deepEqual(calls[0], ["doctor", "--json"]);
  assert.equal(r.result.isError, false);
  assert.match(r.result.content[0].text, /"ok":false/);
});

test("snare_findings reads the last report and lists the verdict and each finding with its rerun command", async () => {
  const none = await call("snare_findings", {}, deps());
  assert.match(none.result.content[0].text, /No report yet/);
  const report = JSON.stringify({ schemaVersion: "snare-report-1", target: "http://localhost:3000", where: "a1b2c3d",
    verdict: { overall: "HOLD", exitCode: 1, lines: [{ label: "Attackers blocked", state: "FAIL", reason: "Another account's data is readable." }] },
    findings: [{ id: "f-1a2b3c4", lane: "crawl", severity: "critical", title: "Another account's data is readable by account B: /api/invoices/4821",
      target: "GET /api/invoices/4821", confirmed: "replayed", rerun: "snare rerun f-1a2b3c4" }] });
  const r = await call("snare_findings", {}, deps({ readReport: async () => report }));
  const t = r.result.content[0].text;
  assert.match(t, /^Verdict HOLD \(exit code 1\) for http:\/\/localhost:3000 at a1b2c3d\./);
  assert.match(t, /Attackers blocked: FAIL\. Another account's data is readable\./);
  assert.match(t, /f-1a2b3c4 crawl critical \(replayed\): .* \| GET \/api\/invoices\/4821 \| rerun: snare rerun f-1a2b3c4/);
  const other = await call("snare_findings", {}, deps({ readReport: async () => '{"hello":1}' }));
  assert.equal(other.result.isError, true);
});

test("runCli runs the CLI as a separate program, keeps only the end of long output, and stops it at the time limit", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "snare-mcp-"));
  const loud = path.join(dir, "loud.mjs");
  writeFileSync(loud, `process.stdout.write("x".repeat(${LIMITS.outputChars * 3}) + "END"); process.exitCode = 3;\n`); // exitCode, not exit(): a pipe must drain
  const r = await runCli(["attack"], { cwd: dir, env: { ...process.env, SNARE_CLI: loud }, timeoutMs: 20_000 });
  assert.equal(r.code, 3);
  assert.ok(r.stdout.endsWith("END") && r.stdout.length <= LIMITS.outputChars * 2);
  const slow = path.join(dir, "slow.mjs");
  writeFileSync(slow, "setTimeout(() => {}, 60_000);\n");
  const s = await runCli(["attack"], { cwd: dir, env: { ...process.env, SNARE_CLI: slow }, timeoutMs: 300 });
  assert.notEqual(s.code, 0);
});

test("snare_attack passes changed_since as an argument, and refuses a ref that could read as an option or a range", async () => {
  const calls = [];
  const d = deps({ cli: async (args) => { calls.push(args); return { code: 0, stdout: "", stderr: "" }; } });
  const ok = await call("snare_attack", { url: "http://localhost:3000", changed_since: "origin/main", dry_run: true }, d);
  assert.equal(ok.result.isError, false);
  assert.deepEqual(calls[0], ["attack", "--url", "http://localhost:3000", "--changed-since", "origin/main", "--dry-run", "--no-attacker"]);
  for (const bad of ["-p", "--output=x", "main..evil", "a b", "", "main;rm", "x".repeat(101), 5]) {
    const r = await call("snare_attack", { url: "http://localhost:3000", changed_since: bad }, d);
    assert.equal(r.result.isError, true, String(bad));
    assert.match(r.result.content[0].text, /changed_since must be a branch, tag or commit/);
  }
  assert.equal(calls.length, 1);
  const t = (await handle({ jsonrpc: "2.0", id: 2, method: "tools/list" }, deps())).result.tools.find((x) => x.name === "snare_attack");
  assert.ok(t.inputSchema.properties.changed_since);
});

const PLAN = "SNARE 0.2.0  http://localhost:3000  model: none\nPlan for \"x\"\n  ON   surface   0 calls\nEstimate: 0 Snare model calls.\nPlan id: 7c1e9a04. Run it: snare check \"x\" (or snare check --yes in an agent).\n";
const planned = () => {
  const calls = [];
  const d = deps({ cli: async (args) => { calls.push(args); return { code: 0, stdout: args.includes("--plan") ? PLAN : "Snare verdict CLEAR", stderr: "" }; } });
  return { calls, d };
};

test("snare_plan runs snare check --plan, sends nothing, and returns the plan text with its plan id", async () => {
  const { calls, d } = planned();
  const r = await call("snare_plan", { request: "can another customer read my invoices", url: "http://localhost:3000", since: "main" }, d);
  assert.deepEqual(calls[0], ["check", "can another customer read my invoices", "--url", "http://localhost:3000", "--plan", "--since", "main", "--no-attacker"]);
  assert.equal(r.result.isError, false);
  assert.match(r.result.content[0].text, /Plan id: 7c1e9a04/);
  assert.match(r.result.content[0].text, /plan_id: 7c1e9a04/);
  assert.match(r.result.content[0].text, /max_model_calls/);
});

test("snare_run needs a stated budget, a plan id from snare_plan for the same request, and passes --yes only with that plan id", async () => {
  const { calls, d } = planned();
  const args = { request: "x", url: "http://localhost:3000", plan_id: "7c1e9a04", max_model_calls: 0 };
  const noBudget = await call("snare_run", { request: "x", url: "http://localhost:3000", plan_id: "7c1e9a04" }, d);
  assert.equal(noBudget.result.isError, true);
  assert.equal(noBudget.result.content[0].text, "max_model_calls is required: 0 runs keyless lanes only");
  const unknown = await call("snare_run", args, d); // no snare_plan yet
  assert.equal(unknown.result.isError, true);
  assert.match(unknown.result.content[0].text, /call snare_plan first/);
  assert.equal(calls.length, 0);
  await call("snare_plan", { request: "x", url: "http://localhost:3000" }, d);
  calls.length = 0;
  const other = await call("snare_run", { ...args, request: "something wider" }, d); // a different request than the plan the person saw
  assert.equal(other.result.isError, true);
  assert.match(other.result.content[0].text, /does not match/);
  assert.equal(calls.length, 0);
  const ok = await call("snare_run", { ...args, since: undefined }, d);
  assert.deepEqual(calls[0], ["check", "x", "--url", "http://localhost:3000", "--yes", "--plan-id", "7c1e9a04", "--max-model-calls", "0", "--no-attacker"]);
  assert.equal(ok.result.isError, false);
  assert.match(ok.result.content[0].text, /^snare exit code 0 \(CLEAR\)\./);
  for (const a of calls) for (const bad of ["--allow-remote", "--deep", "--swarm", "--approve"]) assert.ok(!a.includes(bad), bad);
  for (const a of calls) assert.ok(a.includes("--no-attacker"), "an agent never starts the AI attacker, which spends the person's money");
});

test("snare_run refuses a bad budget, plan id, request or since before anything runs, and a stale plan says to plan again", async () => {
  const { calls, d } = planned();
  await call("snare_plan", { request: "x", url: "http://localhost:3000" }, d);
  calls.length = 0;
  const base = { request: "x", url: "http://localhost:3000", plan_id: "7c1e9a04", max_model_calls: 5 };
  for (const bad of [-1, 201, 1.5, "5", null, NaN]) assert.equal((await call("snare_run", { ...base, max_model_calls: bad }, d)).result.isError, true, String(bad));
  for (const plan_id of ["7C1E9A04", "7c1e9a0", "-x", "7c1e9a04; rm", 5]) assert.equal((await call("snare_run", { ...base, plan_id }, d)).result.isError, true, String(plan_id));
  for (const request of ["-x", "y".repeat(301), 5]) assert.equal((await call("snare_run", { ...base, request }, d)).result.isError, true, String(request));
  assert.equal((await call("snare_run", { ...base, since: "-p" }, d)).result.isError, true);
  assert.equal((await call("snare_run", { ...base, url: "file:///etc/passwd" }, d)).result.isError, true);
  assert.deepEqual(calls, []);
  const stale = deps({ cli: async (a) => (a.includes("--plan") ? { code: 0, stdout: PLAN, stderr: "" } : { code: 2, stdout: "", stderr: "The plan changed since it was shown (it is now 11111111, you passed 7c1e9a04). Nothing was sent." }) });
  await call("snare_plan", { request: "x", url: "http://localhost:3000" }, stale);
  const r = await call("snare_run", base, stale);
  assert.equal(r.result.isError, true);
  assert.match(r.result.content[0].text, /the plan changed; call snare_plan again/);
});

test("snare_plan refuses an option-like request, an over-long one and a bad address, and a run with an exit code 1 is a HOLD result", async () => {
  const { calls, d } = planned();
  for (const request of ["-x", "z".repeat(301), 5]) assert.equal((await call("snare_plan", { request, url: "http://localhost:3000" }, d)).result.isError, true);
  assert.equal((await call("snare_plan", { request: "x", url: "-x" }, d)).result.isError, true);
  assert.equal((await call("snare_plan", { request: "x", url: "http://localhost:3000", since: "a..b" }, d)).result.isError, true);
  assert.deepEqual(calls, []);
  await call("snare_plan", { request: "x", url: "http://localhost:3000" }, d);
  const hold = deps({ plans: d.plans, cli: async () => ({ code: 1, stdout: "Snare HOLD", stderr: "" }) });
  const r = await call("snare_run", { request: "x", url: "http://localhost:3000", plan_id: "7c1e9a04", max_model_calls: 0 }, hold);
  assert.equal(r.result.isError, false);
  assert.match(r.result.content[0].text, /^snare exit code 1 \(HOLD\)\./);
});

test("snare_recheck runs snare recheck with no model calls, passes an address only when given, and never --allow-remote", async () => {
  const calls = [];
  const d = deps({ cli: async (args, ms) => { calls.push([args, ms]); return { code: 0, stdout: "f-3c9e1a2 no longer reproduces\nConverged after 2 rounds.", stderr: "" }; } });
  const r = await call("snare_recheck", {}, d);
  assert.deepEqual(calls[0][0], ["recheck", "--yes", "--max-model-calls", "0"]);
  assert.equal(calls[0][1], LIMITS.attackMs);
  assert.match(r.result.content[0].text, /^snare exit code 0 \(CLEAR\)\./);
  await call("snare_recheck", { url: "http://localhost:3001" }, d);
  assert.deepEqual(calls[1][0], ["recheck", "--yes", "--max-model-calls", "0", "--url", "http://localhost:3001"]);
  assert.equal((await call("snare_recheck", { url: "-x" }, d)).result.isError, true);
  assert.equal(calls.length, 2);
});
