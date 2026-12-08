import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { areaOf, buildMap, readMap, readWorkflow, runMap, summarize, writeMap } from "./map.mjs";

const WORKFLOW = `name: ci
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    env:
      NODE_ENV: test
      DEPLOY_URL: \${{ secrets.DEPLOY_URL }}
    steps:
      - run: npm test
        env:
          NPM_TOKEN: \${{ secrets.NPM_TOKEN }}
`;

export function fixtureRepo() {
  const dir = mkdtempSync(path.join(tmpdir(), "snare-map-"));
  const put = (rel, text) => { mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true }); writeFileSync(path.join(dir, rel), text); };
  put(".env", "SECRET=snare-test-value-123\n");
  put(".env.example", "SECRET=\n");
  put("deploy/server.pem", "not a key\n");
  put("config.json", "{}\n");
  put(".github/workflows/ci.yml", WORKFLOW);
  put(".mcp.json", JSON.stringify({ mcpServers: { github: { command: "x", env: { TOKEN: "snare-test-value-123" } }, notes: { url: "http://x" } } }));
  put("AGENTS.md", "# agents\n");
  put("server.js", "app.get('/api/invoices/:id', h)\n");
  execFileSync("git", ["init", "-q"], { cwd: dir });
  execFileSync("git", ["add", "-A"], { cwd: dir });
  return dir;
}

const ROUTES = [
  { method: "GET", path: "/api/invoices/:id", file: "server.js", line: 1 },
  { method: "GET", path: "/api/admin/users", file: "server.js", line: 2 },
  { method: "GET", path: "/api/internal/debug-info", file: "server.js", line: 3 },
  { method: "GET", path: "/api/invoices/export.csv", file: "server.js", line: 4 },
  { method: "POST", path: "/api/login", file: "server.js", line: 5 },
];
const inventory = async () => ({ routes: ROUTES });

test("areas are classified by route segment", () => {
  assert.deepEqual(areaOf("/api/admin/users"), ["admin"]);
  assert.deepEqual(areaOf("/ops-console"), ["admin"]);
  assert.deepEqual(areaOf("/api/internal/debug-info"), ["internal"]);
  assert.deepEqual(areaOf("/api/invoices/export.csv"), ["exports"]);
  assert.deepEqual(areaOf("/api/invoices/:id"), []);
});

test("the map lists areas, file names, workflows and agent config, never a value", async () => {
  const dir = fixtureRepo();
  const map = await buildMap(dir, { inventory, detect: async () => ({ hint: { name: "Express" }, found: [] }) });
  assert.equal(map.schema, "snare-map-1");
  assert.equal(map.framework, "Express");
  assert.deepEqual(map.areas.admin, ["/api/admin/users"]);
  assert.deepEqual(map.areas.internal, ["/api/internal/debug-info"]);
  assert.deepEqual(map.areas.exports, ["/api/invoices/export.csv"]);
  assert.deepEqual(map.areas.sign_in, { method: "POST", path: "/api/login" });
  assert.deepEqual(map.files.env, [".env"]);
  assert.deepEqual(map.files.keys, ["deploy/server.pem"]);
  assert.deepEqual(map.files.config, ["config.json"]);
  assert.equal(map.ci.length, 1);
  assert.deepEqual(map.ci[0], { file: ".github/workflows/ci.yml", triggers: ["push", "pull_request"], env_names: ["NODE_ENV", "DEPLOY_URL", "NPM_TOKEN"], secret_names: ["DEPLOY_URL", "NPM_TOKEN"] });
  assert.deepEqual(map.agents, [{ file: ".mcp.json", servers: ["github", "notes"] }, { file: "AGENTS.md", servers: [] }]);
  assert.equal(map.running, null);
  assert.doesNotMatch(JSON.stringify(map), /snare-test-value-123/);
});

test("workflow triggers in list and scalar form", () => {
  assert.deepEqual(readWorkflow("on: [push, pull_request_target]\n").triggers, ["push", "pull_request_target"]);
  assert.deepEqual(readWorkflow("on: workflow_run\n").triggers, ["workflow_run"]);
});

test("one running app on loopback is recorded", async () => {
  const dir = fixtureRepo();
  const map = await buildMap(dir, { inventory, detect: async () => ({ hint: null, found: [{ port: 3000, url: "http://localhost:3000" }] }) });
  assert.equal(map.running, "http://localhost:3000");
});

test("snare map writes .snare/map.json with its ignore rule and prints a summary or JSON", async () => {
  const dir = fixtureRepo();
  const r = await runMap([], { dir, inventory, detect: async () => ({ found: [] }) });
  assert.equal(r.code, 0);
  assert.match(r.text, /^5 routes; admin: 1; internal: 1; exports: 1; 1 workflow; 2 agent configs/);
  assert.equal(readFileSync(path.join(dir, ".snare", ".gitignore"), "utf8"), "*\n");
  assert.equal(readMap(dir).routes.length, 5);
  const j = await runMap(["--json"], { dir, inventory });
  assert.equal(JSON.parse(j.text).schema, "snare-map-1");
  assert.equal((await runMap(["--bogus"], { dir, inventory })).code, 2);
});

test("writeMap refuses a .snare link", async () => {
  const dir = fixtureRepo();
  const other = mkdtempSync(path.join(tmpdir(), "snare-map-other-"));
  const { symlinkSync } = await import("node:fs");
  symlinkSync(other, path.join(dir, ".snare"));
  assert.throws(() => writeMap(dir, { schema: "snare-map-1" }), /not a plain folder/);
  assert.match(summarize({ routes: [], areas: { admin: [], internal: [], exports: [], sign_in: null }, files: { env: [], keys: [] }, ci: [], agents: [], running: null }), /^0 routes/);
});
