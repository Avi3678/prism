import assert from "node:assert/strict";
import { test } from "node:test";
import { entropy, itemId, looksLikeToken, staticWeakPoints } from "./weak.mjs";

const EMPTY = { routes: [], areas: { admin: [], internal: [], exports: [], sign_in: null }, files: { env: [], config: [], keys: [] }, ci: [], agents: [] };
const mapWith = (more) => ({ ...EMPTY, ...more });
const reader = (files) => (rel) => files[rel] ?? null;
const checks = (items) => items.map((i) => i.check);
const run = (map, files = {}) => staticWeakPoints("/nowhere", map, { read: reader(files) });

test("tracked env and key files: positive and negative", () => {
  const items = run(mapWith({ files: { env: [".env"], config: [], keys: ["id_rsa"] } }));
  assert.deepEqual(checks(items), ["tracked-env-file", "tracked-env-file"]);
  assert.equal(items[0].where, ".env");
  assert.equal(items[0].status, "open");
  assert.equal(items[0].id, itemId("tracked-env-file", ".env"));
  assert.match(items[0].id, /^weak-tracked-env-file-[0-9a-f]{8}$/);
  assert.deepEqual(run(EMPTY), []);
});

const SAFE_HEADER = "permissions:\n  contents: read\n";

test("pull_request_target that checks out the head ref: positive and negative", () => {
  const bad = `on: pull_request_target\n${SAFE_HEADER}jobs:\n  t:\n    steps:\n      - uses: actions/checkout@abc\n        with:\n          ref: \${{ github.event.pull_request.head.sha }}\n`;
  const items = run(mapWith({ ci: [{ file: ".github/workflows/a.yml", triggers: ["pull_request_target"] }] }), { ".github/workflows/a.yml": bad });
  assert.deepEqual(checks(items), ["workflow-prt-head-checkout"]);
  assert.equal(items[0].where, ".github/workflows/a.yml:9");
  const ok = bad.replace("pull_request_target", "pull_request");
  assert.deepEqual(run(mapWith({ ci: [{ file: ".github/workflows/a.yml", triggers: ["pull_request"] }] }), { ".github/workflows/a.yml": ok }), []);
});

test("script injection in a run step: positive and negative", () => {
  const bad = `on: pull_request\n${SAFE_HEADER}jobs:\n  t:\n    steps:\n      - run: |\n          echo "\${{ github.event.pull_request.title }}"\n`;
  const items = run(mapWith({ ci: [{ file: "w.yml", triggers: ["pull_request"] }] }), { "w.yml": bad });
  assert.deepEqual(checks(items), ["workflow-script-injection"]);
  assert.equal(items[0].where, "w.yml:8");
  const ok = `on: pull_request\n${SAFE_HEADER}jobs:\n  t:\n    steps:\n      - env:\n          TITLE: \${{ github.event.pull_request.title }}\n        run: echo "$TITLE"\n`;
  assert.deepEqual(run(mapWith({ ci: [{ file: "w.yml", triggers: ["pull_request"] }] }), { "w.yml": ok }), []);
});

test("a workflow with no permissions block: positive and negative", () => {
  const items = run(mapWith({ ci: [{ file: "w.yml", triggers: ["push"] }] }), { "w.yml": "on: push\njobs:\n  t:\n    steps:\n      - run: npm test\n" });
  assert.deepEqual(checks(items), ["workflow-no-permissions"]);
  assert.deepEqual(run(mapWith({ ci: [{ file: "w.yml", triggers: ["push"] }] }), { "w.yml": `on: push\n${SAFE_HEADER}` }), []);
});

test("a literal token in agent config: positive, negative, and the value is never copied", () => {
  const value = "q8Zr2LmX7vNp4Kd9Tw3Hs6Yb1Fc5Gj0A";
  const items = run(mapWith({ agents: [{ file: ".mcp.json", servers: ["x"] }] }), { ".mcp.json": `{\n  "mcpServers": {\n    "x": { "env": { "TOKEN": "${value}" } }\n  }\n}\n` });
  assert.deepEqual(checks(items), ["agent-config-literal-token"]);
  assert.equal(items[0].where, ".mcp.json:3");
  assert.doesNotMatch(JSON.stringify(items), new RegExp(value));
  const ok = `{"mcpServers": {"x": {"env": {"TOKEN": "\${{ secrets.X }}", "OTHER": "\${env:GITHUB_TOKEN_FOR_THE_SERVER}", "NAME": "short", "URL": "https://api.example.com/v1/abcdefghijklmnop"}}}}`;
  assert.deepEqual(run(mapWith({ agents: [{ file: ".mcp.json", servers: ["x"] }] }), { ".mcp.json": ok }), []);
  assert.deepEqual(run(mapWith({ agents: [{ file: "AGENTS.md", servers: [] }] }), { "AGENTS.md": `"${value}"` }), [], "markdown is not read for tokens");
});

test("the entropy rule ignores templates and short or plain words", () => {
  assert.equal(looksLikeToken("${{ secrets.X }}"), false);
  assert.equal(looksLikeToken("short"), false);
  assert.equal(looksLikeToken("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), false);
  assert.equal(looksLikeToken("q8Zr2LmX7vNp4Kd9Tw3Hs6Yb1Fc5Gj0A"), true);
  assert.ok(entropy("ab") === 1);
});

test("an admin route with no visible auth check: positive and negative", () => {
  const map = mapWith({ routes: [{ method: "GET", path: "/admin/users", file: "admin.js", line: 4 }], areas: { ...EMPTY.areas, admin: ["/admin/users"] } });
  const items = run(map, { "admin.js": "app.get('/admin/users', (req, res) => res.json(db.users()))\n" });
  assert.deepEqual(checks(items), ["admin-route-no-auth-visible"]);
  assert.match(items[0].why, /not proven/);
  assert.deepEqual(run(map, { "admin.js": "app.get('/admin/users', requireAdmin, (req, res) => res.json(db.users()))\n" }), []);
});
