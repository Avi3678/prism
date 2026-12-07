import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { inventory, normalize, paramsOf, routesIn } from "./routes.mjs";

const put = (top, rel, text) => { mkdirSync(path.dirname(path.join(top, rel)), { recursive: true }); writeFileSync(path.join(top, rel), text); };
const tmp = () => mkdtempSync(path.join(tmpdir(), "prism-routes-"));
const list = (inv) => inv.routes.map((r) => `${r.method} ${r.path}`).sort();

test("normalize writes every kind of parameter as :name", () => {
  assert.equal(normalize("/api/posts/[id]/"), "/api/posts/:id");
  assert.equal(normalize("/items/{item_id}"), "/items/:item_id");
  assert.equal(normalize("/u/<int:uid>/x"), "/u/:uid/x");
  assert.equal(normalize("/docs/[...slug]"), "/docs/:slug");
  assert.deepEqual(paramsOf("/a/:x/b/:y"), ["x", "y"]);
});

test("routesIn keeps the line and the body fields a handler reads", () => {
  const r = routesIn("server.js", "app.get('/a', h);\n\napp.post('/api/notes', (req, res) => {\n  const { title, body } = req.body;\n  x(req.body.pinned);\n});\n");
  const post = r.find((x) => x.method === "POST");
  assert.equal(post.line, 3);
  assert.deepEqual(post.fields.sort(), ["body", "pinned", "title"]);
});

test("Express: app and router calls, mounted prefixes in the same and in other files, chained routes", () => {
  const top = tmp();
  put(top, "src/app.js", "const express = require('express');\nconst notes = require('./routes/notes');\nimport admin from './routes/admin.js';\nconst app = express();\nconst api = express.Router();\napi.get('/health', h);\napp.use('/api', api);\napp.use('/api/notes', notes);\napp.use('/admin', admin);\napp.get('/', h);\napp.route('/x').get(a).delete(b);\n");
  put(top, "src/routes/notes.js", "const router = require('express').Router();\nrouter.get('/', list);\nrouter.get('/:id', one);\nrouter.post('/', make);\nmodule.exports = router;\n");
  put(top, "src/routes/admin.js", "import { Router } from 'express';\nconst r = Router();\nr.delete('/users/:id', del);\nexport default r;\n");
  const inv = inventory(top, { env: { PATH: "" } });
  assert.deepEqual(list(inv), ["DELETE /admin/users/:id", "DELETE /x", "GET /", "GET /api/health", "GET /api/notes", "GET /api/notes/:id", "GET /x", "POST /api/notes"]);
  const one = inv.routes.find((r) => r.path === "/api/notes/:id");
  assert.equal(one.file, "src/routes/notes.js");
  assert.equal(one.line, 3);
  assert.equal(one.source, "code");
});

test("a mount whose prefix is not a plain string is named, not guessed", () => {
  const top = tmp();
  put(top, "a.js", "const r = Router();\nr.get('/x', h);\napp.use(base + '/v1', r);\n");
  const inv = inventory(top, { env: { PATH: "" } });
  assert.ok(inv.notes.some((n) => /prefix that is not a plain string/.test(n)));
});

test("Next.js route handlers and pages/api, FastAPI with prefixes, Flask with blueprints", () => {
  const top = tmp();
  put(top, "app/api/posts/[id]/route.ts", "export async function GET() {}\nexport const DELETE = () => {};\n");
  put(top, "app/(shop)/cart/page.tsx", "export default function P() {}\n");
  put(top, "pages/api/users/index.ts", "export default function h(req, res) {}\n");
  put(top, "api/main.py", "from fastapi import FastAPI, APIRouter\nfrom pydantic import BaseModel\nclass Item(BaseModel):\n    title: str\n    price: int\napp = FastAPI()\nrouter = APIRouter(prefix='/items')\n@router.post('/{item_id}')\ndef f(item: Item): pass\n@router.get('/')\ndef g(): pass\napp.include_router(router, prefix='/v1')\n");
  put(top, "web/app.py", "from flask import Flask, Blueprint\nbp = Blueprint('b', __name__, url_prefix='/shop')\n@bp.route('/buy', methods=['POST', 'GET'])\ndef buy(): pass\napp = Flask(__name__)\napp.register_blueprint(bp, url_prefix='/w')\n");
  const inv = inventory(top, { env: { PATH: "" } });
  assert.deepEqual(list(inv), ["DELETE /api/posts/:id", "GET /api/posts/:id", "GET /v1/items", "GET /w/shop/buy", "POST /v1/items/:item_id", "POST /w/shop/buy", "ANY /api/users"].sort());
  assert.deepEqual(inv.routes.find((r) => r.path === "/v1/items/:item_id").fields.sort(), ["price", "title"]);
});

test("OpenAPI json and yaml files add routes and body fields", () => {
  const top = tmp();
  put(top, "openapi.json", JSON.stringify({ openapi: "3.0.0", paths: { "/pets/{id}": { get: {}, put: { requestBody: { content: { "application/json": { schema: { $ref: "#/components/schemas/Pet" } } } } } } },
    components: { schemas: { Pet: { properties: { name: { type: "string" }, tag: { type: "string" } } } } } }));
  put(top, "docs/swagger.yaml", "openapi: 3.0.0\npaths:\n  /orders:\n    post:\n      summary: x\n    get:\n      summary: y\n  '/orders/{id}':\n    delete:\n      summary: z\n");
  const inv = inventory(top, { env: { PATH: "" } });
  assert.deepEqual(list(inv), ["DELETE /orders/:id", "GET /orders", "GET /pets/:id", "POST /orders", "PUT /pets/:id"]);
  assert.ok(inv.routes.every((r) => r.source === "openapi"));
  assert.deepEqual(inv.routes.find((r) => r.method === "PUT").fields.sort(), ["name", "tag"]);
});

test("files in other languages and routes with a variable path are named as not recognised", () => {
  const top = tmp();
  put(top, "cmd/main.go", "package main\nfunc routes() { http.HandleFunc(\"/x\", h) }\n");
  put(top, "s.js", "app.get(somePath, h);\n");
  const inv = inventory(top, { env: { PATH: "" } });
  assert.deepEqual(inv.unrecognised, ["cmd/main.go"]);
  assert.equal(inv.dynamic.length, 1);
  assert.ok(inv.notes.length >= 2);
});

test("it never reads .env or .prism, tests or node_modules", () => {
  const top = tmp();
  put(top, ".env", "app.get('/secret', h)\n");
  put(top, ".prism/x.js", "app.get('/hidden', h)\n");
  put(top, "node_modules/p/i.js", "app.get('/dep', h)\n");
  put(top, "a.test.js", "app.get('/test', h)\n");
  put(top, "ok.js", "app.get('/ok', h)\n");
  assert.deepEqual(list(inventory(top, { env: { PATH: "" } })), ["GET /ok"]);
});

function fakeNoir(dir, endpoints) {
  const bin = path.join(dir, "bin");
  mkdirSync(bin, { recursive: true });
  const record = path.join(dir, "noir-call.txt");
  writeFileSync(path.join(bin, "noir"), `#!/bin/sh\necho "$@" > "${record}"\nenv >> "${record}"\ncat <<'JSON'\n${JSON.stringify({ endpoints, passive_results: [], errors: [], scan_technologies: [] })}\nJSON\n`);
  chmodSync(path.join(bin, "noir"), 0o755);
  return { bin, record };
}

test("Noir's JSON is read when a noir program is on PATH, with its AI fallback off", () => {
  const top = tmp();
  put(top, "app.js", "app.get('/known', h);\n");
  const f = fakeNoir(tmp(), [
    { url: "/known", method: "GET", params: [], details: { code_paths: [{ path: "app.js", line: 1 }], technology: "js_express" } },
    { url: "/shadow/:id", method: "POST", params: [{ name: "title", param_type: "json" }, { name: "q", param_type: "query" }], details: { code_paths: [{ path: "other.rb", line: 9 }], technology: "ruby_rails" } },
    { url: "/bad", method: "FETCH", params: [] },
  ]);
  const inv = inventory(top, { env: { PATH: `${f.bin}:/usr/bin:/bin`, OPENAI_API_KEY: "sk-live-should-not-pass", NOIR_AI_PROVIDER: "openai", HOME: "/Users/someone" } });
  assert.deepEqual(list(inv), ["GET /known", "POST /shadow/:id"]);
  const shadow = inv.routes.find((r) => r.source === "noir");
  assert.deepEqual([shadow.file, shadow.line, shadow.fields], ["other.rb", 9, ["title"]]);
  assert.equal(inv.routes.find((r) => r.path === "/known").source, "code");
  const seen = readFileSync(f.record, "utf8");
  assert.match(seen, /^scan .* -f json --no-log/);
  assert.doesNotMatch(seen, /--ai|OPENAI|NOIR_AI|sk-live|\/Users\/someone/);
});

test("a noir that fails or prints something else is not used and says so", () => {
  const top = tmp();
  put(top, "app.js", "app.get('/known', h);\n");
  const bin = path.join(tmp(), "bin");
  mkdirSync(bin, { recursive: true });
  writeFileSync(path.join(bin, "noir"), "#!/bin/sh\necho 'not json'\n");
  chmodSync(path.join(bin, "noir"), 0o755);
  const inv = inventory(top, { env: { PATH: `${bin}:/usr/bin:/bin` } });
  assert.deepEqual(list(inv), ["GET /known"]);
  assert.ok(inv.notes.some((n) => /Noir is on PATH but its list could not be read/.test(n)));
});
