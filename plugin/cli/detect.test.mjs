import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { COMMON_PORTS, detectApps, findRunningApps, frameworkHint, projectPorts } from "./detect.mjs";

const dirWith = (files) => {
  const d = mkdtempSync(path.join(tmpdir(), "prism-detect-"));
  for (const [n, t] of Object.entries(files)) {
    mkdirSync(path.dirname(path.join(d, n)), { recursive: true });
    writeFileSync(path.join(d, n), t);
  }
  return d;
};
const listen = (handler) => new Promise((resolve) => { const s = createServer(handler); s.listen(0, "127.0.0.1", () => resolve(s)); });

test("the framework hint reads package.json, a --port in the dev script, manage.py and a Rails Gemfile", () => {
  assert.deepEqual(frameworkHint(dirWith({ "package.json": JSON.stringify({ devDependencies: { vite: "7" } }) })), { name: "Vite", port: 5173 });
  assert.deepEqual(frameworkHint(dirWith({ "package.json": JSON.stringify({ dependencies: { next: "16" } }) })), { name: "Next.js", port: 3000 });
  assert.deepEqual(frameworkHint(dirWith({ "package.json": JSON.stringify({ dependencies: { astro: "5" }, scripts: { dev: "astro dev --port 4400" } }) })), { name: "Astro", port: 4400 });
  assert.deepEqual(frameworkHint(dirWith({ "manage.py": "" })), { name: "Django", port: 8000 });
  assert.deepEqual(frameworkHint(dirWith({ Gemfile: "gem 'rails'" })), { name: "Rails", port: 3000 });
  assert.equal(frameworkHint(dirWith({})), null);
  assert.equal(frameworkHint(dirWith({ "package.json": "{not json" })), null);
});

test("common ports start with the usual dev servers", () => {
  assert.deepEqual(COMMON_PORTS.slice(0, 4), [3000, 5173, 8080, 4321]);
});

test("a port that answers HTTP is found, any status counts, and AirPlay on macOS is ignored", async () => {
  const app = await listen((req, res) => { res.statusCode = 404; res.end("nope"); });
  const air = await listen((req, res) => { res.setHeader("Server", "AirTunes/870.14.1"); res.statusCode = 403; res.end(); });
  try {
    const found = await findRunningApps({ ports: [app.address().port, air.address().port, 1], host: "127.0.0.1", timeoutMs: 1500 });
    assert.deepEqual(found.map((f) => f.port), [app.address().port]);
    assert.equal(found[0].url, `http://localhost:${app.address().port}`);
  } finally { app.close(); air.close(); }
});

const pkg = (scripts = {}, deps = {}) => JSON.stringify({ scripts, devDependencies: deps });

test("ports come from the project's own files: scripts, framework configs, env files, launch.json and server code", () => {
  const cases = [
    [{ "package.json": pkg({ dev: "vite --port 4401" }) }, 4401],
    [{ "package.json": pkg({ start: "next start -p 4402" }) }, 4402],
    [{ "package.json": pkg({ serve: "PORT=4403 node server.js" }) }, 4403],
    [{ "package.json": pkg({ preview: "serve --listen=4404" }) }, 4404],
    [{ "package.json": pkg({ dev: "python manage.py runserver 127.0.0.1:4405" }) }, 4405],
    [{ "vite.config.ts": "export default defineConfig({ server: { port: 4406, strictPort: true } })" }, 4406],
    [{ "astro.config.mjs": "export default { server: { port: 4407 } }" }, 4407],
    [{ "angular.json": JSON.stringify({ projects: { a: { architect: { serve: { options: { port: 4408 } } } } } }) }, 4408],
    [{ ".env": "API_KEY=never-read-as-a-port\nPORT=4409\n" }, 4409],
    [{ ".env.local": 'export PORT="4410"\n' }, 4410],
    [{ ".claude/launch.json": JSON.stringify({ configurations: [{ name: "web", port: 4411 }] }) }, 4411],
    [{ Procfile: "web: gunicorn app:app --bind 127.0.0.1:4412" }, 4412],
    [{ "server.js": "app.listen(4413, () => {})" }, 4413],
    [{ "src/index.ts": "const port = process.env.PORT || 4414;" }, 4414],
    [{ "main.py": "uvicorn.run(app, host='127.0.0.1', port=4415)" }, 4415],
    [{ "apps/web/vite.config.js": "export default { server: { port: 4416 } }" }, 4416],
    [{ "frontend/package.json": pkg({ dev: "vite --port 4417" }) }, 4417],
  ];
  for (const [files, port] of cases) assert.ok(projectPorts(dirWith(files)).configured.includes(port), `${Object.keys(files)[0]}: ${port}`);
  assert.deepEqual(projectPorts(dirWith({})).configured, []);
  assert.deepEqual(projectPorts(dirWith({ ".env": "SECRET=PORT=9\nREPORT=4000\nSUPPORT_PORT=25\n", "server.js": "x.listen(70000)" })).configured, []);
});

test("a framework's own default counts as the project's port only when no file names one; a compose port is only a candidate", () => {
  assert.deepEqual(projectPorts(dirWith({ "package.json": pkg({}, { vite: "8" }) })).configured, [5173]);
  assert.deepEqual(projectPorts(dirWith({ "package.json": pkg({}, { vite: "8" }), "vite.config.js": "export default { server: { port: 4500 } }" })).configured, [4500]);
  const compose = projectPorts(dirWith({ "docker-compose.yml": 'services:\n  web:\n    ports:\n      - "4501:80"\n      - 127.0.0.1:4502:3000\n' }));
  assert.deepEqual([compose.configured, compose.others], [[], [4501, 4502]]);
});

const answering = (...ports) => async (url) => {
  const port = Number(new URL(url).port);
  if (!ports.includes(port)) throw Object.assign(new TypeError("fetch failed"), { cause: { code: "ECONNREFUSED" } });
  return new Response("ok");
};

test("the project's own port wins over other things that answer on common ports", async () => {
  const dir = dirWith({ "vite.config.js": "export default { server: { port: 4406 } }" });
  const r = await detectApps(dir, { fetchImpl: answering(4406, 3000, 8080) });
  assert.deepEqual(r.found.map((f) => f.port), [4406]);
  const other = await detectApps(dir, { fetchImpl: answering(8080) }); // nothing on its own port: the common ones are looked at
  assert.deepEqual(other.found.map((f) => f.port), [8080]);
  const none = await detectApps(dir, { fetchImpl: answering() });
  assert.deepEqual([none.found, none.expected], [[], 4406]);
  assert.ok(none.tried.includes(4406) && none.tried.includes(3000) && none.tried.includes(4173));
});

test("a server that takes a while to answer its first request is still found, and a socket-only port is not an app", async () => {
  const slow = await listen((req, res) => setTimeout(() => res.end("built"), 400));
  const socket = await listen((req, res) => { res.statusCode = 426; res.end("Upgrade Required"); });
  try {
    const found = await findRunningApps({ ports: [slow.address().port, socket.address().port], host: "127.0.0.1", timeoutMs: 100, slowMs: 3000 });
    assert.deepEqual(found.map((f) => f.port), [slow.address().port]);
  } finally { slow.close(); socket.close(); }
});

test("a port that was refused is not waited for a second time", async () => {
  const asked = [];
  await findRunningApps({ ports: [4600], fetchImpl: async (u) => { asked.push(u); throw new TypeError("fetch failed"); } });
  assert.equal(asked.length, 1);
});
