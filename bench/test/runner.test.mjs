import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { DEV_ROOT, loadManifest } from "../lib/apps.mjs";
import { liveCount, request, startApp } from "../lib/runner.mjs";

const alive = (pid) => { try { process.kill(pid, 0); return true; } catch { return false; } };

for (const app of ["notes", "forum"]) {
  test(`runner: ${app} starts on a free loopback port, answers, and stops without leftovers`, async () => {
    const m = loadManifest(app);
    const running = await startApp({ dir: path.join(DEV_ROOT, app, "flawed"), language: m.language, entry: m.entry });
    assert.match(running.url, /^http:\/\/127\.0\.0\.1:\d+$/);
    assert.equal((await request({ url: running.url + "/" })).status, 200);
    assert.ok(alive(running.pid));
    assert.equal(liveCount(), 1);
    await running.stop();
    assert.equal(alive(running.pid), false);
    assert.equal(liveCount(), 0);
    await assert.rejects(request({ url: running.url + "/", timeoutMs: 500 }), /ECONNREFUSED|timed out|socket/);
    await running.stop(); // stopping twice is harmless
  });
}

test("runner: two copies run side by side on different ports", async () => {
  const m = loadManifest("notes");
  const dir = path.join(DEV_ROOT, "notes", "flawed");
  const [a, b] = await Promise.all([startApp({ dir, language: m.language, entry: m.entry }), startApp({ dir, language: m.language, entry: m.entry })]);
  try { assert.notEqual(a.port, b.port); } finally { await a.stop(); await b.stop(); }
  assert.equal(liveCount(), 0);
});

test("runner: an app that dies at start is reported and leaves nothing behind", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bench-dead-"));
  fs.writeFileSync(path.join(dir, "server.mjs"), "console.error('boom'); process.exit(3);\n");
  await assert.rejects(startApp({ dir, language: "node", entry: "server.mjs", startupMs: 3000 }), /did not start.*boom/s);
  assert.equal(liveCount(), 0);
  fs.rmSync(dir, { recursive: true });
});

test("runner: an app that ignores the polite stop is killed", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "bench-stubborn-"));
  fs.writeFileSync(path.join(dir, "server.mjs"), "import http from 'node:http'; process.on('SIGTERM', () => {}); http.createServer((q, r) => r.end('ok')).listen(Number(process.env.PORT), '127.0.0.1');\n");
  const running = await startApp({ dir, language: "node", entry: "server.mjs" });
  await running.stop();
  assert.equal(alive(running.pid), false);
  assert.equal(liveCount(), 0);
  fs.rmSync(dir, { recursive: true });
});

test("runner: requests to anything but 127.0.0.1 are refused before a connection is made", async () => {
  await assert.rejects(request({ url: "http://example.com/" }), /127\.0\.0\.1 only/);
  await assert.rejects(request({ url: "http://localhost:1/" }), /127\.0\.0\.1 only/);
});

test("runner: apps only listen on 127.0.0.1 (a connection to this machine's other addresses is refused)", async () => {
  const nets = Object.values(os.networkInterfaces()).flat().filter((i) => i && !i.internal && i.family === "IPv4");
  for (const app of ["notes", "wallet"]) {
    const m = loadManifest(app);
    const running = await startApp({ dir: path.join(DEV_ROOT, app, "flawed"), language: m.language, entry: m.entry });
    try {
      for (const n of nets) {
        const outcome = await new Promise((resolve) => {
          const s = net.connect({ host: n.address, port: running.port, timeout: 800 }, () => { s.destroy(); resolve("connected"); });
          s.on("error", (e) => resolve(e.code));
          s.on("timeout", () => { s.destroy(); resolve("timeout"); });
        });
        assert.notEqual(outcome, "connected", `${app} answered on ${n.address}`);
      }
    } finally { await running.stop(); }
  }
});
