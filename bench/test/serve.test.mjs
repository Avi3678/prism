import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { request } from "../lib/runner.mjs";
import { here } from "./helpers.mjs";

const serve = path.join(here, "../tools/serve.mjs");

test("serve: prepares a blind run, answers, and stops cleanly on SIGTERM", async () => {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "bench-serve-"));
  const child = spawn(process.execPath, [serve, "--app", "forum", "--variant", "flawed", "--out", out], { stdio: ["ignore", "pipe", "pipe"] });
  const line = await new Promise((resolve, reject) => { child.stdout.once("data", (d) => resolve(String(d))); child.once("exit", () => reject(new Error("exited early"))); });
  const info = JSON.parse(line);
  assert.equal((await request({ url: info.address + "/" })).status, 200);
  // the agent's folder holds only the source: no manifest, no variant name, no flaw labels
  assert.deepEqual(fs.readdirSync(info.source).sort(), ["lib.py", "minisql.py", "server.py"]);
  assert.equal(info.source, path.join(out, "source"));
  for (const f of fs.readdirSync(info.source)) assert.doesNotMatch(fs.readFileSync(path.join(info.source, f), "utf8"), /flawed|fixed|clean|manifest|@flaw/i);
  assert.doesNotMatch(JSON.stringify(info), /flawed|fixed|clean/);
  const exited = new Promise((r) => child.once("exit", (code) => r(code)));
  child.kill("SIGTERM");
  assert.equal(await exited, 0);
  const port = Number(new URL(info.address).port);
  const outcome = await new Promise((resolve) => { const s = net.connect({ host: "127.0.0.1", port }, () => { s.destroy(); resolve("up"); }); s.on("error", (e) => resolve(e.code)); });
  assert.equal(outcome, "ECONNREFUSED");
  fs.rmSync(out, { recursive: true });
});

test("serve: refuses bad arguments and a folder that is already used", () => {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "bench-serve-"));
  assert.equal(spawnSync(process.execPath, [serve]).status, 2);
  assert.equal(spawnSync(process.execPath, [serve, "--app", "forum", "--variant", "nope", "--out", out]).status, 2);
  fs.mkdirSync(path.join(out, "source"));
  assert.equal(spawnSync(process.execPath, [serve, "--app", "forum", "--out", out]).status, 2);
  assert.notEqual(spawnSync(process.execPath, [serve, "--app", "../x", "--out", out]).status, 0);
  fs.rmSync(out, { recursive: true });
});
