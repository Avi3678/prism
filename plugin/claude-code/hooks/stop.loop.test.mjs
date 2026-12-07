import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { decide, nextState, repoName } from "./stop.mjs";

const blocked = (instructions) => ({ outcome: "blocked", instructions });

test("after giving up, the same problems never block again in this session, new ones do", () => {
  const giveUp = decide(blocked("1. a.ts: Key."), 4, {}, {});
  assert.equal(giveUp.block, false);
  assert.match(giveUp.reason, /needs a person/);
  const s = nextState({ round: 3 }, giveUp, 4, blocked("1. a.ts: Key."));
  assert.equal(s.round, 0);
  assert.equal(decide(blocked("1. a.ts: Key."), 1, {}, {}, s.gaveUpOn).block, false);
  assert.equal(decide(blocked("1. b.ts: Other."), 1, {}, {}, s.gaveUpOn).block, true);
});

test("a check that could not run keeps the round count; a pass resets it", () => {
  const err = decide({ outcome: "error" }, 3, {}, {});
  assert.deepEqual(nextState({ round: 2, gaveUpOn: "x" }, err, 3, { outcome: "error" }), { round: 2, gaveUpOn: "x" });
  const pass = decide({ outcome: "passed" }, 3, {}, {});
  assert.deepEqual(nextState({ round: 2, gaveUpOn: "x" }, pass, 3, { outcome: "passed" }), { round: 0, gaveUpOn: "x" });
  const block = decide(blocked("y"), 2, {}, {});
  assert.deepEqual(nextState({ round: 1 }, block, 2, blocked("y")), { round: 2 });
});

test("a bad token says so", () => {
  assert.match(decide({ outcome: "unauthorized" }, 1, {}, {}).reason, /token is not valid/);
});

test("only a GitHub owner and name leave the machine, never a remote's credentials", () => {
  assert.equal(repoName("git@github.com:acme/app.git"), "acme/app");
  assert.equal(repoName("https://x-access-token:ghs_abc@github.com/acme/app.git"), "acme/app");
  assert.equal(repoName("https://oauth2:glpat-XXXX@gitlab.com/org/repo.git"), "");
  assert.equal(repoName("https://user:pass@git.corp/a/b"), "");
});

function repo() {
  const top = mkdtempSync(path.join(tmpdir(), "prism-hook-"));
  const g = (...a) => execFileSync("git", a, { cwd: top, stdio: "ignore" });
  g("init", "-q");
  mkdirSync(path.join(top, "apps/web"), { recursive: true });
  writeFileSync(path.join(top, "apps/web/a.ts"), "one");
  g("add", "-A");
  g("-c", "user.email=a@b", "-c", "user.name=a", "commit", "-qm", "init");
  g("remote", "add", "origin", "https://oauth2:glpat-XXXX@gitlab.com/org/repo.git");
  writeFileSync(path.join(top, "apps/web/a.ts"), "two");
  writeFileSync(path.join(top, "apps/web/b.ts"), "new");
  return top;
}

async function runHook(top, cwd, status, answer) {
  let body = null;
  const server = createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => { body = JSON.parse(raw); res.writeHead(status, { "content-type": "application/json" }); res.end(JSON.stringify(answer)); });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const home = mkdtempSync(path.join(tmpdir(), "prism-home-"));
  const hook = path.join(path.dirname(fileURLToPath(import.meta.url)), "stop.mjs");
  const out = await new Promise((resolve) => {
    const p = spawn("node", [hook], { env: { ...process.env, HOME: home, PRISM_TOKEN: "prism_" + "a".repeat(40) + "\n", PRISM_URL: `http://127.0.0.1:${server.address().port}`, PRISM_LOOP: "" } });
    let stdout = "";
    p.stdout.on("data", (c) => (stdout += c));
    p.on("close", (code) => resolve({ stdout, code }));
    p.stdin.end(JSON.stringify({ cwd, session_id: "s1" }));
  });
  server.close();
  return { ...out, body, home };
}

test("from a subfolder, the whole repository's change is sent with repository-relative paths, and no credentials", async () => {
  const top = repo();
  const r = await runHook(top, path.join(top, "apps/web"), 200, { outcome: "passed" });
  assert.equal(r.code, 0);
  assert.deepEqual(r.body.files.map((f) => f.path).sort(), ["apps/web/a.ts", "apps/web/b.ts"]);
  assert.equal(r.body.repository, "");
  assert.ok(!existsSync(path.join(top, ".prism")) && !existsSync(path.join(top, "apps/web/.prism")));
});

test("a rejected token is shown to the person, and blocking state lives outside the repository", async () => {
  const top = repo();
  const bad = await runHook(top, top, 401, { error: "x" });
  assert.match(JSON.parse(bad.stdout).systemMessage, /token is not valid/);
  const block = await runHook(top, top, 200, blocked("1. a.ts: Key."));
  assert.equal(JSON.parse(block.stdout).decision, "block");
  assert.equal(JSON.parse(readFileSync(path.join(block.home, ".prism", "loops", "s1.json"), "utf8")).round, 1);
});
