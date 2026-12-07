import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { eventsToken, TRAPS_FILES, describeAlert, loopbackHttp, pickDecoy, verifySummary, wireSample } from "./try-traps.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const SAMPLE = path.resolve(here, "..", "..", "examples", "invoices-app", "server.py");

test("the shipped sample wires cleanly: the runtime is loaded beside it and each request goes to the traps first", () => {
  const wired = wireSample(readFileSync(SAMPLE, "utf8"));
  assert.match(wired, /from prism_traps import load_traps as _prism_load_traps/);
  assert.match(wired, /_prism_sys\.path\.insert\(0, str\(_PrismPath\(__file__\)\.resolve\(\)\.parent\)\)/);
  assert.match(wired, /def do_GET\(self\) -> None:\n        if self\._prism_gate\(b""\):\n            return\n/);
  assert.match(wired, /body = self\.rfile\.read\(length\)\n        if self\._prism_gate\(body\):\n            return\n        raw = body\.decode/);
  assert.equal(wired.match(/def _prism_gate/g).length, 1);
  assert.throws(() => wireSample(wired), /the sample changed/);
  assert.throws(() => wireSample("print('hi')\n"), /the sample changed/);
  assert.deepEqual(TRAPS_FILES, ["prism_traps.py", "prism-traps.plan.json", "prism.traps.toml", "prism.traps.gitleaks.toml"]);
});

test("pickDecoy prefers an enabled decoy document, then a decoy route", () => {
  const plan = { traps: [{ id: "r", type: "decoy_route", path: "/a" }, { id: "d0", type: "decoy_document", path: "/b", enabled: false },
    { id: "d1", type: "decoy_document", path: "/c" }] };
  assert.deepEqual(pickDecoy(plan), { id: "d1", path: "/c", type: "decoy_document" });
  assert.deepEqual(pickDecoy({ traps: [{ id: "r", type: "decoy_route", path: "/a" }] }), { id: "r", path: "/a", type: "decoy_route" });
  assert.equal(pickDecoy({ traps: [] }), null);
  assert.equal(pickDecoy(null), null);
});

test("describeAlert says what happened in plain words, strips control characters and caps length", () => {
  const line = describeAlert({ message: "decoy document fetched", unmapped: { prism: { level: "bait", trap_id: "doc-config" } },
    http_request: { url: { path: "/api/internal/config" } }, src_endpoint: { ip: "127.0.0.1" } });
  assert.equal(line, "ALERT  bait  decoy document fetched: /api/internal/config, from 127.0.0.1 (trap doc-config). In plain words: someone read a decoy document, which no real user ever opens.");
  assert.match(describeAlert({}), /^ALERT  \?  trap touched: -, from an unknown address/);
  assert.doesNotMatch(line, /[–—]/);
  const dirty = describeAlert({ message: "bad\x1b[31m red\nnext", unmapped: { prism: { level: "probe", trap_id: "t\r1" } },
    http_request: { url: { path: "/x\x00" + "a".repeat(500) } }, src_endpoint: { ip: "1.2.3.4\x7f" } });
  assert.doesNotMatch(dirty, /[\x00-\x1f\x7f]/);
  assert.ok(dirty.length < 600);
  assert.match(dirty, /bad\[31m rednext/);
});

test("every wording branch is plain and free of banned words", () => {
  for (const level of ["probe", "bait", "credential", "other", undefined]) {
    const line = describeAlert({ message: "touched", unmapped: { prism: { level, trap_id: "t" } } });
    assert.match(line, /In plain words: .+\.$/);
    assert.doesNotMatch(line, /\b(safe|secure|guaranteed|legal|canary)\b|zero false positives|100%/i);
  }
  assert.match(describeAlert({ unmapped: { prism: { level: "probe" } } }), /no real page links to/);
  assert.match(describeAlert({ unmapped: { prism: { level: "credential" } } }), /honey credential/);
});

test("verifySummary counts PASS, FAIL and NOT CHECKED lines and keeps only those lines", () => {
  const s = verifySummary("Using session x\nPASS  route-a\nFAIL  doc-b  (answered 404)\nNOT CHECKED  cred-login  (writes are off)\nPASS  rabbit\n");
  assert.deepEqual([s.pass, s.fail, s.notChecked], [2, 1, 1]);
  assert.deepEqual(s.lines, ["PASS  route-a", "FAIL  doc-b  (answered 404)", "NOT CHECKED  cred-login  (writes are off)", "PASS  rabbit"]);
});

test("loopbackHttp talks to 127.0.0.1 only, never follows a redirect, and reads the alerts endpoint", async () => {
  let seenHost = null;
  const srv = createServer((rq, rs) => {
    seenHost = rq.headers.host;
    if (rq.url === "/__prism_traps/events" && rq.headers["x-prism-traps-token"] === eventsToken("s".repeat(40))) { rs.writeHead(200, { "content-type": "application/json" }); return rs.end('{"events":[{"a":1}]}'); }
    rs.writeHead(302, { location: "http://198.51.100.7/" }); rs.end();
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const { port } = srv.address();
  try {
    assert.equal((await loopbackHttp.request({ port, method: "GET", path: "/x", headers: {} })).status, 302);
    const spoof = await loopbackHttp.request({ port, method: "GET", path: "/x", headers: { Host: "evil.example.test" }, host: "198.51.100.7" });
    assert.equal(spoof.status, 302, "a caller-supplied host option or Host header is ignored; the request still reaches 127.0.0.1");
    assert.equal(seenHost, `127.0.0.1:${port}`);
    assert.deepEqual(await loopbackHttp.events(port, "s".repeat(40)), [{ a: 1 }]);
  } finally {
    await new Promise((r) => srv.close(r));
  }
  assert.equal(await loopbackHttp.events(port, "s".repeat(40)), null, "nothing listening is null, not a throw");
});
