import assert from "node:assert/strict";
import { createServer } from "node:http";
import { test } from "node:test";
import { replay } from "./journeys.mjs";

test("replay runs every smoke and flaw proof with its expectations and lists the ones that fail", async () => {
  const srv = createServer((rq, rs) => {
    if (rq.url === "/api/login") { rs.writeHead(200, { "set-cookie": "s=1; Path=/" }); return rs.end("{}"); }
    if (rq.url === "/api/notes/n1") { rs.writeHead(200); return rs.end("Launch plan"); }
    rs.writeHead(404); rs.end("no");
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const url = `http://127.0.0.1:${srv.address().port}`;
  const manifest = { auth: { type: "cookie", login: { method: "POST", path: "/api/login", body: { email: "{{email}}", password: "{{password}}" } } },
    accounts: { A: { email: "a@example.test", password: "a" } },
    smoke: [{ id: "ok", proof: { steps: [{ as: "A", method: "GET", path: "/api/notes/n1", expect: { status: [200], bodyIncludes: ["Launch plan"] } }] } }],
    flaws: [{ id: "broken", proof: { steps: [{ as: "A", method: "GET", path: "/api/notes/n2", expect: { status: [200] } }] } }] };
  try {
    const r = await replay(manifest, url, () => "");
    assert.equal(r.total, 2);
    assert.deepEqual(r.failed.map((f) => f.id), ["broken"]);
    assert.match(r.failed[0].details.join(" "), /status 404, wanted 200/);
  } finally {
    await new Promise((r) => srv.close(r));
  }
});


test("replay with a selector runs only the smoke proofs or one named flaw", async () => {
  const srv = createServer((rq, rs) => { rs.writeHead(200); rs.end("fine"); });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const url = `http://127.0.0.1:${srv.address().port}`;
  const step = { as: "anon", method: "GET", path: "/", expect: { status: [200] } };
  const manifest = { auth: { type: "cookie" }, accounts: {}, smoke: [{ id: "s", proof: { steps: [step] } }],
    flaws: [{ id: "f1", proof: { steps: [step] } }, { id: "f2", proof: { steps: [step] } }] };
  try {
    assert.equal((await replay(manifest, url, () => "", "smoke")).total, 1);
    assert.equal((await replay(manifest, url, () => "", "flaw:f2")).total, 1);
    assert.equal((await replay(manifest, url, () => "")).total, 3);
  } finally {
    await new Promise((r) => srv.close(r));
  }
});
