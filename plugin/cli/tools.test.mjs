import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { binDir, engineHome } from "./home.mjs";
import { describeLine, fetchTool, LOCK, platformKey, plan, toolsDir } from "./tools.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const sha = (buf) => createHash("sha256").update(buf).digest("hex");
const fresh = () => mkdtempSync(path.join(tmpdir(), "snare-tools-"));
const homeIn = (root) => engineHome({ SNARE_HOME: root });
const reply = (buf) => async () => ({ ok: true, status: 200, arrayBuffer: async () => buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength) });

const raw = Buffer.from("#!/bin/sh\necho fake-tool 1.0\n");
const item = (extra = {}) => ({ name: "fake", version: "1.0", url: "https://github.com/x/y/releases/download/v1.0/fake", sha256: sha(raw), ...extra });

test("a download whose SHA-256 matches installs into Snare's bin folder as an executable", async () => {
  const root = fresh(), home = homeIn(root);
  await fetchTool(item(), { home, fetchImpl: reply(raw) });
  const file = path.join(binDir(home), "fake");
  assert.deepEqual(readFileSync(file), raw);
  assert.equal(statSync(file).mode & 0o777, 0o755);
  assert.deepEqual(readdirSync(toolsDir(home)).filter((n) => n.startsWith(".")), []); // no leftovers
});

test("a download that does not match its pinned SHA-256 is thrown away: nothing installed, no partial file", async () => {
  const root = fresh(), home = homeIn(root);
  await assert.rejects(fetchTool(item({ sha256: sha("something else") }), { home, fetchImpl: reply(raw) }), /does not match its pinned SHA-256/);
  assert.equal(existsSync(path.join(binDir(home), "fake")), false);
  assert.deepEqual(existsSync(toolsDir(home)) ? readdirSync(toolsDir(home)).filter((n) => n.includes("part")) : [], []);
  await assert.rejects(fetchTool(item(), { home, fetchImpl: async () => ({ ok: false, status: 404 }) }), /download failed \(404\)/);
});

test("only https downloads from the pinned hosts are fetched", async () => {
  const home = homeIn(fresh());
  for (const url of ["http://github.com/a/b", "https://evil.example/a", "https://github.com.evil.example/a", "file:///etc/passwd"]) {
    await assert.rejects(fetchTool(item({ url }), { home, fetchImpl: () => assert.fail("must not fetch") }), /not a pinned download address/, url);
  }
});

const tar = spawnSync("tar", ["--version"]);
test("a .tar.gz is unpacked with the system tar and only the named file is kept", { skip: tar.error ? "no tar" : false }, async () => {
  const root = fresh(), home = homeIn(root), src = fresh();
  mkdirSync(path.join(src, "pkg"));
  writeFileSync(path.join(src, "pkg", "fake"), raw);
  writeFileSync(path.join(src, "pkg", "README.md"), "x");
  const archive = path.join(fresh(), "a.tar.gz");
  assert.equal(spawnSync("tar", ["-czf", archive, "-C", src, "pkg"]).status, 0);
  const buf = readFileSync(archive);
  const t = item({ url: "https://github.com/x/y/releases/download/v1.0/fake.tar.gz", sha256: sha(buf), bin: "pkg/fake" });
  await fetchTool(t, { home, fetchImpl: reply(buf) });
  assert.deepEqual(readdirSync(binDir(home)), ["fake"]);
  assert.equal(statSync(path.join(binDir(home), "fake")).mode & 0o777, 0o755);
  // a bin path that is not inside the archive, or climbs out of it, is refused and leaves nothing
  await assert.rejects(fetchTool({ ...t, name: "other", bin: "pkg/missing" }, { home, fetchImpl: reply(buf) }), /not in the download/);
  await assert.rejects(fetchTool({ ...t, name: "other", bin: "../../etc/passwd" }, { home, fetchImpl: reply(buf) }), /not in the download/);
  assert.deepEqual(readdirSync(binDir(home)), ["fake"]);
  assert.deepEqual(readdirSync(toolsDir(home)).filter((n) => n.startsWith(".")), []);
});

test("plan skips a tool already on PATH or already fetched, and marks an unknown platform unsupported", () => {
  const root = fresh(), home = homeIn(root);
  const lock = { version: 1, tools: {
    a: { version: "1", licence: "MIT", for: "lane a", default: true, assets: { "darwin-arm64": { url: "https://github.com/a", sha256: "0".repeat(64) } } },
    b: { version: "2", licence: "MIT", for: "lane b", default: true, assets: { "darwin-arm64": { url: "https://github.com/b", sha256: "1".repeat(64) } } },
    c: { version: "3", licence: "MIT", for: "lane c", default: true, assets: { "linux-x64": { url: "https://github.com/c", sha256: "2".repeat(64) } } },
  } };
  const got = plan(["a", "b", "c", "nope"], { home, key: "darwin-arm64", lock, which: (n) => n === "a", env: {} });
  assert.deepEqual(got.map((g) => [g.name, Boolean(g.unsupported)]), [["b", false], ["c", true], ["nope", true]]);
  mkdirSync(binDir(home), { recursive: true });
  writeFileSync(path.join(binDir(home), "b"), "x", { mode: 0o755 });
  assert.deepEqual(plan(["b"], { home, key: "darwin-arm64", lock, which: () => false, env: {} }), []);
  assert.match(got[0].line, /^Download b 2 \(MIT, for lane b, checksum checked\) into /);
  assert.match(got[0].line, new RegExp(binDir(home).replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
});

test("an opt-in AGPL tool says it is downloaded unmodified and not shipped by Snare", () => {
  const t = { name: "k6", version: "9.9.9", licence: "AGPL-3.0", for: "snare crowd", optIn: true, origin: "Grafana's release", url: "https://github.com/grafana/k6/x", sha256: "3".repeat(64) };
  const line = describeLine(t, "/bin");
  assert.match(line, /AGPL-3\.0/);
  assert.match(line, /downloaded unmodified from Grafana's release; Snare does not change or ship it$/);
  assert.doesNotMatch(describeLine({ ...t, optIn: false, licence: "MIT" }, "/bin"), /unmodified/);
});

test("every pinned asset has a 64-hex SHA-256 and an https address on a pinned host; a plain default run never lists an opt-in tool", () => {
  assert.equal(LOCK.version, 1);
  let assets = 0;
  for (const [name, t] of Object.entries(LOCK.tools)) {
    assert.ok(t.version && t.licence && t.for, name);
    for (const [key, a] of Object.entries(t.assets)) {
      assets++;
      assert.match(a.sha256, /^[0-9a-f]{64}$/, `${name} ${key}`);
      const u = new URL(a.url);
      assert.equal(u.protocol, "https:");
      assert.ok(["github.com", "dl.k6.io"].includes(u.hostname), a.url);
      assert.ok(a.url.includes(t.version), `${name} ${key}: the address names the pinned version`);
    }
    if (t.optIn) assert.equal(t.default, false, `${name} is opt-in, so it is never in the default set`);
  }
  assert.ok(assets >= 20);
  assert.ok(["darwin-arm64", "darwin-x64", "linux-x64", "linux-arm64"].every((k) => Object.values(LOCK.tools).every((t) => t.assets[k])), "every tool has all four platforms");
  assert.match(platformKey("darwin", "arm64"), /^darwin-arm64$/);
});

test("the pinned linux-x64 hashes equal the ones in the CI workflow, so the two cannot drift", () => {
  const yml = readFileSync(path.join(here, "..", "..", ".github", "workflows", "snare.yml"), "utf8");
  const pin = (k) => new RegExp(`${k}_SHA256:\\s*"([0-9a-f]{64})"`).exec(yml)?.[1];
  const ver = (k) => new RegExp(`${k}_VERSION:\\s*"([^"]+)"`).exec(yml)?.[1];
  for (const [name, key] of [["gitleaks", "GITLEAKS"], ["osv-scanner", "OSV_SCANNER"], ["trivy", "TRIVY"]]) {
    assert.ok(pin(key), key);
    assert.equal(LOCK.tools[name].assets["linux-x64"].sha256, pin(key), name);
    assert.equal(LOCK.tools[name].version, ver(key), `${name} version`);
  }
});
