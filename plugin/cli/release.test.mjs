import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { section } from "../../scripts/release-notes.mjs";
import { VERSION } from "./names.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(here, "..", "..");
const CHANGELOG = readFileSync(path.join(ROOT, "CHANGELOG.md"), "utf8");

test("section() returns one version's notes, without its heading, and null when the version is missing", () => {
  const log = "# Changelog\n\n## Unreleased\n\n- next\n\n## 0.2.0\n\n- two\n- more\n\n## 0.1.0 (first)\n\n- one\n";
  assert.equal(section(log, "0.2.0"), "- two\n- more");
  assert.equal(section(log, "0.1.0"), "- one");
  assert.equal(section(log, "0.1"), null);
  assert.equal(section(log, "9.9.9"), null);
});

test("CHANGELOG.md has notes for the version in plugin/cli/package.json, and the script prints them", () => {
  assert.ok(section(CHANGELOG, VERSION), `CHANGELOG.md has no "## ${VERSION}" section`);
  const ok = spawnSync(process.execPath, [path.join(ROOT, "scripts", "release-notes.mjs"), VERSION], { cwd: ROOT, encoding: "utf8" });
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(ok.stdout.trim(), section(CHANGELOG, VERSION));
  const missing = spawnSync(process.execPath, [path.join(ROOT, "scripts", "release-notes.mjs"), "9.9.9"], { cwd: ROOT, encoding: "utf8" });
  assert.equal(missing.status, 1);
  assert.match(missing.stderr, /CHANGELOG\.md has no section for 9\.9\.9/);
});

test("the release workflow runs only on a version tag, pins every action by commit, publishes nothing to npm and writes only the release", () => {
  const wf = readFileSync(path.join(ROOT, ".github", "workflows", "release.yml"), "utf8");
  assert.match(wf, /^on:\n {2}push:\n {4}tags:\n {6}- "v\*\.\*\.\*"\n/m);
  assert.doesNotMatch(wf, /pull_request|workflow_dispatch|schedule:/);
  const uses = [...wf.matchAll(/uses:\s*(\S+)/g)].map((m) => m[1]);
  assert.ok(uses.length >= 2);
  for (const u of uses) assert.match(u, /^[\w.-]+\/[\w./-]+@[0-9a-f]{40}$/, u);
  assert.doesNotMatch(wf, /npm publish|NPM_TOKEN|NODE_AUTH_TOKEN/);
  assert.match(wf, /^permissions:\n {2}contents: read$/m);
  assert.match(wf, / {6}contents: write/);
  assert.equal((wf.match(/contents: write/g) ?? []).length, 1);
  for (const step of ["node plugin/cli/pack.mjs", "npm pack", "sha256sum", "gh release create", "scripts/release-notes.mjs", "--verify-tag"]) assert.ok(wf.includes(step), step);
  assert.match(wf, /persist-credentials: false/);
});
