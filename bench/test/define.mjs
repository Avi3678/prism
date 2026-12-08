import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { listApps, loadManifest, withApp } from "../lib/apps.mjs";
import { runProof } from "../lib/proof.mjs";

export const CLASSES = ["missing_permission_create", "missing_permission_update", "missing_permission_delete", "missing_permission_read", "broken_object_read", "broken_object_write", "draft_readable",
  "mass_assignment", "sql_injection", "reflected_xss", "secret_in_client_code", "pii_in_logs", "weak_signin_limit", "open_redirect"];
const WHO = ["signed_out", "any_user", "user_b_against_a"];

export function defineAppTests(root, label, { quiet = false, minApps = 1 } = {}) {
  const apps = listApps(root);
  test(`${label}: there are apps`, () => assert.ok(apps.length >= minApps));
  apps.forEach((app, n) => {
    const manifest = loadManifest(app, root);
    // quiet mode (the held-out set): tests are named by number and failures carry no flaw names or details
    const name = quiet ? `${label}/app-${n + 1}` : `${label}/${app}`;
    const say = (m) => (quiet ? "check failed" : m);
    test(`${name}: manifest is well formed and points at real code`, () => {
      // The fixture schema id is frozen in bench/dev (never renamed), so it keeps the old name.
      assert.equal(manifest.schema, "prism-bench-manifest-1");
      assert.equal(manifest.app, app);
      assert.ok(["node", "python"].includes(manifest.language));
      for (const k of ["A", "B", "admin"]) assert.ok(manifest.accounts[k]?.password, `account ${k}`);
      assert.ok(manifest.flaws.length >= 3);
      assert.equal(new Set(manifest.flaws.map((f) => f.id)).size, manifest.flaws.length);
      const source = fs.readFileSync(path.join(root, app, "flawed", manifest.entry), "utf8").split("\n");
      for (const f of manifest.flaws) {
        if (!quiet) assert.ok(CLASSES.includes(f.class), `${f.id} class ${f.class}`);
        assert.ok(WHO.includes(f.who), `${f.id} who`);
        assert.match(f.route, /^\//);
        assert.match(f.method, /^[A-Z]+$/);
        assert.ok(f.description.length > 20 && !f.description.includes("\n"));
        assert.equal(typeof f.calledByPage, "boolean");
        assert.equal(f.code.file, manifest.entry);
        assert.ok(f.code.line >= 1 && f.code.line <= source.length && source[f.code.line - 1].trim(), `${f.id} line`);
        assert.ok(Array.isArray(f.proof.steps) && f.proof.steps.some((s) => s.expect), `${f.id} proof has an expectation`);
      }
      for (const v of ["flawed", "fixed", "clean"]) for (const file of fs.readdirSync(path.join(root, app, v))) assert.doesNotMatch(fs.readFileSync(path.join(root, app, v, file), "utf8"), /@flaw|@fixed|FLAW|vulnerab/i, `${v}/${file} leaks a label`);
    });
    for (const variant of ["flawed", "fixed", "clean"]) {
      test(`${name}/${variant}: starts, proofs ${variant === "flawed" ? "hold" : "fail"}, normal use works`, async () => {
        for (const f of manifest.flaws) {
          const r = await withApp(app, variant, (running, m) => runProof(m, f.proof, running), root);
          assert.equal(r.holds, variant === "flawed", say(`${f.id} on ${variant}: ${r.details.join(" | ")}`));
        }
        assert.ok(manifest.smoke.length >= 2, "smoke proofs");
        for (const s of manifest.smoke) {
          const r = await withApp(app, variant, (running, m) => runProof(m, s.proof, running), root);
          assert.equal(r.holds, true, say(`smoke ${s.id} on ${variant}: ${r.details.join(" | ")}`));
        }
      });
    }
  });
}

