// The dev set: every app starts; every labelled flaw's proof works on the flawed version and fails on the fixed and clean twins;
// legitimate use (the smoke proofs) still works on all three; the committed output matches a fresh build.
import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { DEV_ROOT, listApps, loadManifest } from "../lib/apps.mjs";
import { build } from "../tools/build.mjs";
import { defineAppTests } from "./define.mjs";
import { here } from "./helpers.mjs";

defineAppTests(DEV_ROOT, "dev");

test("the committed dev apps match a fresh build of the templates", () => {
  const { problems } = build({ src: path.join(here, "../templates"), out: DEV_ROOT, check: true });
  assert.deepEqual(problems, []);
});

test("the dev set covers the required spread", () => {
  const all = listApps(DEV_ROOT).map((a) => loadManifest(a));
  assert.ok(all.filter((m) => m.language === "node").length >= 4);
  assert.ok(all.filter((m) => m.language === "python").length >= 3);
  assert.ok(all.some((m) => m.renderedInBrowser));
  const classes = new Set(all.flatMap((m) => m.flaws.map((f) => f.class)));
  for (const c of ["missing_permission_update", "missing_permission_delete", "broken_object_read", "broken_object_write", "draft_readable", "mass_assignment", "sql_injection", "reflected_xss", "secret_in_client_code", "pii_in_logs", "weak_signin_limit", "open_redirect"]) assert.ok(classes.has(c), c);
  assert.ok(all.flatMap((m) => m.flaws).filter((f) => !f.calledByPage).length >= 6, "several flaws sit on routes no page calls");
});
