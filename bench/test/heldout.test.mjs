// Runs the same checks on the held-out set when it is present. Off unless BENCH_HELDOUT is set
// (a folder, or 1 for ../../prism-bench-heldout beside the repository). Failures say only "check failed":
// nobody developing Prism should learn what is in that set.
import path from "node:path";
import test from "node:test";
import { listApps } from "../lib/apps.mjs";
import { defineAppTests } from "./define.mjs";
import { here } from "./helpers.mjs";

const env = process.env.BENCH_HELDOUT;
const root = !env ? null : env === "1" ? path.resolve(here, "../../../prism-bench-heldout") : path.resolve(env);
if (!root) test("held-out set: not requested (set BENCH_HELDOUT to run)", { skip: true }, () => {});
else {
  let ok = true;
  try { ok = listApps(root).length >= 4; } catch { ok = false; }
  test("held-out set: present with at least 4 apps", () => { if (!ok) throw new Error("check failed"); });
  if (ok) defineAppTests(root, "held-out", { quiet: true, minApps: 4 });
}
