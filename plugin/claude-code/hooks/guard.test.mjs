import assert from "node:assert/strict";
import { test } from "node:test";
import { check, denyOutput } from "./guard.mjs";

const cwd = "/work/app";
const bash = (command, branch = "feature") => check("Bash", { command }, cwd, branch);
const blocked = (r) => r !== null && typeof r.reason === "string" && r.reason.length > 0;

test("ordinary commands pass", () => {
  for (const c of ["npm test", "git push origin feature", "rm -rf node_modules", "rm -rf ./dist", "psql -c 'select 1'", "cat .env.example", "git status"]) {
    assert.equal(bash(c), null, c);
  }
});

test("dropping tables on a remote database is blocked; locally it is not", () => {
  assert.ok(blocked(bash("psql postgres://u:p@db.abc.supabase.co:5432/postgres -c 'DROP TABLE users'")));
  assert.ok(blocked(bash("psql \"postgresql://u@prod.example.com/app\" -c 'truncate orders'")));
  assert.ok(blocked(bash("supabase db execute --linked -c 'drop table notes'")));
  assert.equal(bash("psql postgres://postgres@localhost:54322/postgres -c 'DROP TABLE notes'"), null);
  assert.equal(bash("psql postgres://postgres@127.0.0.1/postgres -c 'drop table x'"), null);
});

test("deleting outside the project is blocked", () => {
  assert.ok(blocked(bash("rm -rf /")));
  assert.ok(blocked(bash("rm -rf ~")));
  assert.ok(blocked(bash("rm -rf $HOME/projects")));
  assert.ok(blocked(bash("rm -fr ../other-app")));
  assert.ok(blocked(bash("rm -r -f /etc")));
  assert.ok(blocked(bash("rm -rf .")));
  assert.equal(bash("rm -rf /work/app/build"), null);
});

test("force pushing the main branch is blocked", () => {
  assert.ok(blocked(bash("git push --force origin main")));
  assert.ok(blocked(bash("git push -f origin master")));
  assert.ok(blocked(bash("git push --force", "main")));
  assert.equal(bash("git push --force origin my-branch"), null);
  assert.equal(bash("git push --force-with-lease", "feature"), null);
});

test("writing an environment file is blocked, examples are fine", () => {
  assert.ok(blocked(bash("echo KEY=1 > .env")));
  assert.ok(blocked(bash("echo KEY=1 >> .env.local")));
  assert.ok(blocked(bash("cat secrets | tee .env.production")));
  assert.equal(bash("echo KEY= > .env.example"), null);
  assert.ok(blocked(check("Write", { file_path: "/work/app/.env.local", content: "A=1" }, cwd, "feature")));
  assert.ok(blocked(check("Edit", { file_path: "/work/app/.env", old_string: "a", new_string: "b" }, cwd, "feature")));
  assert.equal(check("Write", { file_path: "/work/app/.env.example", content: "A=" }, cwd, "feature"), null);
  assert.equal(check("Write", { file_path: "/work/app/src/env.ts", content: "x" }, cwd, "feature"), null);
});

test("live keys in a command are blocked", () => {
  assert.ok(blocked(bash("curl -u sk_live_51Habcdefghijklmnop https://api.stripe.com/v1/charges")));
  assert.ok(blocked(bash("AWS_ACCESS_KEY_ID=AKIAABCDEFGHIJKLMNOP aws s3 ls")));
  const payload = Buffer.from(JSON.stringify({ role: "service_role", iss: "supabase" })).toString("base64url");
  assert.ok(blocked(bash(`curl -H "apikey: eyJhbGciOiJIUzI1NiJ9.${payload}.c2lnbmF0dXJlc2lnbmF0dXJl" https://x.supabase.co`)));
  const anon = Buffer.from(JSON.stringify({ role: "anon" })).toString("base64url");
  assert.equal(bash(`curl -H "apikey: eyJhbGciOiJIUzI1NiJ9.${anon}.c2lnbmF0dXJlc2lnbmF0dXJl" https://x.supabase.co`), null);
});

test("a block tells Claude Code to deny the tool with the reason", () => {
  const out = JSON.parse(denyOutput("Prism: no."));
  assert.equal(out.hookSpecificOutput.hookEventName, "PreToolUse");
  assert.equal(out.hookSpecificOutput.permissionDecision, "deny");
  assert.equal(out.hookSpecificOutput.permissionDecisionReason, "Prism: no.");
});
