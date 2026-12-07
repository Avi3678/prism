import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { ENV_FILE, envFileProblem, mergeEnv, quote, readEnvValues, writeEnvValues } from "./envfile.mjs";

const repo = () => {
  const d = mkdtempSync(path.join(tmpdir(), "prism-env-"));
  mkdirSync(path.join(d, ".prism"));
  writeFileSync(path.join(d, ".prism", ".gitignore"), "*\n");
  return d;
};

test("values are quoted the way the Python reader unquotes them", () => {
  assert.equal(quote("ana@example.test"), "ana@example.test");
  assert.equal(quote("pw with space"), "'pw with space'");
  assert.equal(quote("it's"), '"it\'s"');
  assert.equal(quote(`both ' and "`), null);
  assert.equal(quote("two\nlines"), null);
});

test("merging keeps other lines, replaces every earlier line for a key and appends new keys", () => {
  const before = "# mine\nPRISM_MODEL_PROVIDER=anthropic\nOTHER=1\nexport PRISM_MODEL_PROVIDER=openrouter\n";
  assert.equal(mergeEnv(before, { PRISM_MODEL_PROVIDER: "chatgpt", PRISM_MODEL: "gpt-6-luna" }),
    "# mine\nPRISM_MODEL_PROVIDER=chatgpt\nOTHER=1\nPRISM_MODEL=gpt-6-luna\n");
});

test("writes with mode 600, reads back, and a problem never holds a value", () => {
  const d = repo();
  assert.equal(writeEnvValues(d, { PRISM_A_USERNAME: "ana@example.test", PRISM_A_PASSWORD: "pw aaa aaa" }), null);
  assert.equal(statSync(path.join(d, ENV_FILE)).mode & 0o777, 0o600);
  assert.deepEqual(readEnvValues(d), { PRISM_A_USERNAME: "ana@example.test", PRISM_A_PASSWORD: "pw aaa aaa" });
  const bad = writeEnvValues(d, { PRISM_B_PASSWORD: `x'y"z-secret` });
  assert.match(bad, /PRISM_B_PASSWORD/);
  assert.doesNotMatch(bad, /secret/);
  assert.equal(readEnvValues(d).PRISM_B_PASSWORD, undefined); // nothing was written
});

test("a link, a folder or a git-tracked file is refused", () => {
  const d = repo();
  const target = path.join(d, "elsewhere");
  writeFileSync(target, "");
  symlinkSync(target, path.join(d, ENV_FILE));
  assert.match(envFileProblem(d, () => ({ status: 1 })), /not a plain file/);
  const g = mkdtempSync(path.join(tmpdir(), "prism-env-git-"));
  execFileSync("git", ["init", "-q", g]);
  mkdirSync(path.join(g, ".prism"));
  writeFileSync(path.join(g, ENV_FILE), "PRISM_MODEL=x\n");
  execFileSync("git", ["-C", g, "add", "-f", ENV_FILE]);
  assert.match(envFileProblem(g), /tracked by git/);
  assert.equal(envFileProblem(repo(), () => ({ status: 1 })), null);
});

test("a POST route that looks like a login is suggested as comments only, and never twice", async () => {
  const { addEnvComments, signInSuggestion } = await import("./envfile.mjs");
  const routes = [{ method: "GET", path: "/api/login", file: "a.js" }, { method: "POST", path: "/api/logout", file: "a.js" },
    { method: "POST", path: "/api/auth/session", file: "auth.js", fields: ["username", "password"] }];
  const lines = signInSuggestion(routes);
  assert.ok(lines.every((l) => l.startsWith("#")), "every line is a comment: nothing is switched on");
  assert.ok(lines.includes("# PRISM_SIGN_IN_API=/api/auth/session"));
  assert.ok(lines.some((l) => l.startsWith("# PRISM_SIGN_IN_BODY=") && l.includes('"username":"{username}"')));
  assert.deepEqual(signInSuggestion([{ method: "POST", path: "/api/notes" }, { method: "POST", path: "/api/users/:id/token" }]), []);
  assert.deepEqual(signInSuggestion(routes, { PRISM_SIGN_IN_API: "/x" }), [], "already set in the file");
  assert.deepEqual(signInSuggestion(routes, {}, { PRISM_SIGN_IN_API: "/x" }), [], "already set in the shell");
  const dir = mkdtempSync(path.join(tmpdir(), "prism-suggest-"));
  mkdirSync(path.join(dir, ".prism"));
  assert.equal(addEnvComments(dir, lines), null);
  assert.equal(addEnvComments(dir, lines), null);
  const text = readFileSync(path.join(dir, ENV_FILE), "utf8");
  assert.equal(text.split("# PRISM_SIGN_IN_API=/api/auth/session").length, 2, "written once");
  assert.deepEqual(readEnvValues(dir), {}, "a comment is never read as a setting");
  assert.equal(statSync(path.join(dir, ENV_FILE)).mode & 0o777, 0o600);
});
