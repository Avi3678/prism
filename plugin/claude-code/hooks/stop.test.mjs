import assert from "node:assert/strict";
import { test } from "node:test";
import { collectChange, decide, serverUrl } from "./stop.mjs";

test("a blocked result stops the agent with Prism's instructions", () => {
  assert.deepEqual(decide({ outcome: "blocked", instructions: "Prism found 1 problem in your change. Fix it, then finish:\n1. a.ts: Key committed." }, 1, {}, {}),
    { block: true, reason: "Prism found 1 problem in your change. Fix it, then finish:\n1. a.ts: Key committed." });
});

test("passing, errors, no answer, the off switch and the fourth round never block", () => {
  assert.equal(decide({ outcome: "passed" }, 1, {}, {}).block, false);
  assert.equal(decide({ outcome: "error" }, 1, {}, {}).block, false);
  assert.equal(decide(null, 1, {}, {}).block, false);
  assert.equal(decide({ outcome: "blocked", instructions: "x" }, 1, { PRISM_LOOP: "off" }, {}).block, false);
  assert.equal(decide({ outcome: "blocked", instructions: "x" }, 1, {}, { loop: false }).block, false);
  const fourth = decide({ outcome: "blocked", instructions: "x" }, 4, {}, {});
  assert.equal(fourth.block, false);
  assert.match(fourth.reason, /needs a person/);
});

test("the change is the files changed since the branch point plus new files, within the limits", () => {
  const files = { "src/a.ts": "a", "src/b.ts": "b", "big.bin": Buffer.from([0, 1, 2, 0]), "huge.ts": "x".repeat(300_000) };
  const git = (args) => {
    const cmd = args.join(" ");
    if (cmd.startsWith("merge-base")) return "base123\n";
    if (cmd.startsWith("diff --name-status")) return "M\tsrc/a.ts\nD\tsrc/old.ts\nM\tbig.bin\nM\thuge.ts\n";
    if (cmd.startsWith("ls-files --others")) return "src/b.ts\n";
    if (cmd === "show base123:package.json") return '{"dependencies":{}}';
    throw new Error("unexpected " + cmd);
  };
  const read = (p) => (p in files ? Buffer.from(files[p]) : null);
  const c = collectChange("/repo", git, (p) => read(p.replace("/repo/", "")));
  assert.deepEqual(c.files.map((f) => f.path).sort(), ["src/a.ts", "src/b.ts"]);
  assert.deepEqual(c.deleted, ["src/old.ts"]);
  assert.equal(c.baseFiles["package.json"], '{"dependencies":{}}');
  assert.equal(c.skipped, 2);
});

test("at most 200 files are sent", () => {
  const names = Array.from({ length: 250 }, (_, i) => `f${i}.ts`);
  const git = (args) => {
    const cmd = args.join(" ");
    if (cmd.startsWith("merge-base")) return "b\n";
    if (cmd.startsWith("diff --name-status")) return names.map((n) => `M\t${n}`).join("\n");
    if (cmd.startsWith("ls-files")) return "";
    throw new Error("no base package.json");
  };
  const c = collectChange("/repo", git, () => Buffer.from("x"));
  assert.equal(c.files.length, 200);
  assert.equal(c.skipped, 50);
});

test("Prism's own folders are never sent as part of the change", () => {
  const git = (args) => {
    const cmd = args.join(" ");
    if (cmd.startsWith("merge-base")) return "b\n";
    if (cmd.startsWith("diff --name-status")) return "M\tsrc/a.ts\n";
    if (cmd.startsWith("ls-files")) return ".prism/loop-s1.json\n.agent-trace/s1.json\n";
    throw new Error("no base package.json");
  };
  const c = collectChange("/repo", git, () => Buffer.from("x"));
  assert.deepEqual(c.files.map((f) => f.path), ["src/a.ts"]);
  assert.equal(c.skipped, 0);
});

test("the server address comes only from the person, never a built-in default", () => {
  assert.equal(serverUrl({ PRISM_URL: "https://prism.example.com/" }, () => null), "https://prism.example.com");
  assert.equal(serverUrl({}, () => "https://mine.example.com\n"), "https://mine.example.com");
  assert.equal(serverUrl({}, () => null), "");
  assert.equal(serverUrl({ PRISM_URL: "ftp://x" }, () => null), "");
});
